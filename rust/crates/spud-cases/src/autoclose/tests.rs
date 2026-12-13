use super::ledger::{self, Applied, Loc, Reopened, Review, RowOutcome};
use super::policy::{self, evaluate_mode, median_floor, tripwire};
use super::sampling::{self, AfterReview};
use super::*;
use proptest::prelude::*;
use spud_proto::Sha256Hex;
use spud_proto::types::verdict::{ConfidenceBand, Disposition};
use spud_proto::types::{Severity, Timestamp};

pub(super) const DAY: i64 = 20_000;
pub(super) const T0: i64 = DAY * 86_400 + 43_200; // midday

pub(super) fn ts(s: i64) -> Timestamp {
    Timestamp::from_secs(s).unwrap()
}

pub(super) fn digest() -> Sha256Hex {
    Sha256Hex::parse(&"a".repeat(64)).unwrap()
}

pub(super) fn sure(id: &str) -> ModelVerdict {
    ModelVerdict::new(id, "reviewer@1.0", Disposition::ExpectedActivity, ConfidenceBand::High, false, Fact::No).unwrap()
}

/// A low, routine-looking case with every never-list fact known to be "no".
pub(super) fn clean(id: &str) -> CaseFacts {
    let mut f = CaseFacts::new(
        CaseRef::parse(id).unwrap(),
        ts(T0 - 2 * 86_400),
        RuleFacts::new(5501, 3, &["login", "session"]).unwrap(),
        Severity::Low,
        Machine::mapped("asset-a", Fact::No).unwrap(),
        digest(),
    );
    f.first_appearance = Fact::No;
    f.persistence_change = Fact::No;
    f.never_login_account = Fact::No;
    f.root_shell_without_session = Fact::No;
    f.sensor_problem = Fact::No;
    f.addresses = Addresses::new(&["198.51.100.7"]).unwrap();
    f
}

pub(super) fn anchor_for(f: &CaseFacts, basis: AnchorBasis) -> Anchor {
    Anchor {
        case_id: CaseRef::parse("case-earlier").unwrap(),
        closed_at: ts(T0 - 3_600),
        asset_id: "asset-a".into(),
        rule_id: f.rule.id(),
        rule_code: f.rule.code().map(str::to_owned),
        address_key: f.addresses.key(),
        severity: Severity::Low,
        basis,
        reopened_or_disagreed: false,
        shadow: false,
    }
}

/// Facts that the given class matches (and, where possible, only it).
pub(super) fn base_for(class: ClosingClass, id: &str) -> CaseFacts {
    let mut f = clean(id);
    match class {
        ClosingClass::SiteBinding => f.site_binding = Some("binding-1".into()),
        ClosingClass::RepeatOfClosed => f.anchor = Some(anchor_for(&f, AnchorBasis::ClosedBy(ClosingClass::ModelExpected))),
        ClosingClass::ModelExpected => f.verdicts = vec![sure("v-1")],
        ClosingClass::UnreviewedAfterADay => {}
    }
    f
}

pub(super) fn board_with(class: ClosingClass, mode: ClassMode) -> ClassBoard {
    let mut b = ClassBoard::new(1);
    for c in ClosingClass::ALL {
        b.set(c, ClassStatus { mode: ClassMode::Off, closed_today: 0, median_14d: 1_000 });
    }
    b.set(class, ClassStatus { mode, closed_today: 0, median_14d: 1_000 });
    b
}

pub(super) fn all(mode: ClassMode) -> ClassBoard {
    let mut b = ClassBoard::new(1);
    for c in ClosingClass::ALL {
        b.set(c, ClassStatus { mode, closed_today: 0, median_14d: 1_000_000 });
    }
    b
}

/// Every way of putting a case on the never-list, with the kind it must produce.
type Change = fn(&mut CaseFacts);
type Refusal = (Unmet, Box<dyn Fn(&mut CaseFacts)>);

fn never_variants() -> Vec<(NeverKind, &'static str, Change)> {
    vec![
        (NeverKind::HighOrCritical, "stored high", |f| f.severity = Severity::High),
        (NeverKind::HighOrCritical, "stored critical", |f| f.severity = Severity::Critical),
        (NeverKind::HighOrCritical, "rule level 10", |f| {
            f.rule = RuleFacts::new(f.rule.id(), 10, &["login"]).unwrap()
        }),
        (NeverKind::HighOrCritical, "rule level 15", |f| {
            f.rule = RuleFacts::new(f.rule.id(), 15, &["login"]).unwrap()
        }),
        (NeverKind::FirstAppearance, "first seen", |f| f.first_appearance = Fact::Yes),
        (NeverKind::FirstAppearance, "first seen unknown", |f| f.first_appearance = Fact::NotSupplied),
        (NeverKind::PersistenceOrAccountChange, "file_change", |f| {
            f.rule = RuleFacts::new(f.rule.id(), 3, &["file_change", "system"]).unwrap()
        }),
        (NeverKind::PersistenceOrAccountChange, "account", |f| {
            f.rule = RuleFacts::new(f.rule.id(), 3, &["login", "account"]).unwrap()
        }),
        (NeverKind::PersistenceOrAccountChange, "persistence fact", |f| f.persistence_change = Fact::Yes),
        (NeverKind::PersistenceOrAccountChange, "persistence unknown", |f| {
            f.persistence_change = Fact::NotSupplied
        }),
        (NeverKind::NeverLoginAccount, "no-login account", |f| f.never_login_account = Fact::Yes),
        (NeverKind::NeverLoginAccount, "no-login unknown", |f| f.never_login_account = Fact::NotSupplied),
        (NeverKind::RootShellWithoutSession, "root shell", |f| f.root_shell_without_session = Fact::Yes),
        (NeverKind::RootShellWithoutSession, "root shell unknown", |f| {
            f.root_shell_without_session = Fact::NotSupplied
        }),
        (NeverKind::SensorProblem, "sensor_health", |f| {
            f.rule = RuleFacts::new(f.rule.id(), 3, &["system", "sensor_health"]).unwrap()
        }),
        (NeverKind::SensorProblem, "too long", |f| f.message_too_long = true),
        (NeverKind::SensorProblem, "sensor fact", |f| f.sensor_problem = Fact::Yes),
        (NeverKind::SensorProblem, "sensor unknown", |f| f.sensor_problem = Fact::NotSupplied),
        (NeverKind::SelfTest, "self_test", |f| f.rule = RuleFacts::new(f.rule.id(), 3, &["self_test"]).unwrap()),
        (NeverKind::ProtectedMachine, "protected", |f| f.machine = Machine::mapped("asset-a", Fact::Yes).unwrap()),
        (NeverKind::ProtectedMachine, "protection unknown", |f| {
            f.machine = Machine::mapped("asset-a", Fact::NotSupplied).unwrap()
        }),
        (NeverKind::UnmappedMachine, "unmapped", |f| f.machine = Machine::Unmapped),
        (NeverKind::ModelUnsure, "abstained", |f| {
            f.verdicts.push(
                ModelVerdict::new("v-x", "m@1", Disposition::ExpectedActivity, ConfidenceBand::High, true, Fact::No)
                    .unwrap(),
            )
        }),
        (NeverKind::ModelUnsure, "medium confidence", |f| {
            f.verdicts.push(
                ModelVerdict::new("v-x", "m@1", Disposition::ExpectedActivity, ConfidenceBand::Medium, false, Fact::No)
                    .unwrap(),
            )
        }),
        (NeverKind::ModelUnsure, "suspicious", |f| {
            f.verdicts.push(
                ModelVerdict::new("v-x", "m@1", Disposition::Suspicious, ConfidenceBand::High, false, Fact::No).unwrap(),
            )
        }),
        (NeverKind::ModelUnsure, "insufficient evidence", |f| {
            f.verdicts.push(
                ModelVerdict::new("v-x", "m@1", Disposition::InsufficientEvidence, ConfidenceBand::High, false, Fact::No)
                    .unwrap(),
            )
        }),
        (NeverKind::ModelUnsure, "needs review", |f| {
            f.verdicts.push(
                ModelVerdict::new("v-x", "m@1", Disposition::NeedsReview, ConfidenceBand::High, false, Fact::No).unwrap(),
            )
        }),
        (NeverKind::ModelUnsure, "disagrees with rule", |f| {
            f.verdicts.push(
                ModelVerdict::new("v-x", "m@1", Disposition::ExpectedActivity, ConfidenceBand::High, false, Fact::Yes)
                    .unwrap(),
            )
        }),
        (NeverKind::ModelUnsure, "disagreement unknown", |f| {
            f.verdicts.push(
                ModelVerdict::new(
                    "v-x",
                    "m@1",
                    Disposition::ExpectedActivity,
                    ConfidenceBand::High,
                    false,
                    Fact::NotSupplied,
                )
                .unwrap(),
            )
        }),
        (NeverKind::ReopenedBefore, "reopened", |f| f.reopened_before = true),
        (NeverKind::UnrecognisedRule, "no categories", |f| f.rule = RuleFacts::new(f.rule.id(), 3, &[]).unwrap()),
        (NeverKind::UnrecognisedRule, "unknown word", |f| {
            f.rule = RuleFacts::new(f.rule.id(), 3, &["login", "mystery"]).unwrap()
        }),
    ]
}

#[test]
fn every_class_closes_its_own_base_case_when_live() {
    for class in ClosingClass::ALL {
        let f = base_for(class, "case-1");
        match decide(&f, &Policy::compiled(), &board_with(class, ClassMode::Live), ts(T0)) {
            Decision::Closes(o) => {
                assert_eq!(o.class(), class);
                assert!(o.is_closing());
            }
            other => panic!("{class:?}: {other:?}"),
        }
    }
}

#[test]
fn every_never_kind_against_every_class_and_mode_stays_open() {
    let variants = never_variants();
    // Every kind has at least one variant.
    for kind in NeverKind::ALL {
        assert!(variants.iter().any(|(k, _, _)| *k == kind), "{kind:?} untested");
    }
    for class in ClosingClass::ALL {
        for (kind, name, apply) in &variants {
            let mut f = base_for(class, "case-1");
            apply(&mut f);
            for board in [board_with(class, ClassMode::Live), board_with(class, ClassMode::Shadow), all(ClassMode::Live)] {
                match decide(&f, &Policy::compiled(), &board, ts(T0)) {
                    Decision::StaysOpen(s) => {
                        assert_eq!(s.reason, StayReason::NeverList, "{class:?} {name}");
                        assert!(s.never.iter().any(|h| h.kind == *kind), "{class:?} {name}: {:?}", s.never);
                        assert!(!s.plain().is_empty());
                    }
                    other => panic!("{class:?} {name} was not kept open: {other:?}"),
                }
            }
        }
    }
}

#[test]
fn never_hits_report_basis() {
    let mut f = clean("case-1");
    f.first_appearance = Fact::NotSupplied;
    let h = never_hits(&f);
    assert_eq!(h, vec![NeverHit { kind: NeverKind::FirstAppearance, basis: Basis::NotSupplied }]);
    f.first_appearance = Fact::Yes;
    assert_eq!(never_hits(&f)[0].basis, Basis::Fact);
    assert!(never_hits(&clean("case-1")).is_empty());
    // A fresh CaseFacts with nothing supplied is on the never-list several times over.
    let bare = CaseFacts::new(
        CaseRef::parse("c").unwrap(),
        ts(T0),
        RuleFacts::new(1, 0, &["system"]).unwrap(),
        Severity::Low,
        Machine::mapped("a", Fact::No).unwrap(),
        digest(),
    );
    assert!(never_hits(&bare).len() >= 5);
}

#[test]
fn malformed_facts_stay_open() {
    let mut f = base_for(ClosingClass::ModelExpected, "case-1");
    f.verdicts = (0..5).map(|i| sure(&format!("v-{i}"))).collect();
    match decide(&f, &Policy::compiled(), &all(ClassMode::Live), ts(T0)) {
        Decision::StaysOpen(s) => assert_eq!(s.reason, StayReason::MalformedFacts),
        other => panic!("{other:?}"),
    }
    assert!(RuleFacts::new(1, 16, &["system"]).is_err());
    assert!(CaseRef::parse("").is_err());
    assert!(CaseRef::parse("has space").is_err());
    assert!(Machine::mapped("", Fact::No).is_err());
    assert!(Addresses::new(&["a"; 17]).is_err());
}

#[test]
fn shadow_never_closes_and_records_the_same_class() {
    for class in ClosingClass::ALL {
        let f = base_for(class, "case-1");
        match decide(&f, &Policy::compiled(), &board_with(class, ClassMode::Shadow), ts(T0)) {
            Decision::WouldClose(o) => {
                assert_eq!(o.class(), class);
                assert!(!o.is_closing());
                assert!(o.held_by().is_none());
            }
            other => panic!("{class:?}: {other:?}"),
        }
    }
}

#[test]
fn off_classes_never_act() {
    for class in ClosingClass::ALL {
        let f = base_for(class, "case-1");
        let site = SiteSettings { off: vec![class.code().into()], ..Default::default() };
        let policy = Policy::for_site(&site).unwrap();
        let d = decide(&f, &policy, &board_with(class, ClassMode::Live), ts(T0));
        match d {
            Decision::StaysOpen(s) => assert!(s.unmet.contains(&(class, Unmet::ClassOff))),
            other => panic!("{class:?}: {other:?}"),
        }
    }
}

#[test]
fn site_cannot_loosen_or_add() {
    let bad = [
        SiteSettings { off: vec!["auto_known_harmless".into()], ..Default::default() },
        SiteSettings { repeat_window_secs: Some(policy::REPEAT_WINDOW_SECS + 1), ..Default::default() },
        SiteSettings { repeat_window_secs: Some(policy::REPEAT_WINDOW_MIN_SECS - 1), ..Default::default() },
        SiteSettings { unreviewed_after_secs: Some(policy::UNREVIEWED_AFTER_SECS - 1), ..Default::default() },
        SiteSettings { unreviewed_max_severity: Some(Severity::High), ..Default::default() },
        SiteSettings { go_live_shadow_days: Some(13), ..Default::default() },
        SiteSettings { go_live_min_would_close: Some(199), ..Default::default() },
        SiteSettings { go_live_min_agreed_samples: Some(9), ..Default::default() },
        SiteSettings { tripwire_multiple: Some(4), ..Default::default() },
        SiteSettings { tripwire_multiple: Some(0), ..Default::default() },
        SiteSettings { tripwire_share_percent: Some(91), ..Default::default() },
        SiteSettings { samples_per_day: Some(4), ..Default::default() },
        SiteSettings { samples_per_day: Some(21), ..Default::default() },
    ];
    for s in bad {
        assert!(Policy::for_site(&s).is_err(), "{s:?}");
    }
    let tight = SiteSettings {
        repeat_window_secs: Some(86_400),
        unreviewed_after_secs: Some(2 * 86_400),
        unreviewed_max_severity: Some(Severity::Low),
        go_live_shadow_days: Some(30),
        go_live_min_would_close: Some(1_000),
        go_live_min_agreed_samples: Some(50),
        tripwire_multiple: Some(2),
        tripwire_share_percent: Some(50),
        samples_per_day: Some(20),
        ..Default::default()
    };
    let p = Policy::for_site(&tight).unwrap();
    assert_eq!(p.repeat_window_secs, 86_400);
    assert_eq!(p.unreviewed_max_severity, Severity::Low);
    assert_eq!(Policy::for_site(&SiteSettings::default()).unwrap(), Policy::compiled());
}

#[test]
fn repeat_window_edges() {
    let p = Policy::compiled();
    let b = board_with(ClosingClass::RepeatOfClosed, ClassMode::Live);
    let mut f = base_for(ClosingClass::RepeatOfClosed, "case-1");
    let at = T0 - policy::REPEAT_WINDOW_SECS;
    f.anchor.as_mut().unwrap().closed_at = ts(at);
    assert!(matches!(decide(&f, &p, &b, ts(T0)), Decision::Closes(_)));
    f.anchor.as_mut().unwrap().closed_at = ts(at - 1);
    assert_eq!(stay_unmet(&f, &p, &b, ClosingClass::RepeatOfClosed), Unmet::EarlierCaseTooOld);
    f.anchor.as_mut().unwrap().closed_at = ts(T0 + 1);
    assert_eq!(stay_unmet(&f, &p, &b, ClosingClass::RepeatOfClosed), Unmet::EarlierCaseInFuture);
    // A site's shorter window.
    let short = Policy::for_site(&SiteSettings { repeat_window_secs: Some(3_600), ..Default::default() }).unwrap();
    f.anchor.as_mut().unwrap().closed_at = ts(T0 - 3_600);
    assert!(matches!(decide(&f, &short, &b, ts(T0)), Decision::Closes(_)));
    f.anchor.as_mut().unwrap().closed_at = ts(T0 - 3_601);
    assert_eq!(stay_unmet(&f, &short, &b, ClosingClass::RepeatOfClosed), Unmet::EarlierCaseTooOld);
}

fn stay_unmet(f: &CaseFacts, p: &Policy, b: &ClassBoard, class: ClosingClass) -> Unmet {
    match decide(f, p, b, ts(T0)) {
        Decision::StaysOpen(s) => s.unmet.iter().find(|(c, _)| *c == class).map(|(_, u)| *u).unwrap(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn repeat_conditions_each_refuse() {
    let p = Policy::compiled();
    let b = board_with(ClosingClass::RepeatOfClosed, ClassMode::Live);
    let base = base_for(ClosingClass::RepeatOfClosed, "case-1");
    let cases: Vec<Refusal> = vec![
        (Unmet::NoEarlierCase, Box::new(|f| f.anchor = None)),
        (Unmet::EarlierCaseIsThisCase, Box::new(|f| f.anchor.as_mut().unwrap().case_id = f.case_id.clone())),
        (Unmet::EarlierCaseOtherMachine, Box::new(|f| f.anchor.as_mut().unwrap().asset_id = "asset-b".into())),
        (Unmet::EarlierCaseOtherRule, Box::new(|f| f.anchor.as_mut().unwrap().rule_id = 1)),
        (
            Unmet::EarlierCaseOtherAddresses,
            Box::new(|f| f.addresses = Addresses::new(&["198.51.100.7", "203.0.113.9"]).unwrap()),
        ),
        (
            Unmet::MoreSevereThanEarlier,
            Box::new(|f| {
                f.rule = RuleFacts::new(f.rule.id(), 5, &["login", "session"]).unwrap();
            }),
        ),
        (
            Unmet::EarlierCaseNotJudged,
            Box::new(|f| f.anchor.as_mut().unwrap().basis = AnchorBasis::ClosedBy(ClosingClass::RepeatOfClosed)),
        ),
        (
            Unmet::EarlierCaseNotJudged,
            Box::new(|f| f.anchor.as_mut().unwrap().basis = AnchorBasis::ClosedBy(ClosingClass::UnreviewedAfterADay)),
        ),
        (
            Unmet::EarlierCaseSuspicious,
            Box::new(|f| {
                f.anchor.as_mut().unwrap().basis = AnchorBasis::ModelReviewed(
                    ModelVerdict::new("v-0", "m@1", Disposition::Suspicious, ConfidenceBand::High, false, Fact::No)
                        .unwrap(),
                )
            }),
        ),
        (Unmet::EarlierCaseReopened, Box::new(|f| f.anchor.as_mut().unwrap().reopened_or_disagreed = true)),
    ];
    for (want, change) in cases {
        let mut f = base.clone();
        change(&mut f);
        assert_eq!(stay_unmet(&f, &p, &b, ClosingClass::RepeatOfClosed), want);
    }
    // Same severity as a medium first is fine; a model-reviewed first is fine.
    let mut f = base.clone();
    f.rule = RuleFacts::new(f.rule.id(), 5, &["login", "session"]).unwrap();
    f.anchor.as_mut().unwrap().severity = Severity::Medium;
    assert!(matches!(decide(&f, &p, &b, ts(T0)), Decision::Closes(_)));
    let mut f = base;
    f.anchor.as_mut().unwrap().basis = AnchorBasis::ModelReviewed(sure("v-0"));
    assert!(matches!(decide(&f, &p, &b, ts(T0)), Decision::Closes(_)));
}

#[test]
fn model_class_conditions() {
    let p = Policy::compiled();
    let b = board_with(ClosingClass::ModelExpected, ClassMode::Live);
    let mut f = base_for(ClosingClass::ModelExpected, "case-1");
    f.verdicts.push(sure("v-2"));
    assert!(matches!(decide(&f, &p, &b, ts(T0)), Decision::Closes(_)));
    f.verdicts.clear();
    assert_eq!(stay_unmet(&f, &p, &b, ClosingClass::ModelExpected), Unmet::NoModelVerdict);
    let mut f = base_for(ClosingClass::ModelExpected, "case-1");
    f.rule = RuleFacts::new(f.rule.id(), 5, &["login"]).unwrap();
    assert_eq!(stay_unmet(&f, &p, &b, ClosingClass::ModelExpected), Unmet::AboveLowForModel);
    f.severity = Severity::Medium;
    f.rule = RuleFacts::new(f.rule.id(), 3, &["login"]).unwrap();
    assert_eq!(stay_unmet(&f, &p, &b, ClosingClass::ModelExpected), Unmet::AboveLowForModel);
}

#[test]
fn unreviewed_edges() {
    let p = Policy::compiled();
    let b = board_with(ClosingClass::UnreviewedAfterADay, ClassMode::Live);
    let mut f = base_for(ClosingClass::UnreviewedAfterADay, "case-1");
    f.opened_at = ts(T0 - 86_400);
    match decide(&f, &p, &b, ts(T0)) {
        Decision::Closes(o) => assert_eq!(o.ending(), Ending::Incomplete),
        other => panic!("{other:?}"),
    }
    f.opened_at = ts(T0 - 86_399);
    assert_eq!(stay_unmet(&f, &p, &b, ClosingClass::UnreviewedAfterADay), Unmet::NotOldEnough);
    f.opened_at = ts(T0 + 10);
    assert_eq!(stay_unmet(&f, &p, &b, ClosingClass::UnreviewedAfterADay), Unmet::NotOldEnough);
    f.opened_at = ts(T0 - 86_400);
    f.rule = RuleFacts::new(f.rule.id(), 9, &["login"]).unwrap();
    assert!(matches!(decide(&f, &p, &b, ts(T0)), Decision::Closes(_)), "medium closes");
    let low_only =
        Policy::for_site(&SiteSettings { unreviewed_max_severity: Some(Severity::Low), ..Default::default() }).unwrap();
    assert_eq!(stay_unmet(&f, &low_only, &b, ClosingClass::UnreviewedAfterADay), Unmet::TooSevereToCloseUnreviewed);
    // A model looked at it (surely), so it is not "unreviewed".
    let mut f = base_for(ClosingClass::UnreviewedAfterADay, "case-1");
    f.verdicts.push(sure("v-1"));
    assert_eq!(stay_unmet(&f, &p, &b, ClosingClass::UnreviewedAfterADay), Unmet::ReviewedByModel);
    // Only clean classes end clean.
    for c in ClosingClass::ALL {
        assert_eq!(c.ending() == Ending::Incomplete, c == ClosingClass::UnreviewedAfterADay);
    }
}

#[test]
fn tripwire_edges() {
    let p = Policy::compiled();
    assert_eq!(tripwire(&p, 30, 10, 10_000), None);
    assert!(matches!(tripwire(&p, 31, 10, 10_000), Some(Trip::AboveMedian { .. })));
    assert!(matches!(tripwire(&p, 1, 0, 10_000), Some(Trip::AboveMedian { .. })));
    assert_eq!(tripwire(&p, 90, 1_000, 100), None);
    assert!(matches!(tripwire(&p, 91, 1_000, 100), Some(Trip::AboveShare { .. })));
    assert_eq!(tripwire(&p, 99, 1_000, 99), None, "share rule waits for 100 cases");
    assert_eq!(tripwire(&p, 9_000, 10_000, 10_000), None);
    assert!(tripwire(&p, 9_001, 10_000, 10_000).is_some());
    let two = Policy::for_site(&SiteSettings { tripwire_multiple: Some(2), ..Default::default() }).unwrap();
    assert!(tripwire(&two, 21, 10, 10_000).is_some());
    assert_eq!(median_floor(&[]), 0);
    assert_eq!(median_floor(&[5]), 5);
    assert_eq!(median_floor(&[1, 2]), 1);
    assert_eq!(median_floor(&[3, 1, 2]), 2);
    assert_eq!(median_floor(&[u64::MAX, u64::MAX]), u64::MAX);
    let mut d = vec![0_u64; 7];
    d.extend([10_u64; 7]);
    assert_eq!(median_floor(&d), 5);
}

#[test]
fn tripwire_holds_a_live_closing_as_would_close() {
    let p = Policy::compiled();
    let class = ClosingClass::SiteBinding;
    let mut b = board_with(class, ClassMode::Live);
    b.set(class, ClassStatus { mode: ClassMode::Live, closed_today: 30, median_14d: 10 });
    let f = base_for(class, "case-1");
    match decide(&f, &p, &b, ts(T0)) {
        Decision::WouldClose(o) => {
            assert!(matches!(o.held_by(), Some(Trip::AboveMedian { closings: 31, .. })));
            assert!(!o.is_closing());
        }
        other => panic!("{other:?}"),
    }
    b.set(class, ClassStatus { mode: ClassMode::Live, closed_today: 29, median_14d: 10 });
    assert!(matches!(decide(&f, &p, &b, ts(T0)), Decision::Closes(_)));
}

#[test]
fn go_live_and_fall_back_edges() {
    let p = Policy::compiled();
    let c = ClosingClass::SiteBinding;
    let ok = ClassEvidence { would_close: 200, closed: 0, agreed: 10, disagreed: 0, canary_failures: 0 };
    assert_eq!(evaluate_mode(&p, c, ClassMode::Shadow, 14, &ok, false), ModeChange::GoLive);
    assert_eq!(evaluate_mode(&p, c, ClassMode::Shadow, 13, &ok, false), ModeChange::Stay("shadow_too_short"));
    let few = ClassEvidence { would_close: 199, ..ok };
    assert_eq!(evaluate_mode(&p, c, ClassMode::Shadow, 14, &few, false), ModeChange::Stay("shadow_too_few"));
    let unchecked = ClassEvidence { agreed: 9, ..ok };
    assert_eq!(evaluate_mode(&p, c, ClassMode::Shadow, 14, &unchecked, false), ModeChange::Stay("shadow_too_few_agreed"));
    let disagreed = ClassEvidence { disagreed: 1, ..ok };
    assert_eq!(
        evaluate_mode(&p, c, ClassMode::Shadow, 100, &disagreed, false),
        ModeChange::RestartShadow("shadow_disagreement")
    );
    let canary = ClassEvidence { canary_failures: 1, ..ok };
    assert_eq!(evaluate_mode(&p, c, ClassMode::Shadow, 100, &canary, false), ModeChange::RestartShadow("shadow_canary_failed"));
    assert_eq!(
        evaluate_mode(&p, ClosingClass::ModelExpected, ClassMode::Shadow, 14, &ok, false),
        ModeChange::Stay("model_not_qualified")
    );
    assert_eq!(evaluate_mode(&p, ClosingClass::ModelExpected, ClassMode::Shadow, 14, &ok, true), ModeChange::GoLive);
    assert_eq!(evaluate_mode(&p, c, ClassMode::Live, 1, &ok, false), ModeChange::Stay("live_and_clean"));
    assert_eq!(evaluate_mode(&p, c, ClassMode::Live, 1, &disagreed, false), ModeChange::BackToShadow("back_disagreement"));
    assert_eq!(evaluate_mode(&p, c, ClassMode::Live, 1, &canary, false), ModeChange::BackToShadow("back_canary_failed"));
    let off = Policy::for_site(&SiteSettings { off: vec![c.code().into()], ..Default::default() }).unwrap();
    assert_eq!(evaluate_mode(&off, c, ClassMode::Shadow, 100, &ok, false), ModeChange::Stay("class_off"));
    let stricter = Policy::for_site(&SiteSettings { go_live_shadow_days: Some(30), ..Default::default() }).unwrap();
    assert_eq!(evaluate_mode(&stricter, c, ClassMode::Shadow, 29, &ok, false), ModeChange::Stay("shadow_too_short"));
    // Live from a day still to come (the clock was ahead when it was stored): not trusted.
    assert_eq!(evaluate_mode(&p, c, ClassMode::Live, 0, &ok, false), ModeChange::Stay("live_and_clean"));
    assert_eq!(
        evaluate_mode(&p, c, ClassMode::Live, -1, &ok, false),
        ModeChange::BackToShadow("back_ledger_inconsistent")
    );
    assert_eq!(evaluate_mode(&p, c, ClassMode::Shadow, -1, &ok, false), ModeChange::Stay("shadow_too_short"));
    for code in ["shadow_too_short", "back_tripwire", "back_ledger_inconsistent", "model_not_qualified"] {
        assert_ne!(ModeChange::plain(code), "Unknown reason.");
    }
}

#[test]
fn class_codes_round_trip_and_nothing_else_parses() {
    for c in ClosingClass::ALL {
        assert_eq!(ClosingClass::parse(c.code()).unwrap(), c);
        assert!(!c.plain().is_empty());
    }
    assert!(ClosingClass::parse("auto_known_harmless").is_err());
    let w: Vec<u32> = ClosingClass::ALL.iter().map(|c| c.sampling_weight()).collect();
    assert_eq!(ClosingClass::ModelExpected.sampling_weight(), *w.iter().max().unwrap());
}

// ---- property tests ----

fn arb_fact() -> impl Strategy<Value = Fact> {
    prop_oneof![Just(Fact::Yes), Just(Fact::No), Just(Fact::NotSupplied)]
}

fn arb_severity() -> impl Strategy<Value = Severity> {
    prop_oneof![Just(Severity::Low), Just(Severity::Medium), Just(Severity::High), Just(Severity::Critical)]
}

fn arb_verdict() -> impl Strategy<Value = ModelVerdict> {
    (
        prop_oneof![
            Just(Disposition::ExpectedActivity),
            Just(Disposition::NeedsReview),
            Just(Disposition::Suspicious),
            Just(Disposition::InsufficientEvidence)
        ],
        prop_oneof![Just(ConfidenceBand::Low), Just(ConfidenceBand::Medium), Just(ConfidenceBand::High)],
        any::<bool>(),
        arb_fact(),
        0_u8..4,
    )
        .prop_map(|(d, c, a, g, i)| ModelVerdict::new(&format!("v-{i}"), "m@1", d, c, a, g).unwrap())
}

const WORDS: [&str; 15] = [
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
    "mystery",
    "other",
];

/// Rule codes the property tests use (the built-in rule set's form).
const CODES: [&str; 2] = ["sg-account-change-v1", "sg-cron-success-v1"];

pub(super) fn arb_facts() -> impl Strategy<Value = CaseFacts> {
    let rule = (0_u32..4, 0_u8..16, proptest::collection::vec(0_usize..WORDS.len(), 0..3));
    let machine = prop_oneof![
        3 => arb_fact().prop_map(|p| Machine::mapped("asset-a", p).unwrap()),
        1 => Just(Machine::mapped("asset-b", Fact::No).unwrap()),
        1 => Just(Machine::Unmapped),
    ];
    let facts = (arb_fact(), arb_fact(), arb_fact(), arb_fact(), arb_fact(), any::<bool>(), any::<bool>());
    let anchor = proptest::option::of((
        0_i64..(9 * 86_400),
        arb_severity(),
        prop_oneof![
            Just(AnchorBasis::ClosedBy(ClosingClass::SiteBinding)),
            Just(AnchorBasis::ClosedBy(ClosingClass::ModelExpected)),
            Just(AnchorBasis::ClosedBy(ClosingClass::RepeatOfClosed)),
            Just(AnchorBasis::ClosedBy(ClosingClass::UnreviewedAfterADay)),
            arb_verdict().prop_map(AnchorBasis::ModelReviewed),
        ],
        any::<bool>(),
        0_u32..3,
        any::<bool>(),
        proptest::option::of(0_usize..CODES.len()),
        any::<bool>(),
    ));
    (
        rule,
        arb_severity(),
        machine,
        facts,
        proptest::option::of(Just("binding-1")),
        anchor,
        proptest::collection::vec(arb_verdict(), 0..3),
        0_i64..(3 * 86_400),
        any::<bool>(),
        proptest::option::of(0_usize..CODES.len()),
    )
        .prop_map(|(rule, severity, machine, facts, binding, anchor, verdicts, age, two_addr, code)| {
            let words: Vec<&str> = rule.2.iter().filter_map(|i| WORDS.get(*i).copied()).collect();
            let rule = match code.and_then(|i| CODES.get(i)) {
                Some(c) => RuleFacts::from_code(c, rule.1, &words).unwrap(),
                None => RuleFacts::new(rule.0, rule.1, &words).unwrap(),
            };
            let mut f = CaseFacts::new(
                CaseRef::parse("case-p").unwrap(),
                ts(T0 - age),
                rule,
                severity,
                machine,
                digest(),
            );
            f.first_appearance = facts.0;
            f.persistence_change = facts.1;
            f.never_login_account = facts.2;
            f.root_shell_without_session = facts.3;
            f.sensor_problem = facts.4;
            f.message_too_long = facts.5;
            f.reopened_before = facts.6;
            f.addresses = if two_addr {
                Addresses::new(&["198.51.100.7", "203.0.113.9"]).unwrap()
            } else {
                Addresses::new(&["198.51.100.7"]).unwrap()
            };
            f.site_binding = binding.map(str::to_owned);
            f.anchor = anchor.map(|(ago, sev, basis, reopened, rule_id, same_addr, code, shadow)| {
                // A coded anchor rule always has number 0, as the ledger stores it.
                let rule_code = code.and_then(|i| CODES.get(i)).map(|c| (*c).to_owned());
                Anchor {
                    case_id: CaseRef::parse("case-earlier").unwrap(),
                    closed_at: ts(T0 - ago),
                    asset_id: "asset-a".into(),
                    rule_id: if rule_code.is_some() { 0 } else { rule_id },
                    rule_code,
                    address_key: if same_addr { f.addresses.key() } else { Addresses::default().key() },
                    severity: sev,
                    basis,
                    reopened_or_disagreed: reopened,
                    shadow,
                }
            });
            f.verdicts = verdicts;
            f
        })
}

pub(super) fn arb_board() -> impl Strategy<Value = ClassBoard> {
    let mode = prop_oneof![Just(ClassMode::Off), Just(ClassMode::Shadow), Just(ClassMode::Live)];
    (proptest::collection::vec((mode, 0_u64..50, 0_u64..50), 4), 0_u64..500).prop_map(|(s, cases)| {
        let mut b = ClassBoard::new(cases);
        for (c, (mode, closed_today, median_14d)) in ClosingClass::ALL.iter().zip(s) {
            b.set(*c, ClassStatus { mode, closed_today, median_14d });
        }
        b
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4_000, ..ProptestConfig::default() })]

    #[test]
    fn no_input_closes_a_never_list_case(f in arb_facts(), b in arb_board()) {
        let hits = never_hits(&f);
        let d = decide(&f, &Policy::compiled(), &b, ts(T0));
        if !hits.is_empty() {
            let kept = matches!(d, Decision::StaysOpen(ref s) if s.reason == StayReason::NeverList);
            prop_assert!(kept);
        }
        if let Some(o) = d.outcome() {
            prop_assert!(hits.is_empty());
            prop_assert!(f.effective_severity() <= Severity::Medium);
            prop_assert!(f.first_appearance == Fact::No);
            prop_assert!(f.verdicts.iter().all(|v| v.is_sure_expected()));
            let mapped_clear = matches!(f.machine, Machine::Mapped { protected: Fact::No, .. });
            prop_assert!(mapped_clear);
            prop_assert!(b.mode(&Policy::compiled(), o.class()) != ClassMode::Off);
            if o.is_closing() {
                prop_assert_eq!(b.get(o.class()).mode, ClassMode::Live);
                let closes = matches!(d, Decision::Closes(_));
                prop_assert!(closes);
            }
            if o.class() == ClosingClass::ModelExpected {
                prop_assert_eq!(f.effective_severity(), Severity::Low);
            }
        }
    }

    #[test]
    fn shadow_never_closes(f in arb_facts()) {
        let d = decide(&f, &Policy::compiled(), &all(ClassMode::Shadow), ts(T0));
        let closes = matches!(d, Decision::Closes(_));
        prop_assert!(!closes);
    }

    #[test]
    fn live_closes_exactly_what_shadow_would(mut f in arb_facts()) {
        // A shadow anchor is the one designed difference (tested in `tests_evidence`).
        if let Some(a) = f.anchor.as_mut() {
            a.shadow = false;
        }
        let p = Policy::compiled();
        let shadow = decide(&f, &p, &all(ClassMode::Shadow), ts(T0));
        let live = decide(&f, &p, &all(ClassMode::Live), ts(T0));
        match (&shadow, &live) {
            (Decision::StaysOpen(a), Decision::StaysOpen(b)) => prop_assert_eq!(a, b),
            (Decision::WouldClose(a), Decision::Closes(b)) => {
                prop_assert_eq!(a.class(), b.class());
                prop_assert_eq!(a.case_id(), b.case_id());
                prop_assert_eq!(a.evidence_digest(), b.evidence_digest());
                let (Value::Object(mut x), Value::Object(mut y)) = (a.facts().clone(), b.facts().clone()) else {
                    panic!("facts not objects")
                };
                x.remove("mode");
                y.remove("mode");
                prop_assert_eq!(x, y);
            }
            _ => prop_assert!(false, "shadow {:?} vs live {:?}", shadow, live),
        }
    }

    #[test]
    fn each_class_alone_live_vs_shadow(mut f in arb_facts(), i in 0_usize..4) {
        if let Some(a) = f.anchor.as_mut() {
            a.shadow = false;
        }
        let class = ClosingClass::ALL[i];
        let p = Policy::compiled();
        let s = decide(&f, &p, &board_with(class, ClassMode::Shadow), ts(T0));
        let l = decide(&f, &p, &board_with(class, ClassMode::Live), ts(T0));
        prop_assert_eq!(matches!(s, Decision::WouldClose(_)), matches!(l, Decision::Closes(_)));
    }
}

use spud_proto::Value;

// ---- ledger, sampling, reopen ----

pub(super) struct Store {
    _dir: tempfile::TempDir,
    pub(super) q: crate::queue::QueueDb,
}

pub(super) fn store() -> Store {
    let dir = crate::testkit::dir();
    let q = crate::testkit::queue(&dir.path().join("queue.sqlite"));
    let mut s = Store { _dir: dir, q };
    let path = spud_store::DbPath::new(s._dir.path().join("closings.sqlite")).unwrap();
    assert_eq!(ledger::prepare_ledger_file(&path, T0 as f64).unwrap(), vec![1, 2]);
    ledger::attach_ledger(&mut s.q.db, &path).unwrap();
    s
}

pub(super) fn state(s: &Store, id: &str) -> Option<String> {
    s.q.db.query_row("SELECT state FROM events WHERE id=?1", [id], |r| r.get(0)).ok()
}

#[test]
fn migration_adds_the_ledger_to_a_store_without_it() {
    let dir = crate::testkit::dir();
    let path = spud_store::DbPath::new(dir.path().join("closings.sqlite")).unwrap();
    {
        // An older store: the file exists with other tables and no ledger.
        let db = spud_store::open_rw(&path, &ledger::ledger_open_options()).unwrap();
        db.execute_batch("CREATE TABLE unrelated(x INTEGER); INSERT INTO unrelated VALUES(7);").unwrap();
        assert!(ledger::verify(&db, Loc::Main).is_err());
        db.close().unwrap();
    }
    assert_eq!(ledger::prepare_ledger_file(&path, T0 as f64).unwrap(), vec![1, 2]);
    assert_eq!(ledger::prepare_ledger_file(&path, T0 as f64).unwrap(), Vec::<u32>::new());
    let db = spud_store::open_rw(&path, &ledger::ledger_open_options()).unwrap();
    ledger::verify(&db, Loc::Main).unwrap();
    assert_eq!(db.query_row("SELECT x FROM unrelated", [], |r| r.get::<_, i64>(0)).unwrap(), 7);
    assert_eq!(db.query_row("SELECT count(*) FROM auto_outcomes", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    db.close().unwrap();
    // An unprepared file cannot be attached.
    let q = dir.path().join("queue.sqlite");
    let mut queue = crate::testkit::queue(&q);
    let other = spud_store::DbPath::new(dir.path().join("empty.sqlite")).unwrap();
    spud_store::open_rw(&other, &ledger::ledger_open_options()).unwrap().close().unwrap();
    assert_eq!(ledger::attach_ledger(&mut queue.db, &other).unwrap_err().code(), "ledger_not_prepared");
    // And it does not stay attached under the ledger's name: once prepared it attaches.
    let attached = |db: &spud_store::Db| -> i64 {
        db.query_row("SELECT count(*) FROM pragma_database_list WHERE name='closings'", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(attached(&queue.db), 0);
    ledger::prepare_ledger_file(&other, T0 as f64).unwrap();
    ledger::attach_ledger(&mut queue.db, &other).unwrap();
    // A second attach is refused and leaves the first one in place.
    assert!(ledger::attach_ledger(&mut queue.db, &other).is_err());
    assert_eq!(attached(&queue.db), 1);
}

#[test]
fn closing_is_written_and_read_back_in_one_transaction() {
    let mut s = store();
    crate::testkit::insert(&s.q, "case-1", "pending");
    let f = base_for(ClosingClass::SiteBinding, "case-1");
    let d = decide(&f, &Policy::compiled(), &board_with(ClosingClass::SiteBinding, ClassMode::Live), ts(T0));
    // Outside a transaction: refused.
    assert_eq!(ledger::apply(&s.q.db, &d, None).unwrap_err().code(), "ledger_needs_transaction");
    {
        let tx = s.q.db.immediate().unwrap();
        let Applied::Closed { seq } = ledger::apply(&tx, &d, None).unwrap() else { panic!() };
        // Rolled back: nothing stays.
        drop(tx);
        assert!(ledger::row(&s.q.db, Loc::Attached, seq).unwrap().is_none());
        assert_eq!(state(&s, "case-1").as_deref(), Some("pending"));
    }
    let tx = s.q.db.immediate().unwrap();
    let Applied::Closed { seq } = ledger::apply(&tx, &d, None).unwrap() else { panic!() };
    tx.commit().unwrap();
    assert_eq!(state(&s, "case-1").as_deref(), Some("needs_review"));
    let case = crate::queue::hot_get(&s.q.db, "case-1").unwrap();
    let result = case.result.unwrap();
    assert_eq!(result.get("execution").and_then(Value::as_str), Some("none"));
    assert_eq!(
        result.get("automatic_closing").and_then(|a| a.get("class")).and_then(Value::as_str),
        Some("site_binding")
    );
    let row = ledger::row(&s.q.db, Loc::Attached, seq).unwrap().unwrap();
    assert_eq!(row.class, ClosingClass::SiteBinding);
    assert_eq!(row.outcome, RowOutcome::Closed);
    assert_eq!(row.ending, Ending::Clean);
    assert_eq!(row.rule_id, 5501);
    assert_eq!(row.rule_level, 3);
    assert_eq!(row.severity, Severity::Low);
    assert_eq!(row.asset_id, "asset-a");
    assert_eq!(row.evidence_digest, "a".repeat(64));
    assert_eq!(row.day, DAY);
    assert!(row.facts.contains("binding-1"));
    // The facts digest is checked on read.
    s.q.db.execute("UPDATE closings.auto_outcomes SET facts='{}' WHERE seq=?1", [seq]).unwrap();
    assert_eq!(ledger::row(&s.q.db, Loc::Attached, seq).unwrap_err().code(), "ledger_row_integrity");
}

#[test]
fn a_case_that_is_not_open_is_not_closed_and_leaves_no_row() {
    let mut s = store();
    crate::testkit::insert(&s.q, "case-1", "needs_review");
    crate::testkit::insert(&s.q, "case-2", "processing");
    s.q.db.execute("UPDATE events SET lease_token='tok' WHERE id='case-2'", []).unwrap();
    let b = board_with(ClosingClass::SiteBinding, ClassMode::Live);
    let tx = s.q.db.immediate().unwrap();
    let d1 = decide(&base_for(ClosingClass::SiteBinding, "case-1"), &Policy::compiled(), &b, ts(T0));
    assert_eq!(ledger::apply(&tx, &d1, None).unwrap_err().code(), "case_not_open");
    let d2 = decide(&base_for(ClosingClass::SiteBinding, "case-2"), &Policy::compiled(), &b, ts(T0));
    assert_eq!(ledger::apply(&tx, &d2, Some("other")).unwrap_err().code(), "case_not_open");
    assert_eq!(ledger::apply(&tx, &d2, None).unwrap_err().code(), "case_not_open");
    assert!(matches!(ledger::apply(&tx, &d2, Some("tok")).unwrap(), Applied::Closed { .. }));
    tx.commit().unwrap();
    assert_eq!(ledger::rows_for_case(&s.q.db, Loc::Attached, "case-1").unwrap().len(), 0);
    assert_eq!(state(&s, "case-2").as_deref(), Some("needs_review"));
}

#[test]
fn shadow_records_and_changes_nothing() {
    let mut s = store();
    crate::testkit::insert(&s.q, "case-1", "pending");
    let before = s.q.db.query_row("SELECT body,state,result,updated FROM events", [], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, f64>(3)?))
    });
    let f = base_for(ClosingClass::UnreviewedAfterADay, "case-1");
    let d = decide(&f, &Policy::compiled(), &all(ClassMode::Shadow), ts(T0));
    let tx = s.q.db.immediate().unwrap();
    let a = ledger::apply(&tx, &d, None).unwrap();
    assert!(matches!(a, Applied::WouldClose { recorded: ledger::Recorded::New(_), demoted: None }));
    // Deciding again records nothing new.
    assert!(matches!(ledger::apply(&tx, &d, None).unwrap(), Applied::WouldClose { recorded: ledger::Recorded::Already(_), .. }));
    tx.commit().unwrap();
    let after = s.q.db.query_row("SELECT body,state,result,updated FROM events", [], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, f64>(3)?))
    });
    assert_eq!(before.unwrap(), after.unwrap());
    let rows = ledger::rows_for_case(&s.q.db, Loc::Attached, "case-1").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, RowOutcome::WouldClose);
    assert_eq!(rows[0].ending, Ending::Incomplete);
}

#[test]
fn tripwire_hold_puts_the_class_back_to_shadow() {
    let mut s = store();
    crate::testkit::insert(&s.q, "case-1", "pending");
    let class = ClosingClass::SiteBinding;
    let mut b = board_with(class, ClassMode::Live);
    b.set(class, ClassStatus { mode: ClassMode::Live, closed_today: 0, median_14d: 0 });
    let d = decide(&base_for(class, "case-1"), &Policy::compiled(), &b, ts(T0));
    let tx = s.q.db.immediate().unwrap();
    ledger::set_mode(&tx, Loc::Attached, class, ClassMode::Live, DAY - 20, T0, "go_live").unwrap();
    assert!(matches!(ledger::apply(&tx, &d, None).unwrap(), Applied::WouldClose { demoted: Some(c), .. } if c == class));
    tx.commit().unwrap();
    assert_eq!(ledger::class_standing(&s.q.db, Loc::Attached, class).unwrap(), Some((ClassMode::Shadow, DAY)));
    assert_eq!(state(&s, "case-1").as_deref(), Some("pending"));
    let row = &ledger::rows_for_case(&s.q.db, Loc::Attached, "case-1").unwrap()[0];
    assert_eq!(row.held_by_tripwire.as_deref(), Some("tripwire_above_median"));
}

#[test]
fn a_class_live_from_a_day_still_to_come_goes_back_to_shadow() {
    let mut s = store();
    let (p, class) = (Policy::compiled(), ClosingClass::SiteBinding);
    let tx = s.q.db.immediate().unwrap();
    for (since, expected, mode, from) in [
        // It went live while the clock was a year ahead; then the clock was put right.
        (DAY + 365, ModeChange::BackToShadow("back_ledger_inconsistent"), ClassMode::Shadow, DAY),
        // It went live today.
        (DAY, ModeChange::Stay("live_and_clean"), ClassMode::Live, DAY),
    ] {
        ledger::set_mode(&tx, Loc::Attached, class, ClassMode::Live, since, T0, "go_live").unwrap();
        let (stored, since_day) = ledger::class_standing(&tx, Loc::Attached, class).unwrap().unwrap();
        let ev = ledger::class_evidence(&tx, Loc::Attached, class, since_day).unwrap();
        let change = evaluate_mode(&p, class, stored, DAY.saturating_sub(since_day), &ev, false);
        assert_eq!(change, expected);
        ledger::apply_mode_change(&tx, Loc::Attached, class, change, DAY, T0).unwrap();
        assert_eq!(ledger::class_standing(&tx, Loc::Attached, class).unwrap(), Some((mode, from)));
    }
    tx.commit().unwrap();
}

pub(super) fn record_shadow(s: &mut Store, class: ClosingClass, id: &str, at: i64) {
    let mut f = base_for(class, id);
    f.opened_at = ts(at - 2 * 86_400);
    let d = decide(&f, &Policy::compiled(), &board_with(class, ClassMode::Shadow), ts(at));
    let tx = s.q.db.immediate().unwrap();
    ledger::apply(&tx, &d, None).unwrap();
    tx.commit().unwrap();
}

#[test]
fn summary_board_evidence_and_anchor() {
    let mut s = store();
    // 14 days of shadow history for the site-binding class, 4 a day.
    for day in 0..14 {
        for n in 0..4 {
            record_shadow(&mut s, ClosingClass::SiteBinding, &format!("c-{day}-{n}"), T0 - (14 - day) * 86_400);
        }
    }
    record_shadow(&mut s, ClosingClass::UnreviewedAfterADay, "u-1", T0);
    let counts = ledger::daily_counts(&s.q.db, Loc::Attached, DAY - 14, DAY).unwrap();
    assert_eq!(counts.len(), 15);
    assert!(counts.iter().take(14).all(|c| c.count == 4 && c.class == ClosingClass::SiteBinding));
    let last = counts.last().unwrap();
    assert_eq!((last.day, last.class, last.outcome, last.count), (DAY, ClosingClass::UnreviewedAfterADay, RowOutcome::WouldClose, 1));
    assert_eq!(ledger::daily_volumes(&s.q.db, Loc::Attached, ClosingClass::SiteBinding, DAY).unwrap(), vec![4; 14]);
    let tx = s.q.db.immediate().unwrap();
    ledger::start_classes(&tx, Loc::Attached, DAY - 14, T0).unwrap();
    tx.commit().unwrap();
    let ev = ledger::class_evidence(&s.q.db, Loc::Attached, ClosingClass::SiteBinding, DAY - 14).unwrap();
    assert_eq!(ev.would_close, 56);
    assert_eq!(ev.disagreed, 0);
    let board = ledger::load_board(&s.q.db, Loc::Attached, DAY, 10).unwrap();
    assert_eq!(board.get(ClosingClass::SiteBinding).median_14d, 4);
    assert_eq!(board.get(ClosingClass::SiteBinding).mode, ClassMode::Shadow);
    // Go live and close one; it becomes an anchor for a repeat.
    let tx = s.q.db.immediate().unwrap();
    ledger::apply_mode_change(&tx, Loc::Attached, ClosingClass::SiteBinding, ModeChange::GoLive, DAY, T0).unwrap();
    tx.commit().unwrap();
    crate::testkit::insert(&s.q, "case-live", "pending");
    let board = ledger::load_board(&s.q.db, Loc::Attached, DAY, 10).unwrap();
    let f = base_for(ClosingClass::SiteBinding, "case-live");
    let d = decide(&f, &Policy::compiled(), &board, ts(T0));
    assert!(matches!(d, Decision::Closes(_)));
    let tx = s.q.db.immediate().unwrap();
    ledger::apply(&tx, &d, None).unwrap();
    tx.commit().unwrap();
    assert_eq!(ledger::load_board(&s.q.db, Loc::Attached, DAY, 10).unwrap().get(ClosingClass::SiteBinding).closed_today, 1);
    let a = ledger::find_anchor(&s.q.db, Loc::Attached, "asset-a", 5501, &f.addresses.key(), ts(T0 + 60), policy::REPEAT_WINDOW_SECS)
        .unwrap()
        .unwrap();
    assert_eq!(a.case_id.as_str(), "case-live");
    assert_eq!(a.basis, AnchorBasis::ClosedBy(ClosingClass::SiteBinding));
    let mut repeat = clean("case-repeat");
    repeat.anchor = Some(a);
    assert!(matches!(
        decide(&repeat, &Policy::compiled(), &board_with(ClosingClass::RepeatOfClosed, ClassMode::Live), ts(T0 + 60)),
        Decision::Closes(_)
    ));
    // Too late, wrong machine, or shadow-only rows: no anchor.
    assert!(ledger::find_anchor(&s.q.db, Loc::Attached, "asset-a", 5501, &f.addresses.key(), ts(T0 + 8 * 86_400), policy::REPEAT_WINDOW_SECS).unwrap().is_none());
    assert!(ledger::find_anchor(&s.q.db, Loc::Attached, "asset-b", 5501, &f.addresses.key(), ts(T0 + 60), policy::REPEAT_WINDOW_SECS).unwrap().is_none());
    assert!(ledger::find_anchor(&s.q.db, Loc::Attached, "asset-a", 5501, &f.addresses.key(), ts(T0 - 86_400), policy::REPEAT_WINDOW_SECS).unwrap().is_none());
    // Prune keeps at least 35 days.
    let tx = s.q.db.immediate().unwrap();
    assert!(ledger::prune(&tx, Loc::Attached, DAY, 34).is_err());
    assert_eq!(ledger::prune(&tx, Loc::Attached, DAY + 40, 35).unwrap(), 14 * 4 + 2);
    tx.commit().unwrap();
}

#[test]
fn reopen_undoes_a_closing_and_counts_against_the_class() {
    let mut s = store();
    crate::testkit::insert(&s.q, "case-1", "pending");
    crate::testkit::insert(&s.q, "case-2", "pending");
    let class = ClosingClass::UnreviewedAfterADay;
    let b = board_with(class, ClassMode::Live);
    let tx = s.q.db.immediate().unwrap();
    ledger::set_mode(&tx, Loc::Attached, class, ClassMode::Live, DAY - 30, T0, "go_live").unwrap();
    for id in ["case-1", "case-2"] {
        let d = decide(&base_for(class, id), &Policy::compiled(), &b, ts(T0));
        assert!(matches!(ledger::apply(&tx, &d, None).unwrap(), Applied::Closed { .. }));
    }
    tx.commit().unwrap();
    assert_eq!(state(&s, "case-1").as_deref(), Some("incomplete"));
    let tx = s.q.db.immediate().unwrap();
    assert!(matches!(ledger::reopen(&tx, "case-1", ts(T0 + 100), "owner tapped reopen").unwrap(), Reopened::Reopened { .. }));
    assert_eq!(ledger::reopen(&tx, "case-1", ts(T0 + 100), "again").unwrap_err().code(), "case_already_reopened");
    assert_eq!(ledger::reopen(&tx, "nope", ts(T0 + 100), "x").unwrap_err().code(), "case_not_closed_automatically");
    tx.commit().unwrap();
    assert_eq!(state(&s, "case-1").as_deref(), Some("pending"));
    assert!(crate::queue::hot_get(&s.q.db, "case-1").unwrap().result.is_none());
    assert_eq!(ledger::class_standing(&s.q.db, Loc::Attached, class).unwrap(), Some((ClassMode::Shadow, DAY)));
    assert!(ledger::was_reopened(&s.q.db, Loc::Attached, "case-1").unwrap());
    assert!(!ledger::was_reopened(&s.q.db, Loc::Attached, "case-2").unwrap());
    let ev = ledger::class_evidence(&s.q.db, Loc::Attached, class, DAY).unwrap();
    assert_eq!(ev.disagreed, 1);
    // A reopened case never closes by itself again.
    let mut f = base_for(class, "case-1");
    f.reopened_before = ledger::was_reopened(&s.q.db, Loc::Attached, "case-1").unwrap();
    assert!(matches!(decide(&f, &Policy::compiled(), &all(ClassMode::Live), ts(T0 + 200)), Decision::StaysOpen(_)));
    // After the case has left the working store, the caller must open a new case.
    s.q.db.execute("DELETE FROM events WHERE id='case-2'", []).unwrap();
    let tx = s.q.db.immediate().unwrap();
    assert!(matches!(ledger::reopen(&tx, "case-2", ts(T0 + 300), "late").unwrap(), Reopened::NotInWorkingStore { .. }));
    tx.commit().unwrap();
}

fn fill_day(s: &mut Store, per_class: usize) {
    for class in [ClosingClass::SiteBinding, ClosingClass::ModelExpected] {
        for n in 0..per_class {
            record_shadow(s, class, &format!("{}-{n}", class.code()), T0);
        }
    }
}

fn pick(seed: u64, per_class: usize) -> Vec<String> {
    let mut s = store();
    fill_day(&mut s, per_class);
    let tx = s.q.db.immediate().unwrap();
    let out = sampling::sample_day(&tx, Loc::Attached, DAY, seed, &Policy::compiled()).unwrap();
    tx.commit().unwrap();
    out.into_iter().map(|r| r.case_id).collect()
}

#[test]
fn sampling_bounds_determinism_and_weighting() {
    let a = pick(42, 30);
    assert_eq!(a.len(), policy::SAMPLES_PER_DAY as usize);
    assert_eq!(a, pick(42, 30), "same seed, same ledger, same sample");
    let mut uniq = a.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), a.len());
    assert!(pick(1, 2).len() == 4, "fewer rows than the limit: all of them");
    // Weighted towards the model class (weight 8 against 1).
    let mut model = 0;
    let mut total = 0;
    let mut s = store();
    fill_day(&mut s, 30);
    for seed in 0..40_u64 {
        let tx = s.q.db.immediate().unwrap();
        tx.execute("UPDATE closings.auto_outcomes SET sampled_day=NULL", []).unwrap();
        for r in sampling::sample_day(&tx, Loc::Attached, DAY, seed, &Policy::compiled()).unwrap() {
            total += 1;
            if r.class == ClosingClass::ModelExpected {
                model += 1;
            }
        }
        drop(tx);
    }
    assert!(model * 10 > total * 7, "model class picked {model} of {total}");
}

#[test]
fn sampling_is_idempotent_per_day_and_never_repeats_a_case() {
    let mut s = store();
    fill_day(&mut s, 3);
    let p = Policy::compiled();
    let tx = s.q.db.immediate().unwrap();
    let first = sampling::sample_day(&tx, Loc::Attached, DAY, 7, &p).unwrap();
    let again = sampling::sample_day(&tx, Loc::Attached, DAY, 99, &p).unwrap();
    tx.commit().unwrap();
    assert_eq!(first.iter().map(|r| r.seq).collect::<Vec<_>>(), again.iter().map(|r| r.seq).collect::<Vec<_>>());
    // The same cases recorded again the next day (as closings) are not sampled again.
    let sampled: Vec<String> = first.iter().map(|r| r.case_id.clone()).collect();
    for id in &sampled {
        crate::testkit::insert(&s.q, id, "pending");
        let class = ClosingClass::parse(id.rsplit_once('-').unwrap().0).unwrap();
        let d = decide(&base_for(class, id), &p, &board_with(class, ClassMode::Live), ts(T0 + 86_400));
        let tx = s.q.db.immediate().unwrap();
        ledger::apply(&tx, &d, None).unwrap();
        tx.commit().unwrap();
    }
    let tx = s.q.db.immediate().unwrap();
    let next = sampling::sample_day(&tx, Loc::Attached, DAY + 1, 7, &p).unwrap();
    tx.commit().unwrap();
    assert!(next.is_empty(), "{next:?}");
    let mut big = Policy::compiled();
    big.samples_per_day = 20;
    let tx = s.q.db.immediate().unwrap();
    assert!(sampling::sample_day(&tx, Loc::Attached, DAY - 1, 7, &big).unwrap().is_empty());
    drop(tx);
    assert!(sampling::sample_day(&s.q.db, Loc::Attached, DAY, 7, &p).is_err(), "needs a transaction");
}

#[test]
fn reviews_agree_disagree_and_reopen() {
    let mut s = store();
    crate::testkit::insert(&s.q, "case-c", "pending");
    let class = ClosingClass::SiteBinding;
    let tx = s.q.db.immediate().unwrap();
    ledger::set_mode(&tx, Loc::Attached, class, ClassMode::Live, DAY - 30, T0, "go_live").unwrap();
    let d = decide(&base_for(class, "case-c"), &Policy::compiled(), &board_with(class, ClassMode::Live), ts(T0));
    let Applied::Closed { seq: closed } = ledger::apply(&tx, &d, None).unwrap() else { panic!() };
    let d = decide(&base_for(class, "case-w"), &Policy::compiled(), &board_with(class, ClassMode::Shadow), ts(T0));
    let Applied::WouldClose { recorded, .. } = ledger::apply(&tx, &d, None).unwrap() else { panic!() };
    let d = decide(&base_for(class, "case-a"), &Policy::compiled(), &board_with(class, ClassMode::Shadow), ts(T0));
    let Applied::WouldClose { recorded: agreed, .. } = ledger::apply(&tx, &d, None).unwrap() else { panic!() };
    tx.commit().unwrap();

    let tx = s.q.db.immediate().unwrap();
    assert_eq!(sampling::record_review(&tx, agreed.seq(), Review::Agree, ts(T0 + 10)).unwrap(), AfterReview::Nothing);
    assert_eq!(
        sampling::record_review(&tx, agreed.seq(), Review::Disagree, ts(T0 + 10)).unwrap_err().code(),
        "ledger_row_already_reviewed"
    );
    // Disagreeing with a closing reopens the case and sends the live class back to shadow.
    let r = sampling::record_review(&tx, closed, Review::Disagree, ts(T0 + 86_400)).unwrap();
    assert!(matches!(r, AfterReview::Reopened(c, Reopened::Reopened { .. }) if c == class));
    tx.commit().unwrap();
    assert_eq!(state(&s, "case-c").as_deref(), Some("pending"));
    assert_eq!(ledger::class_standing(&s.q.db, Loc::Attached, class).unwrap(), Some((ClassMode::Shadow, DAY + 1)));
    // Disagreeing with a would-close restarts the shadow period.
    let tx = s.q.db.immediate().unwrap();
    let r = sampling::record_review(&tx, recorded.seq(), Review::Disagree, ts(T0 + 2 * 86_400)).unwrap();
    assert_eq!(r, AfterReview::ShadowRestarted(class));
    tx.commit().unwrap();
    assert_eq!(ledger::class_standing(&s.q.db, Loc::Attached, class).unwrap(), Some((ClassMode::Shadow, DAY + 2)));
    let ev = ledger::class_evidence(&s.q.db, Loc::Attached, class, DAY).unwrap();
    assert_eq!((ev.agreed, ev.disagreed), (1, 2));
    let counts = ledger::daily_counts(&s.q.db, Loc::Attached, DAY, DAY).unwrap();
    let closed_line = counts.iter().find(|c| c.outcome == RowOutcome::Closed).unwrap();
    assert_eq!((closed_line.reopened, closed_line.disagreed), (1, 1));
    let tx = s.q.db.immediate().unwrap();
    assert!(sampling::record_review(&tx, 9_999, Review::Agree, ts(T0)).is_err());
}

#[test]
fn prune_keeps_the_never_again_marks_and_samples_awaiting_a_check() {
    let mut s = store();
    for id in ["case-1", "case-2"] {
        crate::testkit::insert(&s.q, id, "pending");
    }
    let class = ClosingClass::UnreviewedAfterADay;
    let shadow = ClosingClass::SiteBinding;
    let tx = s.q.db.immediate().unwrap();
    ledger::set_mode(&tx, Loc::Attached, class, ClassMode::Live, DAY - 30, T0, "go_live").unwrap();
    for id in ["case-1", "case-2"] {
        let d = decide(&base_for(class, id), &Policy::compiled(), &board_with(class, ClassMode::Live), ts(T0));
        assert!(matches!(ledger::apply(&tx, &d, None).unwrap(), Applied::Closed { .. }));
    }
    let mut seqs = Vec::new();
    for id in ["case-w", "case-s", "case-o"] {
        let d = decide(&base_for(shadow, id), &Policy::compiled(), &board_with(shadow, ClassMode::Shadow), ts(T0));
        let Applied::WouldClose { recorded, .. } = ledger::apply(&tx, &d, None).unwrap() else { panic!() };
        seqs.push(recorded.seq());
    }
    tx.commit().unwrap();
    // case-1 closed and reopened; case-w's would-close disagreed with; case-s sampled and
    // still waiting for its check; case-2 and case-o ordinary.
    let tx = s.q.db.immediate().unwrap();
    ledger::reopen(&tx, "case-1", ts(T0 + 100), "owner tapped reopen").unwrap();
    sampling::record_review(&tx, seqs[0], Review::Disagree, ts(T0 + 200)).unwrap();
    tx.execute("UPDATE closings.auto_outcomes SET sampled_day=?1 WHERE seq=?2", rusqlite::params![DAY, seqs[1]]).unwrap();
    tx.commit().unwrap();
    let rows = |s: &Store, id: &str| ledger::rows_for_case(&s.q.db, Loc::Attached, id).unwrap().len();
    // Forty days later the ordinary rows go; the marks and the waiting sample stay.
    let tx = s.q.db.immediate().unwrap();
    assert_eq!(ledger::prune(&tx, Loc::Attached, DAY + 40, 35).unwrap(), 2);
    tx.commit().unwrap();
    assert!(ledger::was_reopened(&s.q.db, Loc::Attached, "case-1").unwrap(), "the reopened mark survives a prune");
    assert!(ledger::was_reopened(&s.q.db, Loc::Attached, "case-w").unwrap(), "a disagreement survives a prune");
    assert_eq!((rows(&s, "case-2"), rows(&s, "case-o"), rows(&s, "case-s")), (0, 0, 1));
    // The reopened case still never closes by itself again.
    let mut f = base_for(class, "case-1");
    f.reopened_before = ledger::was_reopened(&s.q.db, Loc::Attached, "case-1").unwrap();
    assert!(matches!(decide(&f, &Policy::compiled(), &all(ClassMode::Live), ts(T0 + 41 * 86_400)), Decision::StaysOpen(_)));
    // A sample never checked goes after a year; the marks never go.
    let tx = s.q.db.immediate().unwrap();
    assert_eq!(ledger::prune(&tx, Loc::Attached, DAY + ledger::SAMPLE_CHECK_KEEP_DAYS + 1, 35).unwrap(), 1);
    tx.commit().unwrap();
    assert_eq!((rows(&s, "case-1"), rows(&s, "case-w"), rows(&s, "case-s")), (1, 1, 0));
    let size = ledger::size(&s.q.db, Loc::Attached).unwrap();
    assert_eq!((size.rows, size.never_again_rows, size.awaiting_check_rows), (2, 2, 0));
}

#[test]
fn anchor_text_is_checked_like_every_other_fact() {
    for (asset, key) in [("asset\u{202e}a", None), ("asset-a", Some("k\u{200b}")), ("", None), ("asset a", None)] {
        let mut f = base_for(ClosingClass::RepeatOfClosed, "case-x");
        let a = f.anchor.as_mut().unwrap();
        a.asset_id = asset.into();
        if let Some(k) = key { a.address_key = k.into(); }
        assert!(f.check().is_err(), "{asset:?} {key:?}");
        assert!(matches!(decide(&f, &Policy::compiled(), &all(ClassMode::Live), ts(T0)), Decision::StaysOpen(_)));
    }
    assert!(base_for(ClosingClass::RepeatOfClosed, "case-x").check().is_ok());
}
