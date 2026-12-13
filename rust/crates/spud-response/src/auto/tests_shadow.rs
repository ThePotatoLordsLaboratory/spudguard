//! Tests of what counts against a class in shadow: which verdicts disagree, which agree, what
//! a limit does, what restarts the shadow period, the second corroboration route, pruning and
//! the progress read.

use super::*;
use crate::auto::policy::{ClassEvidence, ModeChange, SiteSettings, evaluate_mode};

/// A reviewer's verdict as the manager maps one today: a large model, high confidence unless
/// said otherwise, no proposed action (the contract has no member for one).
fn reviewer(name: &str, says: Says, confidence: Confidence) -> Verdict {
    Verdict {
        model: name.into(),
        version: "1".into(),
        role: ModelRole::Large,
        says,
        confidence,
        proposes: None,
        seen_digest: digest(),
    }
}

/// A sure verdict from a large model that proposes `class` (`Says::DoNotAct` is given at
/// medium confidence, so it is a doubt of its own).
fn proposing(name: &str, says: Says, class: ActionClass) -> Verdict {
    let confidence = if says == Says::DoNotAct { Confidence::Medium } else { Confidence::High };
    Verdict { proposes: Some(class), ..reviewer(name, says, confidence) }
}

fn shadow_block() -> World {
    let mut w = World::acting(ActionClass::BlockAddress);
    w.board = ClassBoard::start();
    w
}

#[test]
fn each_verdict_has_one_meaning_for_an_action() {
    let block = ActionClass::BlockAddress;
    let suspicious = reviewer("m", Says::Act, Confidence::High);
    assert_eq!(stance(&suspicious, block), Stance::Neither);
    for c in [Confidence::Low, Confidence::Medium, Confidence::High] {
        assert_eq!(stance(&reviewer("m", Says::Unsure, c), block), Stance::Neither, "needs review, unsure, abstained");
        assert_eq!(stance(&reviewer("m", Says::Act, c), block), Stance::Neither, "suspicious proposes nothing");
    }
    assert_eq!(stance(&reviewer("m", Says::DoNotAct, Confidence::High), block), Stance::Disagrees);
    assert_eq!(stance(&reviewer("m", Says::DoNotAct, Confidence::Medium), block), Stance::Doubts);
    assert_eq!(stance(&reviewer("m", Says::DoNotAct, Confidence::Low), block), Stance::Doubts);
    // Only an explicit, sure proposal of exactly this class by a large or decision model agrees.
    for class in [ActionClass::RestrictGuest, ActionClass::IsolateGuest] {
        assert_eq!(stance(&verdict("m", ModelRole::Large, class), class), Stance::Agrees);
        assert_eq!(stance(&verdict("m", ModelRole::Decision, class), class), Stance::Agrees);
        assert_eq!(stance(&verdict("m", ModelRole::Small, class), class), Stance::Neither);
        let mut unsure = verdict("m", ModelRole::Decision, class);
        unsure.confidence = Confidence::Medium;
        assert_eq!(stance(&unsure, class), Stance::Neither);
        // Choosing another class stops this one, as a doubt: never a disagreement.
        assert_eq!(stance(&verdict("m", ModelRole::Decision, ActionClass::BlockAddress), class), Stance::Doubts);
    }
    for s in [Stance::Agrees, Stance::Disagrees, Stance::Doubts, Stance::Neither] {
        assert!(spud_proto::Rejected::is_valid_code(s.code()));
    }
}

/// The stance function as it was before a proposal of another class became a doubt, pinned
/// here so the tests can show that "stops this action now" did not change.
fn old_stance(v: &Verdict, class: ActionClass) -> Stance {
    if v.proposes.is_some_and(|p| p != class) {
        return Stance::Disagrees;
    }
    match v.says {
        Says::DoNotAct if v.confidence == Confidence::High => Stance::Disagrees,
        Says::DoNotAct => Stance::Doubts,
        Says::Act if v.role != ModelRole::Small && v.confidence == Confidence::High && v.proposes == Some(class) => {
            Stance::Agrees
        }
        Says::Act | Says::Unsure => Stance::Neither,
    }
}

/// Whether the stance stops the action (the old and the new function must agree on this).
fn stops(s: Stance) -> bool {
    matches!(s, Stance::Disagrees | Stance::Doubts)
}

#[test]
fn a_proposal_of_another_class_is_a_doubt_with_its_own_reason() {
    let block = ActionClass::BlockAddress;
    for says in [Says::Act, Says::Unsure, Says::DoNotAct] {
        for confidence in [Confidence::Low, Confidence::Medium, Confidence::High] {
            for role in [ModelRole::Small, ModelRole::Large, ModelRole::Decision] {
                let v = Verdict { role, proposes: Some(ActionClass::IsolateGuest), ..reviewer("m", says, confidence) };
                let sure_harmless = says == Says::DoNotAct && confidence == Confidence::High;
                let want = if sure_harmless { Stance::Disagrees } else { Stance::Doubts };
                assert_eq!(stance(&v, block), want, "{v:?}");
            }
        }
    }
    // It stops the action now, with the new reason and no other.
    for says in [Says::Act, Says::Unsure] {
        let mut w = shadow_block();
        w.verdicts = vec![proposing("m", says, ActionClass::IsolateGuest)];
        assert_eq!(card_reasons(&w.decide()), vec![Reason::ModelOtherProposal]);
        // Also when it saw older evidence, as a disagreement does.
        w.verdicts[0].seen_digest = spud_proto::digest::sha256_hex(b"older");
        assert_eq!(card_reasons(&w.decide()), vec![Reason::ModelOtherProposal]);
        // And on a live board.
        w.board = live_board();
        assert_eq!(card_reasons(&w.decide()), vec![Reason::ModelOtherProposal]);
    }
    // A sure "expected activity" is still a disagreement, with or without a proposal of none.
    let mut w = shadow_block();
    w.verdicts = vec![reviewer("m", Says::DoNotAct, Confidence::High)];
    assert_eq!(card_reasons(&w.decide()), vec![Reason::ModelDissent]);
    w.verdicts = vec![Verdict { proposes: Some(ActionClass::IsolateGuest), ..reviewer("m", Says::DoNotAct, Confidence::High) }];
    assert_eq!(card_reasons(&w.decide()), vec![Reason::ModelDissent]);
    // A verdict that proposes exactly this class and meets the agreeing rules still agrees,
    // and one that proposes nothing and says suspicious is still neither.
    for class in [ActionClass::RestrictGuest, ActionClass::IsolateGuest] {
        assert_eq!(stance(&verdict("m", ModelRole::Decision, class), class), Stance::Agrees);
        assert!(matches!(World::acting(class).decide(), Decision::ActNow(_)));
    }
    assert_eq!(stance(&reviewer("m", Says::Act, Confidence::High), block), Stance::Neither);
    assert_eq!(stance(&reviewer("m", Says::Unsure, Confidence::High), block), Stance::Neither);
}

#[test]
fn the_stance_stops_exactly_where_it_stopped_before() {
    let says = [Says::Act, Says::Unsure, Says::DoNotAct];
    let confidences = [Confidence::Low, Confidence::Medium, Confidence::High];
    let roles = [ModelRole::Small, ModelRole::Large, ModelRole::Decision];
    let proposals: Vec<Option<ActionClass>> = std::iter::once(None).chain(ActionClass::ALL.into_iter().map(Some)).collect();
    for class in ActionClass::ALL {
        for s in says {
            for c in confidences {
                for r in roles {
                    for p in &proposals {
                        let v = Verdict { role: r, proposes: *p, ..reviewer("m", s, c) };
                        let (old, new) = (old_stance(&v, class), stance(&v, class));
                        assert_eq!(stops(old), stops(new), "{v:?} for {class:?}");
                        assert_eq!(old == Stance::Agrees, new == Stance::Agrees, "{v:?} for {class:?}");
                        assert_eq!(old == Stance::Neither, new == Stance::Neither, "{v:?} for {class:?}");
                        // The only change: a disagreement that was not a sure "expected" is a doubt.
                        if old != new {
                            assert_eq!((old, new), (Stance::Disagrees, Stance::Doubts));
                            assert!(p.is_some_and(|x| x != class) && !(s == Says::DoNotAct && c == Confidence::High));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn a_reviewed_block_with_a_suspicious_verdict_still_would_act() {
    for v in [
        reviewer("m", Says::Act, Confidence::High),
        reviewer("m", Says::Act, Confidence::Low),
        reviewer("m", Says::Unsure, Confidence::High),
    ] {
        let mut w = shadow_block();
        w.verdicts = vec![v.clone()];
        assert!(matches!(w.decide(), Decision::WouldAct(_)), "{v:?}");
    }
    // Harmless with high confidence: a disagreement. Harmless, less sure: stopped, not one.
    let mut w = shadow_block();
    w.verdicts = vec![reviewer("m", Says::DoNotAct, Confidence::High)];
    assert_eq!(card_reasons(&w.decide()), vec![Reason::ModelDissent]);
    w.verdicts = vec![reviewer("m", Says::DoNotAct, Confidence::Medium)];
    assert_eq!(card_reasons(&w.decide()), vec![Reason::ModelDoubt]);
    // A model that looked at older evidence and disagrees still stops it.
    let mut old = reviewer("m", Says::DoNotAct, Confidence::High);
    old.seen_digest = spud_proto::digest::sha256_hex(b"older");
    w.verdicts = vec![old];
    assert_eq!(card_reasons(&w.decide()), vec![Reason::ModelDissent]);
}

#[test]
fn restrict_and_isolate_are_never_satisfied_by_the_absence_of_dissent() {
    for class in [ActionClass::RestrictGuest, ActionClass::IsolateGuest] {
        let base = World::acting(class);
        let mut silent = base.clone();
        silent.verdicts.clear();
        // Every verdict the contract can carry today: none proposes an action.
        let mut today = base.clone();
        today.verdicts = vec![reviewer("a", Says::Act, Confidence::High), {
            let mut d = reviewer("b", Says::Act, Confidence::High);
            d.role = ModelRole::Decision;
            d
        }];
        for w in [silent, today] {
            for board in [live_board(), ClassBoard::start()] {
                let mut w = w.clone();
                w.board = board;
                assert_eq!(card_reasons(&w.decide()), vec![Reason::TooFewModels], "{class:?}");
            }
        }
        // Two different models that propose exactly this class, one the decision model.
        assert!(matches!(base.decide(), Decision::ActNow(_)));
    }
}

fn two_source_evidence(failures: u32) -> Evidence {
    let item = |source: &str| EvidenceItem {
        kind: SourceKind::HostRecord,
        machine: Some(MACHINE.into()),
        authenticated: Fact::Yes,
        source: source.into(),
        names_address: Some(outside()),
    };
    Evidence {
        items: vec![item("login"), item("journal")],
        failures: Some(AddressFailures {
            address: outside(),
            failures,
            distinct_accounts: 1,
            first_at: NOW - 60,
            last_at: NOW - 5,
        }),
    }
}

#[test]
fn the_second_corroboration_route_is_refused_unless_the_policy_switches_it_on() {
    assert!(!Policy::compiled().block_by_independent_sources());
    assert!(!Policy::for_site(&SiteSettings::default()).unwrap().block_by_independent_sources());
    let mut w = World::acting(ActionClass::BlockAddress);
    // Both facts offered: two sources, but only three failures from one account.
    w.evidence = two_source_evidence(3);
    assert_eq!(card_reasons(&w.decide()), vec![Reason::EvidenceNotCorroborated]);
    w.policy = Policy::for_site(&SiteSettings { block_by_independent_sources: true, ..Default::default() }).unwrap();
    assert!(matches!(w.decide(), Decision::ActNow(_)));
    // Switched on, it still needs the failure counts' time to be fresh.
    w.evidence.failures = None;
    assert_eq!(card_reasons(&w.decide()), vec![Reason::EvidenceStale]);
    // The threshold alone corroborates either way.
    let mut w = World::acting(ActionClass::BlockAddress);
    w.evidence = two_source_evidence(20);
    w.evidence.failures.as_mut().unwrap().distinct_accounts = 2;
    w.evidence.items.truncate(1);
    assert!(matches!(w.decide(), Decision::ActNow(_)));
}

#[test]
fn a_limit_is_not_trouble_but_everything_on_the_list_is() {
    let p = Policy::compiled();
    let class = ActionClass::BlockAddress;
    let limited = ClassEvidence { would_act: 3, caps_tripped: 2, ..Default::default() };
    assert_eq!(limited.first_trouble(), None);
    assert_eq!(evaluate_mode(&p, class, ClassMode::Shadow, 3, &limited, true), ModeChange::Stay("shadow_too_short"));
    // A card stopped by a limit still says so, so the caller can count it.
    let mut w = shadow_block();
    w.counts.today_on_target = Some(1);
    let Decision::Card(c) = w.decide() else { panic!() };
    assert!(c.trips_class && c.reasons == vec![Reason::CapTargetDay]);
}

#[cfg(feature = "desk")]
mod ledger_side {
    use super::*;
    use crate::auto::ledger::{self, Applied, Counted, EventKind, Loc};
    use rusqlite::params;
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

    const DAY: i64 = 86_400;
    const BLOCK: ActionClass = ActionClass::BlockAddress;

    /// Twenty would-acts in shadow, one a day from `NOW`.
    fn twenty_would_acts(db: &mut spud_store::Db) {
        for i in 0..20i64 {
            let tx = db.immediate().unwrap();
            let mut w = shadow_block();
            w.now = NOW + i * DAY;
            w.case.case_id = format!("case-{i}");
            if let Some(f) = w.evidence.failures.as_mut() {
                f.first_at += i * DAY;
                f.last_at += i * DAY;
            }
            assert!(matches!(ledger::begin(&tx, Loc::Main, &format!("r{i}"), &w.decide(), w.now, None).unwrap(), Applied::WouldAct { .. }));
            tx.commit().unwrap();
        }
    }

    /// What the manager does when a case ends with a reviewer's verdict: run the model check
    /// again with only that verdict and record a disagreement when the check says one.
    fn after_review(tx: &rusqlite::Connection, case_id: &str, v: &Verdict, at: i64) -> bool {
        let mut w = shadow_block();
        w.case.case_id = case_id.into();
        w.case.protected = Fact::NotSupplied;
        w.case.eligible = Fact::NotSupplied;
        w.case.threat_ongoing = Fact::NotSupplied;
        w.case.reopened_before = Fact::NotSupplied;
        w.evidence = Evidence::default();
        w.addresses = SiteAddresses::default();
        w.counts = CapCounts::default();
        w.verdicts = vec![v.clone()];
        let dissent = matches!(w.decide(), Decision::Card(c) if c.reasons.contains(&Reason::ModelDissent));
        if dissent {
            ledger::record_event(tx, Loc::Main, BLOCK, EventKind::Disagreement, at, "model_disagreed_after").unwrap();
        }
        dissent
    }

    #[test]
    fn reviewed_would_acts_promote_unless_a_reviewer_says_harmless_with_high_confidence() {
        let day30 = (ledger::day_of(NOW) + 30) * DAY + 10;
        for (v, promoted) in [
            (reviewer("m", Says::Act, Confidence::High), true),
            (reviewer("m", Says::Unsure, Confidence::Medium), true),
            (reviewer("m", Says::DoNotAct, Confidence::Medium), true),
            (reviewer("m", Says::DoNotAct, Confidence::High), false),
            (proposing("m", Says::Act, ActionClass::IsolateGuest), true),
            (proposing("m", Says::DoNotAct, ActionClass::IsolateGuest), true),
            (proposing("m", Says::Unsure, ActionClass::RestrictGuest), true),
        ] {
            let s = Store::new();
            let mut db = s.open();
            twenty_would_acts(&mut db);
            let tx = db.immediate().unwrap();
            for i in 0..20i64 {
                assert_eq!(after_review(&tx, &format!("case-{i}"), &v, NOW + i * DAY + 60), !promoted);
            }
            let change = ledger::evaluate_and_apply(&tx, Loc::Main, &Policy::compiled(), BLOCK, day30, true).unwrap();
            if promoted {
                assert_eq!(change, ModeChange::GoLive("live_by_outcomes"), "{v:?}");
            } else {
                assert_eq!(change, ModeChange::RestartShadow("shadow_disagreement"), "{v:?}");
            }
            tx.commit().unwrap();
        }
    }

    /// A shadow block case at day offset `i` that a model's other-class proposal stops: the
    /// card is handed to the ledger, which counts it.
    fn other_proposal_card(tx: &rusqlite::Connection, i: i64) {
        let mut w = shadow_block();
        w.case.case_id = format!("case-o{i}");
        w.verdicts = vec![proposing("m", Says::Act, ActionClass::IsolateGuest)];
        let d = w.decide();
        assert_eq!(card_reasons(&d), vec![Reason::ModelOtherProposal]);
        assert_eq!(ledger::begin(tx, Loc::Main, &format!("o{i}"), &d, w.now + i, None).unwrap(), Applied::Card);
    }

    #[test]
    fn models_proposing_another_response_are_counted_and_never_restart_the_period() {
        let s = Store::new();
        let mut db = s.open();
        twenty_would_acts(&mut db);
        let tx = db.immediate().unwrap();
        let start = ledger::modes(&tx, Loc::Main).unwrap().1[BLOCK.index()];
        for i in 0..50 {
            other_proposal_card(&tx, i);
        }
        let day30 = (ledger::day_of(NOW) + 30) * DAY + 10;
        let p = Policy::compiled();
        let pr = ledger::progress(&tx, Loc::Main, &p, BLOCK, day30, true).unwrap();
        assert_eq!(pr.evidence.models_proposed_other, 50);
        assert_eq!(pr.evidence.disagreements, 0);
        assert_eq!(pr.trouble, None);
        // Counted for this class alone.
        for c in ActionClass::ALL.into_iter().filter(|c| *c != BLOCK) {
            let other = ledger::progress(&tx, Loc::Main, &p, c, day30, true).unwrap();
            assert_eq!(other.evidence.models_proposed_other, 0, "{c:?}");
        }
        assert_eq!(ledger::evaluate_and_apply(&tx, Loc::Main, &p, BLOCK, day30, true).unwrap(), ModeChange::GoLive("live_by_outcomes"));
        assert_eq!(ledger::modes(&tx, Loc::Main).unwrap().1[BLOCK.index()], ledger::day_of(day30));
        assert!(start < ledger::day_of(day30));
        tx.commit().unwrap();
    }

    #[test]
    fn models_proposing_another_response_do_not_send_a_live_class_back() {
        let s = Store::new();
        let mut db = s.open();
        let tx = db.immediate().unwrap();
        let today = ledger::day_of(NOW);
        ledger::set_mode(&tx, Loc::Main, BLOCK, ClassMode::Live, today, NOW, "test").unwrap();
        for i in 0..30 {
            other_proposal_card(&tx, i);
        }
        let p = Policy::compiled();
        assert_eq!(ledger::progress(&tx, Loc::Main, &p, BLOCK, NOW + 2000, true).unwrap().evidence.models_proposed_other, 30);
        assert_eq!(ledger::evaluate_and_apply(&tx, Loc::Main, &p, BLOCK, NOW + 2000, true).unwrap(), ModeChange::Stay("live_and_clean"));
        assert_eq!(ledger::modes(&tx, Loc::Main).unwrap().0.mode(&p, BLOCK), ClassMode::Live);
        // A sure "expected activity" afterwards still sends it back.
        ledger::record_event(&tx, Loc::Main, BLOCK, EventKind::Disagreement, NOW + 2001, "x").unwrap();
        assert!(matches!(
            ledger::evaluate_and_apply(&tx, Loc::Main, &p, BLOCK, NOW + 2002, true).unwrap(),
            ModeChange::BackToShadow("back_disagreement")
        ));
        tx.commit().unwrap();
    }

    #[test]
    fn a_waiting_request_that_ends_on_another_proposal_is_counted_too() {
        let s = Store::new();
        let mut db = s.open();
        let tx = db.immediate().unwrap();
        // A request waiting for the owner (restrict has a wait), then a model proposes more.
        let class = ActionClass::RestrictGuest;
        let mut w = World::acting(class);
        w.asked_at = Some(NOW);
        w.now = NOW;
        let first = w.decide();
        assert!(matches!(first, Decision::AskOwner { .. }), "{first:?}");
        assert!(matches!(ledger::begin(&tx, Loc::Main, "w1", &first, NOW, None).unwrap(), Applied::Waiting { .. }));
        w.verdicts.push(proposing("third", Says::Act, ActionClass::IsolateGuest));
        w.now = NOW + 10;
        let d = w.decide();
        assert!(card_reasons(&d).contains(&Reason::ModelOtherProposal));
        assert!(matches!(ledger::advance(&tx, Loc::Main, "w1", &d, NOW + 10, None).unwrap(), Applied::Ended { .. }));
        let pr = ledger::progress(&tx, Loc::Main, &Policy::compiled(), class, NOW + 20, true).unwrap();
        assert_eq!((pr.evidence.models_proposed_other, pr.evidence.disagreements), (1, 0));
        tx.commit().unwrap();
    }

    #[test]
    fn a_version_2_ledger_is_migrated_to_version_3_with_every_event_kept() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = spud_store::DbPath::new(dir.path().join("actions.sqlite")).unwrap();
        let mut db = spud_store::open_rw(&path, &ledger::open_options()).unwrap();
        assert_eq!(spud_store::migrate::migrate(&mut db, &ledger::MIGRATIONS[..2], NOW as f64).unwrap(), vec![1, 2]);
        {
            let tx = db.immediate().unwrap();
            for (kind, at) in [(EventKind::Disagreement, NOW), (EventKind::CapTripped, NOW + 1), (EventKind::LedgerInconsistent, NOW + 2)] {
                ledger::record_event(&tx, Loc::Main, BLOCK, kind, at, "old").unwrap();
            }
            // The old file cannot take the new kind.
            assert!(ledger::record_event(&tx, Loc::Main, BLOCK, EventKind::ModelProposedOther, NOW, "x").is_err());
            tx.commit().unwrap();
        }
        // An older build refuses the file once it is at version 3.
        db.close().unwrap();
        assert_eq!(ledger::prepare_file(&path, NOW).unwrap(), vec![3]);
        let mut db = spud_store::open_rw(&path, &ledger::open_options()).unwrap();
        ledger::verify(&db, Loc::Main).unwrap();
        let tx = db.immediate().unwrap();
        let kinds: Vec<String> =
            tx.prepare("SELECT kind FROM action_class_events ORDER BY seq").unwrap().query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
        assert_eq!(kinds, ["disagreement", "cap_tripped", "ledger_inconsistent"]);
        ledger::record_event(&tx, Loc::Main, BLOCK, EventKind::ModelProposedOther, NOW + 3, "x").unwrap();
        let ev = ledger::evidence(&tx, Loc::Main, BLOCK, 0).unwrap();
        assert_eq!((ev.disagreements, ev.models_proposed_other), (1, 1));
        // A build that knows only versions 1 and 2 refuses the file.
        let known = ledger::MIGRATIONS[..2].len();
        let rows: i64 = tx.query_row("SELECT count(*) FROM schema_version", [], |r| r.get(0)).unwrap();
        assert!(rows > i64::try_from(known).unwrap());
        tx.commit().unwrap();
    }

    #[test]
    fn would_acts_stopped_by_a_limit_are_counted_and_leave_the_shadow_period_alone() {
        let s = Store::new();
        let mut db = s.open();
        let start = ledger::modes(&db, Loc::Main).unwrap().1[BLOCK.index()];
        let tx = db.immediate().unwrap();
        // The first would-act of the day, then two more attacking addresses on the same
        // machine the same day: the limits stop both.
        let decide_at = |n: i64, address: Ipv4Addr| {
            let mut w = shadow_block();
            w.now = NOW + n * 60;
            w.case.case_id = format!("case-l{n}");
            w.proposal = Proposal::BlockAddress { machine: MACHINE.into(), address };
            w.evidence.items[0].names_address = Some(address);
            w.evidence.failures.as_mut().unwrap().address = address;
            let (a, t, l) = ledger::class_counts(&tx, Loc::Main, BLOCK, MACHINE, w.now, Counted::WouldAct).unwrap();
            w.counts.active_on_target = Some(a);
            w.counts.today_on_target = Some(t);
            w.counts.today_lab = Some(l);
            ledger::begin(&tx, Loc::Main, &format!("l{n}"), &w.decide(), w.now, None).unwrap()
        };
        assert!(matches!(decide_at(0, outside()), Applied::WouldAct { .. }));
        assert_eq!(decide_at(1, Ipv4Addr::new(198, 51, 100, 7)), Applied::Card);
        assert_eq!(decide_at(30, Ipv4Addr::new(198, 51, 100, 8)), Applied::Card);
        let p = Policy::compiled();
        let pr = ledger::progress(&tx, Loc::Main, &p, BLOCK, NOW + 3600, true).unwrap();
        assert_eq!(pr.evidence.caps_tripped, 2);
        assert_eq!(pr.limit_stops_today, 2);
        // Each counted with the limit's own code: one already in force, then the day's limit.
        assert_eq!(
            pr.limit_stops,
            vec![("cap_machine_daily_limit".to_owned(), 1), ("cap_one_already_active".to_owned(), 1)]
        );
        assert_eq!(pr.trouble, None);
        assert_eq!(pr.since_day, start);
        assert_eq!(ledger::evaluate_and_apply(&tx, Loc::Main, &p, BLOCK, NOW + 3600, true).unwrap(), ModeChange::Stay("shadow_too_short"));
        assert_eq!(ledger::modes(&tx, Loc::Main).unwrap().1[BLOCK.index()], start, "the shadow period is untouched");
        // A live class stopped by a limit stays live.
        ledger::set_mode(&tx, Loc::Main, BLOCK, ClassMode::Live, start, NOW, "test").unwrap();
        ledger::record_event(&tx, Loc::Main, BLOCK, EventKind::CapTripped, NOW + 4000, "cap_lab_daily_limit").unwrap();
        assert_eq!(ledger::evaluate_and_apply(&tx, Loc::Main, &p, BLOCK, NOW + 4000, true).unwrap(), ModeChange::Stay("live_and_clean"));
        tx.commit().unwrap();
    }

    #[test]
    fn everything_on_the_trouble_list_still_restarts_the_shadow_period_and_sends_live_back() {
        let kinds = [
            (EventKind::Disagreement, "disagreement"),
            (EventKind::UndoFailed, "undo_failed"),
            (EventKind::OutsideConditions, "outside_conditions"),
            (EventKind::LedgerInconsistent, "ledger_inconsistent"),
            (EventKind::CaseReopened, "case_reopened"),
            (EventKind::CanaryFailed, "canary_failed"),
        ];
        let p = Policy::compiled();
        let today = ledger::day_of(NOW);
        for live in [false, true] {
            for (kind, code) in kinds {
                let s = Store::new();
                let mut db = s.open();
                let tx = db.immediate().unwrap();
                if live {
                    ledger::set_mode(&tx, Loc::Main, BLOCK, ClassMode::Live, today, NOW, "test").unwrap();
                }
                ledger::record_event(&tx, Loc::Main, BLOCK, kind, NOW + 1, "x").unwrap();
                let pr = ledger::progress(&tx, Loc::Main, &p, BLOCK, NOW + 2, true).unwrap();
                assert_eq!(pr.trouble, Some(code));
                let change = ledger::evaluate_and_apply(&tx, Loc::Main, &p, BLOCK, NOW + 2, true).unwrap();
                let want = if live { format!("back_{code}") } else { format!("shadow_{code}") };
                match change {
                    ModeChange::BackToShadow(c) if live => assert_eq!(c, want),
                    ModeChange::RestartShadow(c) if !live => assert_eq!(c, want),
                    other => panic!("{kind:?} live={live}: {other:?}"),
                }
                let (board, since) = ledger::modes(&tx, Loc::Main).unwrap();
                assert_eq!(board.mode(&p, BLOCK), ClassMode::Shadow);
                assert_eq!(since[BLOCK.index()], today + 1);
                tx.commit().unwrap();
            }
        }
        // Found by the ledger itself: a real action recorded inside a shadow period.
        let s = Store::new();
        let mut db = s.open();
        let tx = db.immediate().unwrap();
        tx.execute(
            "INSERT INTO action_outcomes(request_id,case_id,class,outcome,decided_at,day,target,body,body_sha256,ends_at,result) \
             VALUES('x','case-x','block_address','acted',?1,?2,?3,'{}','00',?1,'applied')",
            params![NOW, today, MACHINE],
        )
        .unwrap();
        let ev = ledger::evidence(&tx, Loc::Main, BLOCK, today).unwrap();
        assert_eq!(ev.ledger_inconsistencies, 1);
        assert_eq!(
            ledger::evaluate_and_apply(&tx, Loc::Main, &p, BLOCK, NOW + 2, true).unwrap(),
            ModeChange::RestartShadow("shadow_ledger_inconsistent")
        );
        tx.commit().unwrap();
    }

    fn outcome(tx: &rusqlite::Connection, request: &str, class: &str, day: i64) {
        tx.execute(
            "INSERT INTO action_outcomes(request_id,case_id,class,outcome,decided_at,day,target,body,body_sha256,ends_at,result) \
             VALUES(?1,?1,?2,'would_act',?3,?4,?5,'{}','00',?3,'recorded')",
            params![request, class, day * DAY, day, MACHINE],
        )
        .unwrap();
    }

    fn event(tx: &rusqlite::Connection, class: &str, day: i64) {
        tx.execute(
            "INSERT INTO action_class_events(class,kind,at,day,detail) VALUES(?1,'cap_tripped',?2,?3,'x')",
            params![class, day * DAY, day],
        )
        .unwrap();
    }

    fn request(tx: &rusqlite::Connection, id: &str, class: &str, target: &str, day: i64, open: bool) {
        let at = day * DAY;
        if open {
            tx.execute(
                "INSERT INTO action_requests(request_id,case_id,class,target,created_at,wait_until,state) \
                 VALUES(?1,?1,?2,?3,?4,?4,'waiting')",
                params![id, class, target, at],
            )
            .unwrap();
        } else {
            tx.execute(
                "INSERT INTO action_requests(request_id,case_id,class,target,created_at,wait_until,state,ended_at,end_reason) \
                 VALUES(?1,?1,?2,?3,?4,?4,'card',?4,'x')",
                params![id, class, target, at],
            )
            .unwrap();
        }
    }

    fn ids(tx: &rusqlite::Connection, table: &str, column: &str) -> Vec<String> {
        let mut s = tx.prepare(&format!("SELECT {column} FROM {table} ORDER BY {column}")).unwrap();
        s.query_map([], |r| r.get(0)).unwrap().map(std::result::Result::unwrap).collect()
    }

    #[test]
    fn pruning_never_removes_a_row_of_a_current_shadow_period_or_of_an_open_wait() {
        let s = Store::new();
        let mut db = s.open();
        let tx = db.immediate().unwrap();
        let today = ledger::day_of(NOW) + 200;
        let now = today * DAY + 100;
        // Block's shadow period began 100 days ago; restrict's 5 days ago.
        ledger::set_mode(&tx, Loc::Main, BLOCK, ClassMode::Shadow, today - 100, NOW, "test").unwrap();
        ledger::set_mode(&tx, Loc::Main, ActionClass::RestrictGuest, ClassMode::Shadow, today - 5, NOW, "test").unwrap();
        outcome(&tx, "block-before", "block_address", today - 120);
        outcome(&tx, "block-inside", "block_address", today - 90);
        event(&tx, "block_address", today - 120);
        event(&tx, "block_address", today - 90);
        outcome(&tx, "restrict-old", "restrict_guest", today - 60);
        outcome(&tx, "restrict-20", "restrict_guest", today - 20);
        event(&tx, "restrict_guest", today - 60);
        // An open wait made long ago, and the outcome row that refers to it.
        request(&tx, "restrict-wait", "restrict_guest", "guest-w", today - 70, true);
        outcome(&tx, "restrict-wait", "restrict_guest", today - 70);
        // Ended requests: one with an outcome left, one without.
        request(&tx, "block-inside", "block_address", MACHINE, today - 90, false);
        request(&tx, "ended-alone", "block_address", MACHINE, today - 90, false);
        // Asking for one day keeps the compiled minimum.
        let pruned = ledger::prune(&tx, Loc::Main, now, 1).unwrap();
        assert_eq!(pruned.keep_days, ledger::PRUNE_MIN_KEEP_DAYS);
        assert_eq!((pruned.outcomes, pruned.events, pruned.requests), (2, 2, 1));
        assert_eq!(ids(&tx, "action_outcomes", "request_id"), ["block-inside", "restrict-20", "restrict-wait"]);
        assert_eq!(ids(&tx, "action_requests", "request_id"), ["block-inside", "restrict-wait"]);
        assert_eq!(ids(&tx, "action_class_events", "class"), ["block_address"]);
        // Nothing a promotion count needs was lost.
        assert_eq!(ledger::evidence(&tx, Loc::Main, BLOCK, today - 100).unwrap().would_act, 1);
        // A longer keep removes less.
        outcome(&tx, "restrict-50", "restrict_guest", today - 50);
        assert_eq!(ledger::prune(&tx, Loc::Main, now, 60).unwrap().outcomes, 0);
        assert_eq!(ledger::prune(&tx, Loc::Main, now, 40).unwrap().outcomes, 1);
        // Outside a transaction it refuses.
        tx.commit().unwrap();
        assert_eq!(ledger::prune(&db, Loc::Main, now, 40).unwrap_err().code(), "actions_need_transaction");
    }

    #[test]
    fn progress_says_how_far_each_route_is() {
        let s = Store::new();
        let mut db = s.open();
        twenty_would_acts(&mut db);
        let p = Policy::compiled();
        let at = |day: i64| (ledger::day_of(NOW) + day) * DAY + 10;
        let pr = ledger::progress(&db, Loc::Main, &p, BLOCK, at(12), false).unwrap();
        assert_eq!((pr.stored_mode, pr.mode_in_force, pr.days_in_mode), (ClassMode::Shadow, ClassMode::Shadow, 12));
        assert_eq!(pr.evidence.would_act, 20);
        assert_eq!((pr.by_outcomes.days_needed, pr.by_outcomes.days_left, pr.by_outcomes.count_left), (30, 18, 0));
        assert!(!pr.by_outcomes.met());
        assert_eq!((pr.by_drills.days_needed, pr.by_drills.days_left, pr.by_drills.count_left), (60, 48, 20));
        assert_eq!(pr.standing, ModeChange::Stay("shadow_too_short"));
        let pr = ledger::progress(&db, Loc::Main, &p, BLOCK, at(30), false).unwrap();
        assert!(pr.by_outcomes.met() && !pr.by_drills.met());
        assert_eq!(pr.standing, ModeChange::Stay("shadow_tests_not_passed"));
        // Read-only: nothing changed.
        assert_eq!(ledger::modes(&db, Loc::Main).unwrap().0.mode(&p, BLOCK), ClassMode::Shadow);
        // A class the site switched off.
        let off = Policy::for_site(&SiteSettings { off: vec!["block_address".into()], ..Default::default() }).unwrap();
        assert_eq!(ledger::progress(&db, Loc::Main, &off, BLOCK, at(30), true).unwrap().mode_in_force, ClassMode::Off);
    }

    #[test]
    fn a_file_from_the_first_schema_is_migrated_with_its_events_kept() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = spud_store::DbPath::new(dir.path().join("actions.sqlite")).unwrap();
        {
            let mut db = spud_store::open_rw(&path, &ledger::open_options()).unwrap();
            spud_store::migrate::migrate(&mut db, &ledger::MIGRATIONS[..1], 1.0).unwrap();
            db.execute(
                "INSERT INTO action_class_events(class,kind,at,day,detail) VALUES('block_address','cap_tripped',5,0,'cap_lab_daily_limit')",
                [],
            )
            .unwrap();
            assert!(db
                .execute("INSERT INTO action_class_events(class,kind,at,day,detail) VALUES('block_address','outside_conditions',5,0,'x')", [])
                .is_err());
            db.close().unwrap();
        }
        assert_eq!(ledger::prepare_file(&path, NOW).unwrap(), vec![2, 3]);
        let opts = spud_store::OpenOptions { create: spud_store::Create::Never, ..ledger::open_options() };
        let mut db = spud_store::open_rw(&path, &opts).unwrap();
        ledger::verify(&db, Loc::Main).unwrap();
        let tx = db.immediate().unwrap();
        ledger::record_event(&tx, Loc::Main, BLOCK, EventKind::OutsideConditions, NOW, "x").unwrap();
        ledger::record_event(&tx, Loc::Main, BLOCK, EventKind::LedgerInconsistent, NOW, "x").unwrap();
        let ev = ledger::evidence(&tx, Loc::Main, BLOCK, 0).unwrap();
        assert_eq!((ev.caps_tripped, ev.outside_conditions, ev.ledger_inconsistencies), (1, 1, 1));
        tx.commit().unwrap();
    }
}
