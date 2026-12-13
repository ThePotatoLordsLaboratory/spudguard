//! Tests of the site's own playbook packs: what is refused, and that nothing is ever loosened.

use super::*;
use crate::auto::Fact::{No, NotSupplied, Yes};
use ActionClass::{BlockAddress, CollectEvidence, ExactUndoFix, IsolateGuest, RestrictGuest};
use PlaybookValidationError as E;
use ProposalVerdict::{PermittedForExecution, PermittedForProposalOnly, RequiresHumanApproval};
use ResponseLine::{Line2Investigator as L2, Line3ActionReviewer as L3, Line4AutonomousYolo as L4};
use ScenarioId as S;

fn pack(overrides: Vec<ScenarioOverride>) -> CustomPlaybookPack {
    CustomPlaybookPack {
        schema: CUSTOM_PLAYBOOKS_SCHEMA.into(),
        pack_name: "Example site".into(),
        pack_version: 3,
        overrides,
        advisory_scenarios: Vec::new(),
    }
}

fn over(scenario: S, set: impl FnOnce(&mut ScenarioOverride)) -> ScenarioOverride {
    let mut o = ScenarioOverride { scenario_code: scenario.code().into(), ..ScenarioOverride::default() };
    set(&mut o);
    o
}

fn advisory(code: &str) -> CustomAdvisoryScenario {
    CustomAdvisoryScenario {
        code: code.into(),
        title: "Print queue floods".into(),
        severity_floor: Severity::Low,
        trigger_signals: vec!["print-queue-flood".into()],
        checks: vec!["Look at which account prints.".into()],
        lookalike_disqualifiers: vec!["A large but ordinary print job.".into()],
        operator_note: Some("A note for us.".into()),
    }
}

fn errors(scenario: S, set: impl FnOnce(&mut ScenarioOverride)) -> Vec<E> {
    validate_and_merge(&pack(vec![over(scenario, set)])).err().unwrap_or_default()
}

fn set_of(scenario: S, set: impl FnOnce(&mut ScenarioOverride)) -> EffectivePlaybookSet {
    validate_and_merge(&pack(vec![over(scenario, set)])).unwrap()
}

/// A proposal with nothing against it.
fn good(scenario: S, line: ResponseLine, action: ActionClass) -> ActionProposalCheck {
    ActionProposalCheck {
        scenario,
        line,
        action,
        severity: Some(Severity::Critical),
        lease_secs: (action.rules().max_seconds > 0).then_some(600),
        target_protected: No,
        target_eligible: Yes,
        readiness_gate_passed: Yes,
        evidence_digest_matches: Yes,
        corroboration_met: Yes,
        lookalikes_ruled_out: Yes,
        single_unauthenticated_flow_only: No,
        two_models_agree: Yes,
        under_active_lease: Yes,
        undo_tested: Yes,
        yolo_armed_by_owner: Yes,
        owner: OwnerAnswer::None,
        owner_window_elapsed: Yes,
    }
}

const ALL_KNOWN: OverrideFacts =
    OverrideFacts { owner_waited_secs: Some(MAX_OWNER_WINDOW_SECS), extra_lookalikes_ruled_out: Yes };

fn refused(reason: RefusalReason) -> ProposalVerdict {
    ProposalVerdict::Refused { reason }
}

/// How much a verdict allows.
fn reach(v: ProposalVerdict) -> u8 {
    match v {
        ProposalVerdict::Refused { .. } => 0,
        PermittedForProposalOnly | RequiresHumanApproval => 1,
        PermittedForExecution => 2,
    }
}

// ---------------------------------------------------------------------- the floor

#[test]
fn a_pack_that_changes_nothing_changes_nothing() {
    let same = catalogue()
        .iter()
        .map(|p| {
            over(p.id, |o| {
                o.enabled = Some(true);
                o.severity_floor = Some(p.severity_floor);
                o.line2_may_propose = Some(p.line2.may_propose.to_vec());
                o.line3_permitted = Some(p.line3.permitted.to_vec());
                o.line4_permitted = Some(p.line4_yolo.permitted.to_vec());
                o.line4_yolo_mode = Some(p.line4_yolo.mode);
                o.owner_window_secs = Some(p.line3.owner_window_secs);
            })
        })
        .collect();
    let report = dry_run_diff(&pack(same));
    assert_eq!(report.errors, []);
    assert_eq!(report.scenarios.len(), 16);
    assert!(report.scenarios.iter().all(|s| s.change == ScenarioChange::Unchanged), "{report:?}");
}

#[test]
fn a_severity_floor_may_only_rise() {
    for p in catalogue() {
        for asked in Severity::ALL {
            let got = errors(p.id, |o| o.severity_floor = Some(asked));
            let want = if asked < p.severity_floor {
                vec![E::SeverityFloorLowered { scenario: p.id, compiled: p.severity_floor, asked }]
            } else {
                vec![]
            };
            assert_eq!(got, want, "{} {asked:?}", p.code);
        }
    }
}

#[test]
fn no_line_is_ever_given_an_action() {
    for p in catalogue() {
        for line in ResponseLine::ALL {
            for action in ActionClass::ALL {
                let got = errors(p.id, |o| match line {
                    L2 => o.line2_may_propose = Some(vec![action]),
                    L3 => o.line3_permitted = Some(vec![action]),
                    L4 => o.line4_permitted = Some(vec![action]),
                });
                if p.permitted(line).contains(&action) {
                    assert_eq!(got, [], "{} {line:?} {action:?}", p.code);
                } else if line == L4 && matches!(action, IsolateGuest | ExactUndoFix) {
                    assert_eq!(got, [E::ActionNeedsOwner { scenario: p.id, action }], "{}", p.code);
                } else {
                    assert_eq!(got, [E::ActionAdded { scenario: p.id, line, action }], "{}", p.code);
                }
            }
        }
    }
    let twice = errors(S::ExternalBruteForceNoSuccess, |o| o.line3_permitted = Some(vec![BlockAddress; 300]));
    assert_eq!(twice, [E::DuplicateAction { scenario: S::ExternalBruteForceNoSuccess, line: L3 }]);
}

#[test]
fn line_4_may_not_list_what_line_3_lost() {
    let scenario = S::CrossSourceIntrusionChain;
    let lists = |line3: &[ActionClass], line4: &[ActionClass]| {
        errors(scenario, |o| {
            o.line3_permitted = Some(line3.to_vec());
            o.line4_permitted = Some(line4.to_vec());
        })
    };
    let beyond = |action| E::Line4ExceedsLine3 { scenario, action };
    assert_eq!(lists(&[CollectEvidence], &[RestrictGuest, CollectEvidence]), [beyond(RestrictGuest)]);
    let both = lists(&[], &[RestrictGuest, CollectEvidence]);
    assert!(both.len() == 2 && both.contains(&beyond(RestrictGuest)) && both.contains(&beyond(CollectEvidence)));
    assert_eq!(beyond(RestrictGuest).code(), "line4_exceeds_line3");
    let said = format!("{}: line 3 may not pass restrict_guest, so line 4 may not have it.", scenario.code());
    assert_eq!(beyond(RestrictGuest).to_string(), said);

    // What passes says for line 4 just what holds for it.
    for (line3, line4) in [
        (&[RestrictGuest, CollectEvidence][..], &[CollectEvidence][..]),
        (&[CollectEvidence], &[CollectEvidence]),
        (&[CollectEvidence], &[]),
        (&[], &[]),
    ] {
        assert_eq!(lists(line3, line4), [], "{line3:?} {line4:?}");
        let set = set_of(scenario, |o| {
            o.line3_permitted = Some(line3.to_vec());
            o.line4_permitted = Some(line4.to_vec());
        });
        assert_eq!(set.by_id(scenario).unwrap().permitted(L4), line4);
    }
}

#[test]
fn the_mode_may_only_become_more_cautious() {
    for p in catalogue() {
        for asked in YoloMode::ALL {
            let got = errors(p.id, |o| o.line4_yolo_mode = Some(asked));
            let compiled = p.line4_yolo.mode;
            let want =
                if asked < compiled { vec![E::YoloModeLoosened { scenario: p.id, compiled, asked }] } else { vec![] };
            assert_eq!(got, want, "{}", p.code);
        }
    }
    let scenario = S::StorageOrBackupTamperingRansomware;
    let got = errors(scenario, |o| o.line4_yolo_mode = Some(YoloMode::AutonomousReversible));
    let (compiled, asked) = (YoloMode::HumanApprovalRequired, YoloMode::AutonomousReversible);
    assert_eq!(got, [E::YoloModeLoosened { scenario, compiled, asked }]);
}

#[test]
fn a_lease_may_only_become_shorter() {
    let scenario = S::CrossSourceIntrusionChain;
    let lease = |asked| errors(scenario, |o| o.max_lease_secs = Some(asked));
    for fine in [60, 600, 900] {
        assert_eq!(lease(fine), [], "{fine}");
    }
    for asked in [0, 59] {
        assert_eq!(lease(asked), [E::LeaseTooShort { scenario, shortest: 60, asked }]);
    }
    // Line 4's fifteen minutes bound the one number that holds for every line.
    for asked in [901, 1800, u32::MAX] {
        assert_eq!(lease(asked), [E::LeaseTooLong { scenario, longest: 900, asked }]);
    }
    // With nothing left for line 4, line 3's thirty minutes do.
    let alone = |asked| {
        errors(scenario, |o| {
            o.line4_permitted = Some(vec![]);
            o.max_lease_secs = Some(asked);
        })
    };
    assert_eq!(alone(1800), []);
    assert_eq!(alone(1801), [E::LeaseTooLong { scenario, longest: 1800, asked: 1801 }]);
    let untimed = S::KevExploitedServiceExposure;
    assert_eq!(errors(untimed, |o| o.max_lease_secs = Some(600)), [E::LeaseWithoutTimedAction { scenario: untimed }]);
}

#[test]
fn the_owners_window_may_only_grow() {
    for p in catalogue() {
        let (scenario, compiled) = (p.id, p.line3.owner_window_secs);
        let window = |asked| errors(scenario, |o| o.owner_window_secs = Some(asked));
        assert_eq!(window(compiled), []);
        assert_eq!(window(86_400), []);
        assert_eq!(window(86_401), [E::OwnerWindowTooLong { scenario, asked: 86_401 }]);
        if compiled > 0 {
            let asked = compiled - 1;
            assert_eq!(window(asked), [E::OwnerWindowShortened { scenario, compiled, asked }]);
        }
    }
}

// ---------------------------------------------------------------------- the rest of a pack

#[test]
fn a_bad_pack_is_refused_whole_with_every_reason() {
    let mut bad = pack(vec![
        over(S::ExternalBruteForceNoSuccess, |o| o.severity_floor = Some(Severity::Low)),
        over(S::ExternalBruteForceNoSuccess, |o| o.enabled = Some(false)),
        ScenarioOverride { scenario_code: "no_such_scenario".into(), ..ScenarioOverride::default() },
    ]);
    bad.schema = "spudguard.custom-playbooks.v2".into();
    bad.pack_name = "two\nlines".into();
    bad.advisory_scenarios =
        vec![advisory("print_flood"), advisory("print_flood"), advisory(S::ServiceOrCronPersistence.code())];
    let scenario = S::ExternalBruteForceNoSuccess;
    let want = vec![
        E::WrongSchema,
        E::BadPackName,
        E::SeverityFloorLowered { scenario, compiled: Severity::Medium, asked: Severity::Low },
        E::DuplicateScenario { scenario },
        E::UnknownScenario { index: 2 },
        E::DuplicateAdvisory { index: 1 },
        E::AdvisoryCodeTaken { index: 2 },
    ];
    assert_eq!(validate_and_merge(&bad), Err(want.clone()));
    assert_eq!(dry_run_diff(&bad), PlaybookDiffReport { errors: want, scenarios: vec![] });
}

#[test]
fn lists_and_texts_are_bounded_and_show_every_character() {
    let scenario = S::ServiceOrCronPersistence;
    let part = PackPart::Override(scenario);
    let long = |n: usize| (0..n).map(|i| format!("Check number {i}.")).collect::<Vec<_>>();
    assert_eq!(errors(scenario, |o| o.extra_checks = long(8)), []);
    let list = |field| vec![E::BadList { part, field }];
    assert_eq!(errors(scenario, |o| o.extra_checks = long(9)), list("extra_checks"));
    assert_eq!(errors(scenario, |o| o.extra_checks = vec!["Twice.".into(); 2]), list("extra_checks"));

    let widest = "\u{e9}".repeat(MAX_TEXT_LEN);
    assert_eq!(errors(scenario, |o| o.extra_lookalike_disqualifiers = vec![widest.clone()]), []);
    for bad in [
        "",
        "  ",
        "a\u{0}b",
        "a\nb",
        "a\u{7f}b",
        "a\u{85}b",
        "hid\u{200b}den",
        "turned \u{202e} round",
        "tag \u{e0041}",
        &format!("{widest}x"),
    ] {
        let want = [E::BadText { part, field: "extra_lookalike_disqualifiers" }];
        assert_eq!(errors(scenario, |o| o.extra_lookalike_disqualifiers = vec![bad.into()]), want, "{bad:?}");
    }
    let note = [E::BadText { part, field: "operator_note" }];
    assert_eq!(errors(scenario, |o| o.operator_note = Some("x".repeat(MAX_NOTE + 1))), note);
    assert_eq!(errors(scenario, |o| o.operator_note = Some("tab\there".into())), note);

    for (spoil, field) in [
        ((|a| a.code = "No".into()) as fn(&mut CustomAdvisoryScenario), "code"),
        (|a| a.code = "../secrets".into(), "code"),
        (|a| a.title = String::new(), "title"),
        (|a| a.trigger_signals = vec!["Not A Code".into()], "trigger_signals"),
        (|a| a.checks = vec!["\u{1b}[2J".into()], "checks"),
    ] {
        let mut p = pack(vec![]);
        p.advisory_scenarios = vec![advisory("print_flood")];
        spoil(&mut p.advisory_scenarios[0]);
        let want = vec![E::BadText { part: PackPart::Advisory(0), field }];
        assert_eq!(validate_and_merge(&p), Err(want));
    }
}

#[test]
fn a_pack_has_a_largest_size() {
    let mut p = pack(S::ALL.map(|s| over(s, |_| ())).to_vec());
    p.advisory_scenarios = (0..16).map(|i| advisory(&format!("advice_{i}"))).collect();
    assert!(validate_and_merge(&p).is_ok());
    p.overrides.push(over(S::ServiceOrCronPersistence, |_| ()));
    p.advisory_scenarios.push(advisory("advice_16"));
    assert_eq!(validate_and_merge(&p), Err(vec![E::TooManyOverrides, E::TooManyAdvisoryScenarios]));

    let wide = |tag: &str| (0..8).map(|i| format!("{tag}{i}{}", "x".repeat(150))).collect::<Vec<_>>();
    let mut p = pack(
        S::ALL
            .map(|s| {
                over(s, |o| {
                    o.extra_checks = wide("a");
                    o.extra_lookalike_disqualifiers = wide("b");
                })
            })
            .to_vec(),
    );
    p.advisory_scenarios = (0..16)
        .map(|i| {
            let mut a = advisory(&format!("advice_{i}"));
            (a.checks, a.lookalike_disqualifiers) = (wide("c"), wide("d"));
            a
        })
        .collect();
    assert_eq!(validate_and_merge(&p), Err(vec![E::PackTooLarge]));
}

#[test]
fn an_advisory_scenario_has_no_action_for_anyone() {
    let mut p = pack(vec![]);
    p.advisory_scenarios = vec![advisory("print_flood")];
    let set = validate_and_merge(&p).unwrap();
    let [a] = set.advisory_scenarios() else { panic!("one") };
    assert_eq!(a.yolo_mode(), YoloMode::HumanApprovalRequired);
    for line in ResponseLine::ALL {
        assert!(a.permitted(line).is_empty());
    }
    let report = dry_run_diff(&p);
    assert_eq!(report.scenarios.len(), 17);
    assert_eq!(report.scenarios[16].change, ScenarioChange::AdvisoryAdded);
}

#[test]
fn every_error_has_a_code_and_a_sentence_without_the_packs_text() {
    let mut p = pack(vec![ScenarioOverride { scenario_code: "SECRETNAME".into(), ..ScenarioOverride::default() }]);
    p.pack_name = "SECRETNAME\u{7}".into();
    p.advisory_scenarios = vec![advisory("SECRETNAME")];
    let errors = validate_and_merge(&p).unwrap_err();
    assert_eq!(errors.len(), 3);
    for e in errors {
        assert!(!e.code().is_empty() && e.to_string().ends_with('.'), "{e}");
        assert!(!format!("{e} {e:?}").contains("SECRETNAME"));
    }
    assert_eq!(E::UnknownScenario { index: 0 }.to_string(), "Override 1 names a scenario that does not exist.");
}

// ---------------------------------------------------------------------- what a pack does

#[test]
fn a_scenario_that_is_off_refuses_everything() {
    let scenario = S::BruteForceThenLoginSuccess;
    let set = set_of(scenario, |o| o.enabled = Some(false));
    for line in ResponseLine::ALL {
        for action in ActionClass::ALL {
            let got = set.evaluate_proposal(&good(scenario, line, action), &ALL_KNOWN);
            assert_eq!(got, refused(RefusalReason::ScenarioDisabledByOverride));
        }
    }
    // The others go on as before.
    let req = good(S::CrossSourceIntrusionChain, L3, RestrictGuest);
    assert_eq!(set.evaluate_proposal(&req, &OverrideFacts::default()), PermittedForExecution);
}

#[test]
fn each_member_tightens_what_it_says() {
    let scenario = S::CrossSourceIntrusionChain;
    let base = good(scenario, L4, RestrictGuest);
    let high = ActionProposalCheck { severity: Some(Severity::High), ..base };
    assert_eq!(evaluate_proposal(&high), PermittedForExecution);

    let floor = set_of(scenario, |o| o.severity_floor = Some(Severity::Critical));
    assert_eq!(floor.evaluate_proposal(&high, &ALL_KNOWN), refused(RefusalReason::SeverityBelowFloor));
    assert_eq!(floor.evaluate_proposal(&base, &ALL_KNOWN), PermittedForExecution);

    let lease = set_of(scenario, |o| o.max_lease_secs = Some(300));
    assert_eq!(lease.evaluate_proposal(&base, &ALL_KNOWN), refused(RefusalReason::LeaseTooLong));
    let short = ActionProposalCheck { lease_secs: Some(300), ..base };
    assert_eq!(lease.evaluate_proposal(&short, &ALL_KNOWN), PermittedForExecution);

    let mode = set_of(scenario, |o| o.line4_yolo_mode = Some(YoloMode::AutonomousCollectAndStage));
    for line in [L3, L4] {
        let ask = good(scenario, line, RestrictGuest);
        assert_eq!(mode.evaluate_proposal(&ask, &ALL_KNOWN), RequiresHumanApproval, "{line:?}");
        let collect = good(scenario, line, CollectEvidence);
        assert_eq!(mode.evaluate_proposal(&collect, &ALL_KNOWN), PermittedForExecution, "{line:?}");
    }

    // What line 3 loses, line 4 loses, and the preview says so.
    let lists = over(scenario, |o| o.line3_permitted = Some(vec![CollectEvidence]));
    let set = validate_and_merge(&pack(vec![lists.clone()])).unwrap();
    for line in [L3, L4] {
        let got = set.evaluate_proposal(&good(scenario, line, RestrictGuest), &ALL_KNOWN);
        assert_eq!(got, refused(RefusalReason::ActionNotPermitted), "{line:?}");
    }
    let line2 = set.evaluate_proposal(&good(scenario, L2, RestrictGuest), &ALL_KNOWN);
    assert_eq!(line2, PermittedForProposalOnly);
    let report = dry_run_diff(&pack(vec![lists]));
    let diff = report.scenarios.iter().find(|s| s.code == scenario.code()).unwrap();
    let ScenarioChange::Tightened(changes) = &diff.change else { panic!("{diff:?}") };
    assert_eq!(changes.iter().map(|c| c.field).collect::<Vec<_>>(), ["line3_permitted", "line4_permitted"]);
    assert_eq!(changes[1].to, "collect_evidence");
}

#[test]
fn a_longer_window_is_waited_out_even_where_the_compiled_one_is_over() {
    let restrict = good(S::CrossSourceIntrusionChain, L3, RestrictGuest);
    let set = set_of(S::CrossSourceIntrusionChain, |o| o.owner_window_secs = Some(3600));
    assert_eq!(set.by_id(S::CrossSourceIntrusionChain).unwrap().owner_wait_secs(RestrictGuest), 3600);
    let waited = |secs| set.evaluate_proposal(&restrict, &OverrideFacts { owner_waited_secs: secs, ..ALL_KNOWN });
    // `owner_window_elapsed` says yes, but it may have been measured against the compiled window.
    for early in [None, Some(0), Some(900), Some(3599)] {
        assert_eq!(waited(early), RequiresHumanApproval, "{early:?}");
    }
    assert_eq!(waited(Some(3600)), PermittedForExecution);
    let approved = ActionProposalCheck { owner: OwnerAnswer::Approve, ..restrict };
    assert_eq!(set.evaluate_proposal(&approved, &OverrideFacts::default()), PermittedForExecution);
    // Time alone never stands in for the compiled fact.
    let open = ActionProposalCheck { owner_window_elapsed: NotSupplied, ..restrict };
    assert_eq!(set.evaluate_proposal(&open, &ALL_KNOWN), RequiresHumanApproval);

    // A block waits for no one, until the site says that it does.
    let block = good(S::ExternalBruteForceNoSuccess, L3, BlockAddress);
    let set = set_of(S::ExternalBruteForceNoSuccess, |o| o.owner_window_secs = Some(600));
    assert_eq!(evaluate_proposal(&block), PermittedForExecution);
    assert_eq!(set.evaluate_proposal(&block, &OverrideFacts::default()), RequiresHumanApproval);
    assert_eq!(set.evaluate_proposal(&block, &ALL_KNOWN), PermittedForExecution);
}

#[test]
fn an_extra_lookalike_has_to_be_ruled_out_too() {
    let scenario = S::ExternalBruteForceNoSuccess;
    let set = set_of(scenario, |o| o.extra_lookalike_disqualifiers = vec!["Our own scanner.".into()]);
    let block = good(scenario, L3, BlockAddress);
    for unknown in [No, NotSupplied] {
        let facts = OverrideFacts { extra_lookalikes_ruled_out: unknown, ..ALL_KNOWN };
        assert_eq!(set.evaluate_proposal(&block, &facts), refused(RefusalReason::LookalikeNotRuledOut));
        let propose = good(scenario, L2, BlockAddress);
        assert_eq!(set.evaluate_proposal(&propose, &facts), PermittedForProposalOnly);
    }
    assert_eq!(set.evaluate_proposal(&block, &ALL_KNOWN), PermittedForExecution);
}

#[test]
fn without_a_pack_the_compiled_playbooks_hold() {
    let set = EffectivePlaybookSet::compiled();
    for p in catalogue() {
        for line in ResponseLine::ALL {
            for action in ActionClass::ALL {
                let req = good(p.id, line, action);
                let got = set.evaluate_proposal(&req, &OverrideFacts::default());
                assert_eq!(got, evaluate_proposal(&req), "{req:?}");
            }
        }
    }
}

// ---------------------------------------------------------------------- the export

fn noted() -> EffectivePlaybookSet {
    let mut p = pack(vec![
        over(S::ServiceOrCronPersistence, |o| {
            o.operator_note = Some("PRIVATE NOTE".into());
            o.line3_permitted = Some(vec![CollectEvidence, RestrictGuest]);
        }),
        over(S::ExternalBruteForceNoSuccess, |o| o.severity_floor = Some(Severity::High)),
    ]);
    p.advisory_scenarios = vec![advisory("print_flood"), advisory("badge_reader")];
    validate_and_merge(&p).unwrap()
}

#[test]
fn an_export_leaves_the_notes_out_unless_asked() {
    let set = noted();
    let safe = export_sanitized_pack(&set, false);
    assert!(!safe.notes_included());
    assert!(safe.pack().overrides.iter().all(|o| o.operator_note.is_none()));
    assert!(safe.pack().advisory_scenarios.iter().all(|a| a.operator_note.is_none()));
    let full = export_sanitized_pack(&set, true);
    assert!(full.notes_included() && full.pack().overrides.iter().any(|o| o.operator_note.is_some()));
    assert_ne!(safe.digest(), full.digest());
    // What is exported is a pack like any other.
    assert!(validate_and_merge(safe.pack()).is_ok());
}

#[test]
fn the_digest_does_not_depend_on_the_order() {
    let set = noted();
    let want = export_sanitized_pack(&set, false);
    let mut turned = set.pack.clone();
    turned.overrides.reverse();
    turned.advisory_scenarios.reverse();
    turned.overrides.iter_mut().filter_map(|o| o.line3_permitted.as_mut()).for_each(|l| l.reverse());
    let again = export_sanitized_pack(&validate_and_merge(&turned).unwrap(), false);
    assert_eq!(again, want);
    assert_eq!(want.digest().len(), 64);
    turned.pack_version += 1;
    let other = export_sanitized_pack(&validate_and_merge(&turned).unwrap(), false);
    assert_ne!(other.digest(), want.digest());
}

// ---------------------------------------------------------------------- files

#[cfg(feature = "desk")]
mod files {
    use super::*;

    const TOML: &str = r#"
schema = "spudguard.custom-playbooks.v1"
pack_name = "Example site"
pack_version = 1

[[overrides]]
scenario_code = "external_brute_force_no_success"
severity_floor = "high"
line3_permitted = ["block_address"]
line4_yolo_mode = "human_approval_required"

[[advisory_scenarios]]
code = "print_flood"
title = "Print queue floods"
severity_floor = "low"
"#;

    #[test]
    fn a_pack_is_read_and_written_both_ways() {
        let read = parse_custom_pack_toml(TOML.as_bytes()).unwrap();
        assert_eq!(read.overrides[0].line4_yolo_mode, Some(YoloMode::HumanApprovalRequired));
        for set in [validate_and_merge(&read).unwrap(), noted()] {
            let export = export_sanitized_pack(&set, true);
            let toml = export_pack_toml(&export).unwrap();
            let json = export_pack_json(&export).unwrap();
            assert_eq!(&parse_custom_pack_toml(toml.as_bytes()).unwrap(), export.pack());
            assert_eq!(&parse_custom_pack_json(json.as_bytes()).unwrap(), export.pack());
            assert_eq!(spud_proto::digest::sha256_hex(json.as_bytes()).as_str(), export.digest());
        }
    }

    #[test]
    fn the_size_is_checked_before_anything_is_read() {
        let mut at_limit = TOML.as_bytes().to_vec();
        at_limit.push(b'#');
        at_limit.resize(MAX_CUSTOM_PLAYBOOK_BYTES, b'x');
        assert!(parse_custom_pack_toml(&at_limit).is_ok());
        at_limit.push(b'x');
        assert_eq!(parse_custom_pack_toml(&at_limit), Err(PackFileError::TooLarge));
        // Not even valid UTF-8 past the limit: the size is what is said.
        let junk = vec![0xff; MAX_CUSTOM_PLAYBOOK_BYTES + 1];
        assert_eq!(parse_custom_pack_toml(&junk), Err(PackFileError::TooLarge));
        assert_eq!(parse_custom_pack_json(&junk), Err(PackFileError::TooLarge));
        assert_eq!(parse_custom_pack_json(&junk[1..]), Err(PackFileError::Invalid));
    }

    #[test]
    fn what_does_not_belong_is_refused() {
        for (from, to) in [
            ("pack_version = 1", "pack_version = 1\npack_version = 2"),
            ("pack_version = 1", "pack_version = -1"),
            ("pack_version = 1", ""),
            ("pack_version = 1", "pack_version = 1\nhard_stops = []"),
            ("severity_floor = \"high\"", "required_corroboration = []"),
            ("severity_floor = \"high\"", "severity_floor = \"none\""),
            ("\"block_address\"", "\"delete_logs\""),
            ("human_approval_required", "anything_goes"),
            // An advisory scenario has nowhere to put an action.
            ("title = \"Print", "permitted = [\"block_address\"]\ntitle = \"Print"),
            ("title = \"Print", "line4_yolo_mode = \"autonomous_reversible\"\ntitle = \"Print"),
        ] {
            assert!(TOML.contains(from), "{from}");
            let text = TOML.replacen(from, to, 1);
            assert_eq!(parse_custom_pack_toml(text.as_bytes()), Err(PackFileError::Invalid), "{to}");
        }
        let json = export_pack_json(&export_sanitized_pack(&noted(), false)).unwrap();
        for (from, to) in [
            ("\"pack_version\":3", "\"pack_version\":3,\"pack_version\":4"),
            ("\"pack_version\":3", "\"pack_version\":3,\"extra\":4"),
            ("\"pack_version\":3", "\"pack_version\":3.0"),
        ] {
            assert!(json.contains(from));
            let text = json.replacen(from, to, 1);
            assert_eq!(parse_custom_pack_json(text.as_bytes()), Err(PackFileError::Invalid), "{to}");
        }
    }
}

// ---------------------------------------------------------------------- never looser

fn fact() -> impl proptest::strategy::Strategy<Value = Fact> {
    proptest::sample::select(vec![Yes, Yes, Yes, Yes, No, NotSupplied])
}

fn actions() -> impl proptest::strategy::Strategy<Value = Option<Vec<ActionClass>>> {
    proptest::option::of(proptest::collection::vec(proptest::sample::select(ActionClass::ALL.to_vec()), 0..4))
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4096))]

    /// Whatever a pack says, and even if it was never checked, no verdict allows more than the
    /// compiled one; and a pack that passes the check holds no limit looser than it.
    #[test]
    fn nothing_is_ever_looser_than_compiled(
        scenario in proptest::sample::select(ScenarioId::ALL.to_vec()),
        line in proptest::sample::select(ResponseLine::ALL.to_vec()),
        action in proptest::sample::select(ActionClass::ALL.to_vec()),
        severity in proptest::sample::select(vec![None, Some(Severity::Medium), Some(Severity::High), Some(Severity::Critical)]),
        lease in proptest::sample::select(vec![None, Some(60), Some(600), Some(900), Some(1800)]),
        facts in proptest::array::uniform12(fact()),
        owner in proptest::sample::select(vec![OwnerAnswer::None, OwnerAnswer::Approve, OwnerAnswer::Deny]),
        floor in proptest::option::of(proptest::sample::select(Severity::ALL.to_vec())),
        lists in (actions(), actions(), actions()),
        mode in proptest::option::of(proptest::sample::select(YoloMode::ALL.to_vec())),
        numbers in (proptest::option::of(0_u32..4000), proptest::option::of(0_u32..4000), proptest::option::of(0_u32..4000)),
        enabled in proptest::option::of(proptest::bool::ANY),
    ) {
        let [protected, eligible, ready, digest, corroborated, excluded, agree, leased, undo, armed, waited, extra] = facts;
        let req = ActionProposalCheck {
            scenario, line, action, severity, lease_secs: lease,
            target_protected: if protected == Yes { No } else { protected },
            target_eligible: eligible, readiness_gate_passed: ready,
            evidence_digest_matches: digest, corroboration_met: corroborated, lookalikes_ruled_out: excluded,
            single_unauthenticated_flow_only: No, two_models_agree: agree, under_active_lease: leased,
            undo_tested: undo, yolo_armed_by_owner: armed, owner, owner_window_elapsed: waited,
        };
        let facts = OverrideFacts { owner_waited_secs: numbers.2, extra_lookalikes_ruled_out: extra };
        let pack = pack(vec![over(scenario, |o| {
            o.enabled = enabled;
            o.severity_floor = floor;
            (o.line2_may_propose, o.line3_permitted, o.line4_permitted) = lists;
            o.line4_yolo_mode = mode;
            (o.max_lease_secs, o.owner_window_secs) = (numbers.0, numbers.1);
        })]);

        let unchecked = EffectivePlaybookSet::merge(&pack);
        let (got, compiled) = (unchecked.evaluate_proposal(&req, &facts), evaluate_proposal(&req));
        proptest::prop_assert!(reach(got) <= reach(compiled), "{:?} {:?} {:?}", got, compiled, pack);
        if compiled == RequiresHumanApproval {
            proptest::prop_assert!(got == RequiresHumanApproval || reach(got) == 0);
        }

        if let Ok(set) = validate_and_merge(&pack) {
            let (p, c) = (set.by_id(scenario).unwrap(), by_id_compiled(scenario));
            proptest::prop_assert!(p.severity_floor() >= c.severity_floor && p.yolo_mode() >= c.line4_yolo.mode);
            for l in ResponseLine::ALL {
                for class in p.permitted(l) {
                    proptest::prop_assert!(c.permitted(l).contains(class));
                    proptest::prop_assert!(p.lease_cap_secs(l, *class) <= c.lease_cap_secs(l, *class));
                    proptest::prop_assert!(p.owner_wait_secs(*class) >= c.owner_wait_secs(*class));
                }
            }
            proptest::prop_assert!(p.permitted(L4).iter().all(|class| p.permitted(L3).contains(class)));
            let o = &pack.overrides[0];
            proptest::prop_assert!(o.severity_floor.is_none_or(|f| f >= c.severity_floor));
            proptest::prop_assert!(o.owner_window_secs.is_none_or(|w| w >= c.line3.owner_window_secs));
            if let Some(listed) = &o.line4_permitted {
                proptest::prop_assert!(listed.iter().all(|class| p.permitted(L4).contains(class)));
            }
        }
    }
}

fn by_id_compiled(id: ScenarioId) -> &'static ScenarioPlaybook {
    super::super::by_id(id).unwrap()
}
