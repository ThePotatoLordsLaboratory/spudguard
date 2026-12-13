//! Tests of the scenario playbooks: what every entry must keep to, and every refusal.

use super::*;
use crate::auto::Fact::{No, NotSupplied, Yes};
use crate::readiness::AFTER_ACTION_OBLIGATIONS;
use spud_proto::types::quarantine::MAX_LEASE_SECONDS;
use std::collections::BTreeSet;
use std::path::Path;

use ActionClass::{BlockAddress, CollectEvidence, ExactUndoFix, IsolateGuest, RestrictGuest};
use ProposalVerdict::{PermittedForExecution, PermittedForProposalOnly, RequiresHumanApproval};
use ResponseLine::{Line2Investigator as L2, Line3ActionReviewer as L3, Line4AutonomousYolo as L4};
use ScenarioId as S;

fn refused(reason: RefusalReason) -> ProposalVerdict {
    ProposalVerdict::Refused { reason }
}

fn book(id: ScenarioId) -> &'static ScenarioPlaybook {
    by_id(id).unwrap()
}

/// A proposal with nothing against it. Each test spoils one thing.
fn good(scenario: ScenarioId, line: ResponseLine, action: ActionClass) -> ActionProposalCheck {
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

/// Every listed (scenario, line, class).
fn listed() -> Vec<ActionProposalCheck> {
    let mut out = Vec::new();
    for p in catalogue() {
        for line in ResponseLine::ALL {
            out.extend(p.permitted(line).iter().map(|class| good(p.id, line, *class)));
        }
    }
    out
}

fn with(mut req: ActionProposalCheck, f: impl FnOnce(&mut ActionProposalCheck)) -> ProposalVerdict {
    f(&mut req);
    evaluate_proposal(&req)
}

// ---------------------------------------------------------------------- the catalogue

#[test]
fn there_is_one_playbook_per_scenario_in_order() {
    assert_eq!(catalogue().len(), 16);
    let ids: Vec<_> = catalogue().iter().map(|p| p.id).collect();
    assert_eq!(ids, ScenarioId::ALL);
    let codes: BTreeSet<_> = catalogue().iter().map(|p| p.code).collect();
    let titles: BTreeSet<_> = catalogue().iter().map(|p| p.title).collect();
    assert_eq!((codes.len(), titles.len()), (16, 16));
    for p in catalogue() {
        assert_eq!(p.code, p.id.code());
        assert!(p.version >= 1);
        assert_eq!(by_code(p.code), Some(p));
        assert_eq!(by_id(p.id), Some(p));
    }
    for wrong in ["", "nope", "External_brute_force_no_success", " external_brute_force_no_success"] {
        assert_eq!(by_code(wrong), None, "{wrong}");
    }
}

/// The owner decides how far line 4 goes. A change here is a change of policy: raise
/// [`CATALOGUE_VERSION`] with it.
#[test]
fn line_4_goes_as_far_as_the_owner_was_told() {
    use YoloMode::*;
    assert_eq!(CATALOGUE_VERSION, 2);
    let want = [
        (S::ExternalBruteForceNoSuccess, AutonomousReversible),
        (S::BruteForceThenLoginSuccess, AutonomousReversible),
        (S::UnauthorizedRootShellOrPrivEsc, AutonomousReversible),
        (S::ServiceOrCronPersistence, AutonomousCollectAndStage),
        (S::TrustOrAccountTampering, AutonomousCollectAndStage),
        (S::SecretOrCanaryDecoyAccess, AutonomousCollectAndStage),
        (S::AgenticAutomatedAttackerBurst, AutonomousReversible),
        (S::CrossSourceIntrusionChain, AutonomousReversible),
        (S::InternalLanLateralSweep, AutonomousCollectAndStage),
        (S::OutboundC2OrThreatIntelContact, AutonomousCollectAndStage),
        (S::SuspectedDataExfiltrationOrDnsTunnel, AutonomousCollectAndStage),
        (S::GatewayExploitAgainstExposedService, AutonomousCollectAndStage),
        (S::DefenseToolTamperingOrSensorBlinded, HumanApprovalRequired),
        (S::StorageOrBackupTamperingRansomware, HumanApprovalRequired),
        (S::RogueOrUnexpectedLanDevice, HumanApprovalRequired),
        (S::KevExploitedServiceExposure, HumanApprovalRequired),
    ];
    let got: Vec<_> = catalogue().iter().map(|p| (p.id, p.line4_yolo.mode)).collect();
    assert_eq!(got, want);
}

fn is_code(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
}

/// Plain ASCII, bounded, and with nothing JSON or a prompt could mistake for structure.
fn is_sentence(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TEXT_LEN
        && s.ends_with('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b" ,.:;'-".contains(&b))
}

fn each_once<T: Ord + Copy>(list: &[T]) -> bool {
    list.iter().copied().collect::<BTreeSet<_>>().len() == list.len()
}

#[test]
fn every_list_is_filled_bounded_and_clean() {
    for p in catalogue() {
        assert!(!p.title.is_empty() && p.title.len() <= 64, "{}", p.code);
        assert!((1..=MAX_SIGNALS).contains(&p.trigger_signals.len()) && each_once(p.trigger_signals), "{}", p.code);
        for code in p.trigger_signals.iter().chain(p.line2.required_citations).chain(p.line4_yolo.post_action_recovery)
        {
            assert!(is_code(code), "{}: {code}", p.code);
        }
        for list in [
            p.required_corroboration,
            p.lookalike_disqualifiers,
            p.line2.checks,
            p.line2.required_citations,
            p.line3.checks,
            p.line4_yolo.post_action_recovery,
        ] {
            assert!((1..=MAX_ITEMS).contains(&list.len()) && each_once(list), "{}: {list:?}", p.code);
        }
        for list in [p.required_corroboration, p.lookalike_disqualifiers, p.line2.checks, p.line3.checks] {
            for s in list {
                assert!(is_sentence(s), "{}: {s}", p.code);
            }
        }
        for line in ResponseLine::ALL {
            let classes = p.permitted(line);
            // Only a line 4 that asks for everything may have no class of its own to ask for.
            let may_be_empty = line == L4 && p.line4_yolo.mode == YoloMode::HumanApprovalRequired;
            assert!((may_be_empty || !classes.is_empty()) && each_once(classes), "{} {line:?}", p.code);
        }
        assert!(p.severity_floor >= Severity::Medium, "{}: a low case is never acted on", p.code);
    }
}

#[test]
fn each_line_stays_within_its_place() {
    for p in catalogue() {
        let (l2, l3, l4) = (&p.line2, &p.line3, &p.line4_yolo);
        assert!(!l2.can_execute, "{}", p.code);

        assert!(l3.requires_rollback_verification, "{}", p.code);
        for class in l3.permitted {
            assert!(i64::from(l3.owner_window_secs) >= class.rules().wait_secs, "{} {class:?}", p.code);
        }
        let waits = l3.permitted.iter().any(|c| c.rules().wait_secs > 0);
        assert_eq!(l3.owner_window_secs > 0, waits, "{}: a window that no listed class waits for", p.code);

        assert!(l4.requires_owner_arming && l4.requires_readiness_gate, "{}", p.code);
        assert!(l4.permitted.iter().all(|c| may_run_without_owner(*c)), "{}", p.code);
        for class in l4.permitted {
            assert!(l3.permitted.contains(class), "{}: line 4 beyond line 3", p.code);
        }
        assert!((60..=900).contains(&l4.max_lease_secs), "{}", p.code);
        assert!(l4.max_lease_secs <= l3.max_lease_secs && l3.max_lease_secs <= 1800, "{}", p.code);
        assert!(l3.max_lease_secs <= MAX_LEASE_SECONDS, "{}", p.code);
    }
}

#[test]
fn every_playbook_carries_every_hard_stop() {
    let all: BTreeSet<_> = HardStop::ALL.into_iter().collect();
    assert_eq!(all.len(), 7);
    for p in catalogue() {
        assert_eq!(p.line4_yolo.hard_stops.iter().copied().collect::<BTreeSet<_>>(), all, "{}", p.code);
    }
}

#[test]
fn steps_match_the_mode_and_the_listed_classes() {
    for p in catalogue() {
        let l4 = &p.line4_yolo;
        assert!((2..=6).contains(&l4.ordered_steps.len()), "{}", p.code);
        assert_eq!(l4.ordered_steps.last().unwrap().phase, StepPhase::Recover, "{}", p.code);
        let has = |phase| l4.ordered_steps.iter().any(|s| s.phase == phase);
        let reversible = l4.mode == YoloMode::AutonomousReversible;
        assert_eq!(has(StepPhase::Contain), reversible, "{}", p.code);
        assert_eq!(has(StepPhase::ExpireOrRelease), reversible, "{}", p.code);
        assert_eq!(has(StepPhase::Stage), !reversible, "{}", p.code);
        assert!(has(StepPhase::Verify), "{}", p.code);
        for s in l4.ordered_steps {
            assert!(is_sentence(s.says), "{}: {}", p.code, s.says);
            match (s.phase, s.action) {
                (StepPhase::Contain, a) => {
                    let a = a.unwrap();
                    assert!(a != CollectEvidence && l4.permitted.contains(&a), "{}", p.code);
                }
                (StepPhase::Collect, a) => {
                    assert_eq!(a, Some(CollectEvidence));
                    assert!(l4.permitted.contains(&CollectEvidence), "{}", p.code);
                }
                (StepPhase::Stage, a) => assert!(a.is_none_or(|a| l4.permitted.contains(&a)), "{}", p.code),
                (_, a) => assert_eq!(a, None, "{}", p.code),
            }
        }
    }
}

#[test]
fn recovery_owes_what_the_checklist_asks() {
    for p in catalogue() {
        let items: BTreeSet<_> = p.line4_yolo.post_action_recovery.iter().map(|c| recovery_item(c).expect(c)).collect();
        let acts = ResponseLine::ALL.iter().any(|l| p.permitted(*l).iter().any(|c| *c != CollectEvidence));
        if acts {
            for owed in AFTER_ACTION_OBLIGATIONS {
                assert!(items.contains(owed), "{}: {owed}", p.code);
            }
        }
        assert!(items.contains("credential_rotation"), "{}", p.code);
    }
    assert_eq!(recovery_item("nope"), None);
    let storage = book(S::StorageOrBackupTamperingRansomware).line4_yolo.post_action_recovery;
    assert_eq!(storage.first(), Some(&"verify_independent_backup_before_restore"));
    // Until the sensor reports, nothing else on the list can be shown.
    let sensor = book(S::DefenseToolTamperingOrSensorBlinded).line4_yolo.post_action_recovery;
    assert_eq!(sensor[..2], ["rotate_credentials_before_trust", "confirm_sensor_reporting"]);
}

/// Two models must name the same class to agree, so one that line 2 may not name could never be
/// agreed on.
#[test]
fn line_2_may_name_whatever_line_3_or_4_may_pass() {
    for p in catalogue() {
        for class in p.line3.permitted.iter().chain(p.line4_yolo.permitted) {
            assert!(p.line2.may_propose.contains(class), "{} {class:?}", p.code);
        }
    }
    for (id, class) in [
        (S::SecretOrCanaryDecoyAccess, RestrictGuest),
        (S::DefenseToolTamperingOrSensorBlinded, RestrictGuest),
        (S::OutboundC2OrThreatIntelContact, IsolateGuest),
        (S::SuspectedDataExfiltrationOrDnsTunnel, IsolateGuest),
    ] {
        let req = good(id, L2, class);
        assert_eq!(evaluate_proposal(&req), PermittedForProposalOnly, "{req:?}");
        let high = with(req, |r| r.severity = Some(Severity::High));
        let critical_only = class == IsolateGuest;
        assert_eq!(high == refused(RefusalReason::SeverityBelowFloor), critical_only, "{req:?}");
    }
}

/// A new incident has no lease. Line 4 must have a first thing to do that is not refused for it.
#[test]
fn line_4_never_starts_where_a_lease_is_needed() {
    for p in catalogue() {
        let l4 = &p.line4_yolo;
        let first = l4.ordered_steps.iter().find_map(|s| s.action);
        assert_ne!(first, Some(CollectEvidence), "{}", p.code);
        if let Some(class) = first {
            let fresh = with(good(p.id, L4, class), |r| r.under_active_lease = No);
            assert!(matches!(fresh, PermittedForExecution | RequiresHumanApproval), "{}: {fresh:?}", p.code);
        }
        if l4.mode == YoloMode::AutonomousCollectAndStage {
            let phases: Vec<_> = l4.ordered_steps.iter().map(|s| s.phase).collect();
            assert_eq!(phases[..2], [StepPhase::Verify, StepPhase::Stage], "{}", p.code);
            let collect = l4.ordered_steps.iter().find(|s| s.phase == StepPhase::Collect).unwrap();
            assert!(collect.says.starts_with("If an active lease already exists"), "{}", p.code);
            assert!(p.project_for_model(L4).contains(collect.says), "{}", p.code);
        }
    }
}

#[test]
fn a_scenario_with_no_automatic_class_lists_none() {
    for id in [S::RogueOrUnexpectedLanDevice, S::KevExploitedServiceExposure] {
        let p = book(id);
        assert!(p.permitted(L4).is_empty() && p.line3.owner_window_secs == 0, "{}", p.code);
        for class in ActionClass::ALL {
            let got = evaluate_proposal(&good(id, L4, class));
            assert_eq!(got, refused(RefusalReason::ActionNotPermitted), "{} {class:?}", p.code);
        }
    }
}

#[test]
fn a_login_after_guessing_is_restricted_or_its_address_blocked() {
    let p = book(S::BruteForceThenLoginSuccess);
    let steps: Vec<_> = p.line4_yolo.ordered_steps.iter().filter_map(|s| Some((s.phase, s.action?))).collect();
    let want = [
        (StepPhase::Contain, RestrictGuest),
        (StepPhase::Contain, BlockAddress),
        (StepPhase::Collect, CollectEvidence),
    ];
    assert_eq!(steps, want);
    // A block gives no lease to collect under.
    let collect = p.line4_yolo.ordered_steps.iter().find(|s| s.phase == StepPhase::Collect).unwrap();
    assert!(collect.says.starts_with("If the guest was restricted"), "{}", collect.says);
}

// ---------------------------------------------------------------------- signals

#[test]
fn a_signal_leads_to_its_one_scenario() {
    let mut seen = BTreeSet::new();
    for p in catalogue() {
        for code in p.trigger_signals {
            assert!(seen.insert(code), "{code} leads to two scenarios");
            assert_eq!(match_signal(code), [p], "{code}");
        }
    }
    for (code, want) in [
        ("40112", S::BruteForceThenLoginSuccess),
        ("100743", S::UnauthorizedRootShellOrPrivEsc),
        ("100766", S::ServiceOrCronPersistence),
        ("sg-secret-decoy-read-v1", S::SecretOrCanaryDecoyAccess),
        ("sg-internal-canary-v1", S::SecretOrCanaryDecoyAccess),
        ("sg-agentic-credential-chain-v1", S::AgenticAutomatedAttackerBurst),
        ("sg-chain-auth-exec-persist-v1", S::CrossSourceIntrusionChain),
        ("internal_peer_fanout", S::InternalLanLateralSweep),
        ("internal_sweep_on_management_ports", S::InternalLanLateralSweep),
        ("threat_intel_contact", S::OutboundC2OrThreatIntelContact),
        ("80704", S::DefenseToolTamperingOrSensorBlinded),
        ("sg-defender-failure-v1", S::DefenseToolTamperingOrSensorBlinded),
    ] {
        assert_eq!(match_signal(code), [book(want)], "{code}");
    }
    for nothing in ["", "40112 ", "4011", "THREAT_INTEL_CONTACT", "external_brute_force_no_success"] {
        assert!(match_signal(nothing).is_empty(), "{nothing}");
    }
}

/// A probe, a wrong password or a refused request shows that someone tried, not that they got in.
/// None may lead to a scenario that could cut a guest off without the owner.
#[test]
fn a_probe_or_a_refusal_never_leads_to_cutting_a_guest_off() {
    for (code, want) in [
        ("sg-agentic-recon-burst-v1", S::InternalLanLateralSweep),
        ("sg-agentic-control-plane-probe-v1", S::InternalLanLateralSweep),
        ("5404", S::ExternalBruteForceNoSuccess),
        ("100767", S::ExternalBruteForceNoSuccess),
        ("sg-privilege-denied-v1", S::ExternalBruteForceNoSuccess),
    ] {
        assert_eq!(match_signal(code), [book(want)], "{code}");
        for line in [L3, L4] {
            for class in [RestrictGuest, IsolateGuest] {
                let got = evaluate_proposal(&good(want, line, class));
                assert_ne!(got, PermittedForExecution, "{code} {line:?} {class:?}");
            }
        }
    }
    assert_eq!(book(S::AgenticAutomatedAttackerBurst).trigger_signals, ["sg-agentic-credential-chain-v1"]);
}

fn sources(dir: &Path, out: &mut String) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let path = e.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push_str(&std::fs::read_to_string(&path).unwrap());
        }
    }
}

/// A signal code nothing emits would make a playbook that can never be reached, and no one
/// would notice. These crates are where the codes are defined.
#[test]
fn every_signal_is_one_the_detectors_use() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut text = String::new();
    for name in ["spud-detect", "spud-flow", "spudd"] {
        sources(&crates.join(name).join("src"), &mut text);
    }
    for p in catalogue() {
        for code in p.trigger_signals {
            let found = text.contains(&format!("\"{code}\"")) || text.contains(&format!("id: {code},"));
            assert!(found, "{}: no detector uses {code}", p.code);
        }
    }
}

// ---------------------------------------------------------------------- the projection

#[test]
fn a_projection_is_canonical_bounded_and_for_one_line() {
    for p in catalogue() {
        for line in ResponseLine::ALL {
            let text = p.project_for_model(line);
            assert!(text.len() <= MAX_PROJECTION_BYTES && text.is_ascii(), "{} {line:?}: {}", p.code, text.len());
            assert_eq!(text, p.project_for_model(line));
            let v = spud_proto::strict_json(text.as_bytes(), &spud_proto::strict::Limits::MANIFEST).unwrap();
            assert_eq!(canonical::to_string(&v), text);
            assert_eq!(v.get("schema").and_then(Value::as_str), Some(SCHEMA));
            assert_eq!(v.get("scenario").and_then(Value::as_str), Some(p.code));
            assert_eq!(v.get("line").and_then(Value::as_str), Some(line.code()));
            assert_eq!(v.get("grants_authority").and_then(Value::as_bool), Some(false));
            assert_eq!(v.get("hard_stops").and_then(Value::as_array).map(Vec::len), Some(7));

            // Exactly the classes of this line, each with its own cap.
            let actions = v.get("actions").and_then(Value::as_array).unwrap();
            let names: Vec<_> = actions.iter().map(|a| a.get("action").and_then(Value::as_str).unwrap()).collect();
            let want: Vec<_> = p.permitted(line).iter().map(|c| c.code()).collect();
            assert_eq!(names, want);
            for (a, class) in actions.iter().zip(p.permitted(line)) {
                let max = a.get("max_seconds").and_then(Value::as_u64);
                let cap = u64::from(p.lease_cap_secs(line, *class));
                assert_eq!(max, (class.rules().max_seconds > 0).then_some(cap));
                let click = a.get("owner_click").and_then(Value::as_str).unwrap();
                let alone = click.starts_with("no click");
                assert!(!alone || (line != L2 && may_run_without_owner(*class)), "{}", p.code);
                assert_eq!(alone, evaluate_proposal(&good(p.id, line, *class)) == PermittedForExecution, "{}", p.code);

                // Where it waits for the owner it says so, in both places.
                let wait = a.get("owner_wait_seconds").and_then(Value::as_u64).unwrap();
                assert_eq!(wait, u64::from(p.owner_wait_secs(*class)));
                assert_eq!(click.contains("owner window"), alone && wait > 0, "{}: {click}", p.code);
                let models = a.get("agreeing_models").and_then(Value::as_u64).unwrap();
                let alone_refused = with(good(p.id, line, *class), |r| r.two_models_agree = No)
                    == refused(RefusalReason::NoTwoModelAgreement);
                assert_eq!(alone_refused, line != L2 && models > 1, "{} {class:?}", p.code);
            }

            // Each line sees its own orders only.
            assert_eq!(v.get("mode").is_some(), line == L4);
            assert_eq!(v.get("steps").is_some(), line == L4);
            assert_eq!(v.get("owner_window_seconds").is_some(), line == L3);
            assert_eq!(v.get("must_cite").is_some(), line == L2);
            if line != L4 {
                assert!(!text.contains("yolo") && !text.contains("autonomous_"), "{}", p.code);
            }
        }
    }
}

/// The wait a model is told is the one that applies: the class's or the scenario's, the longer.
#[test]
fn a_projection_says_how_long_the_owner_has() {
    for (id, line, want) in [
        (
            S::UnauthorizedRootShellOrPrivEsc,
            L3,
            r#""owner_click":"no click needed after the 10-minute owner window","owner_wait_seconds":600"#,
        ),
        (
            S::UnauthorizedRootShellOrPrivEsc,
            L4,
            r#""owner_click":"no click needed after the 10-minute owner window","owner_wait_seconds":600"#,
        ),
        (
            S::CrossSourceIntrusionChain,
            L4,
            r#""owner_click":"no click needed after the 15-minute owner window","owner_wait_seconds":900"#,
        ),
        (S::ExternalBruteForceNoSuccess, L4, r#""owner_click":"no click needed","owner_wait_seconds":0"#),
        (S::ServiceOrCronPersistence, L4, r#""owner_click":"click needed","owner_wait_seconds":600"#),
        (S::ServiceOrCronPersistence, L2, r#""owner_click":"proposal only","owner_wait_seconds":600"#),
        (S::RogueOrUnexpectedLanDevice, L3, r#""owner_window_seconds":0"#),
        (S::KevExploitedServiceExposure, L3, r#""owner_window_seconds":0"#),
        (S::KevExploitedServiceExposure, L4, r#""actions":[]"#),
    ] {
        let text = book(id).project_for_model(line);
        assert!(text.contains(want), "{} {line:?}: {text}", id.code());
        assert!(!text.contains("without_owner"), "{text}");
    }
}

// ---------------------------------------------------------------------- the check

/// Every listed proposal with nothing against it, by a rule written out apart from the code.
#[test]
fn a_clean_proposal_gets_what_its_line_and_mode_allow() {
    for req in listed() {
        let mode = book(req.scenario).line4_yolo.mode;
        let want = match (req.line, mode, req.action) {
            (L2, _, _) => PermittedForProposalOnly,
            (_, _, IsolateGuest | ExactUndoFix) => RequiresHumanApproval,
            (_, YoloMode::HumanApprovalRequired, _) => RequiresHumanApproval,
            (_, YoloMode::AutonomousCollectAndStage, CollectEvidence) => PermittedForExecution,
            (_, YoloMode::AutonomousCollectAndStage, _) => RequiresHumanApproval,
            (_, YoloMode::AutonomousReversible, _) => PermittedForExecution,
        };
        assert_eq!(evaluate_proposal(&req), want, "{req:?}");
    }
}

#[test]
fn line_2_never_acts() {
    for p in catalogue() {
        for class in ActionClass::ALL {
            let got = evaluate_proposal(&good(p.id, L2, class));
            assert!(
                matches!(got, PermittedForProposalOnly | ProposalVerdict::Refused { .. }),
                "{} {class:?}: {got:?}",
                p.code
            );
        }
    }
    // A proposal comes before the gate that judges it.
    let early = with(good(S::BruteForceThenLoginSuccess, L2, RestrictGuest), |r| {
        r.readiness_gate_passed = NotSupplied;
        r.corroboration_met = NotSupplied;
        r.two_models_agree = NotSupplied;
    });
    assert_eq!(early, PermittedForProposalOnly);
}

#[test]
fn an_unlisted_class_is_refused_for_every_line() {
    let mut refusals = 0;
    for p in catalogue() {
        for line in ResponseLine::ALL {
            for class in ActionClass::ALL {
                if !p.permitted(line).contains(&class) {
                    let got = evaluate_proposal(&good(p.id, line, class));
                    assert_eq!(got, refused(RefusalReason::ActionNotPermitted), "{} {line:?} {class:?}", p.code);
                    refusals += 1;
                }
            }
        }
    }
    assert_eq!(refusals + listed().len(), 16 * 3 * 5);
}

/// These stop every line, armed or not, whatever the owner's earlier yes.
#[test]
fn what_stops_every_line_stops_every_listed_proposal() {
    for req in listed() {
        let mut approved = req;
        approved.owner = OwnerAnswer::Approve;
        for req in [req, approved] {
            for unsafe_fact in [Yes, NotSupplied] {
                let got = with(req, |r| r.target_protected = unsafe_fact);
                assert_eq!(got, refused(RefusalReason::ProtectedTarget), "{req:?}");
            }
            for unsafe_fact in [No, NotSupplied] {
                let got = with(req, |r| r.evidence_digest_matches = unsafe_fact);
                assert_eq!(got, refused(RefusalReason::EvidenceDigestMismatch), "{req:?}");
            }
            assert_eq!(with(req, |r| r.lease_secs = Some(0)), refused(RefusalReason::MissingExpiryOrUndo), "{req:?}");
            assert_eq!(with(req, |r| r.lease_secs = Some(u32::MAX)), refused(RefusalReason::LeaseTooLong), "{req:?}");
            for low in [None, Some(Severity::Low)] {
                assert_eq!(with(req, |r| r.severity = low), refused(RefusalReason::SeverityBelowFloor), "{req:?}");
            }
        }
        assert_eq!(with(req, |r| r.owner = OwnerAnswer::Deny), refused(RefusalReason::OwnerDenied), "{req:?}");
    }
}

#[test]
fn an_unauthenticated_flow_alone_never_touches_a_target() {
    for req in listed() {
        for unsafe_fact in [Yes, NotSupplied] {
            let got = with(req, |r| r.single_unauthenticated_flow_only = unsafe_fact);
            if req.action == CollectEvidence {
                assert_eq!(got, evaluate_proposal(&req), "{req:?}");
            } else {
                assert_eq!(got, refused(RefusalReason::SingleUnauthenticatedFlow), "{req:?}");
            }
        }
    }
}

/// These stop acting, and putting it to the owner. Line 2 only proposes.
#[test]
fn what_stops_acting_stops_lines_3_and_4() {
    type Spoil = fn(&mut ActionProposalCheck, Fact);
    let always: [(Spoil, RefusalReason); 2] = [
        (|r, f| r.readiness_gate_passed = f, RefusalReason::ReadinessGateNotPassed),
        (|r, f| r.target_eligible = f, RefusalReason::TargetNotEligible),
    ];
    let on_a_target: [(Spoil, RefusalReason); 2] = [
        (|r, f| r.corroboration_met = f, RefusalReason::CorroborationMissing),
        (|r, f| r.lookalikes_ruled_out = f, RefusalReason::LookalikeNotRuledOut),
    ];
    for req in listed().into_iter().filter(|r| r.line != L2) {
        for unsafe_fact in [No, NotSupplied] {
            for (spoil, reason) in always {
                assert_eq!(with(req, |r| spoil(r, unsafe_fact)), refused(reason), "{req:?}");
            }
            if req.action == CollectEvidence {
                let got = with(req, |r| r.under_active_lease = unsafe_fact);
                assert_eq!(got, refused(RefusalReason::NoActiveLease), "{req:?}");
            } else {
                for (spoil, reason) in on_a_target {
                    assert_eq!(with(req, |r| spoil(r, unsafe_fact)), refused(reason), "{req:?}");
                }
            }
            if req.action == ExactUndoFix {
                let got = with(req, |r| r.undo_tested = unsafe_fact);
                assert_eq!(got, refused(RefusalReason::MissingExpiryOrUndo), "{req:?}");
            }
        }
    }
}

#[test]
fn line_4_needs_the_owner_to_have_armed_it() {
    let mut downgraded = 0;
    for req in listed().into_iter().filter(|r| r.line == L4) {
        for unarmed in [No, NotSupplied] {
            // Not even the owner's yes to this one case arms it.
            for owner in [OwnerAnswer::None, OwnerAnswer::Approve] {
                let got = with(req, |r| {
                    r.yolo_armed_by_owner = unarmed;
                    r.owner = owner;
                });
                assert_eq!(got, RequiresHumanApproval, "{req:?}");
            }
        }
        downgraded += usize::from(evaluate_proposal(&req) == PermittedForExecution);
    }
    assert!(downgraded > 0, "arming must make a difference somewhere");
}

#[test]
fn arming_line_4_does_not_replace_the_second_model() {
    let restrict = good(S::CrossSourceIntrusionChain, L4, RestrictGuest);
    assert_eq!(evaluate_proposal(&restrict), PermittedForExecution);
    for alone in [No, NotSupplied] {
        let got = with(restrict, |r| r.two_models_agree = alone);
        assert_eq!(got, refused(RefusalReason::NoTwoModelAgreement));
    }
    // The address block's class asks for no agreement: its evidence threshold stands in.
    let block = with(good(S::ExternalBruteForceNoSuccess, L4, BlockAddress), |r| r.two_models_agree = No);
    assert_eq!(block, PermittedForExecution);
}

#[test]
fn line_4_never_takes_an_action_that_is_the_owners() {
    for req in listed().into_iter().filter(|r| r.line == L4) {
        match book(req.scenario).line4_yolo.mode {
            YoloMode::HumanApprovalRequired => assert_eq!(evaluate_proposal(&req), RequiresHumanApproval, "{req:?}"),
            YoloMode::AutonomousCollectAndStage if req.action != CollectEvidence => {
                assert_eq!(evaluate_proposal(&req), RequiresHumanApproval, "{req:?}");
            }
            _ => assert_eq!(evaluate_proposal(&req), PermittedForExecution, "{req:?}"),
        }
    }
}

/// On line 3 and line 4 alike, armed or not, and before the owner is asked: where the owner must
/// approve anyway, an action two models do not agree on is still refused.
#[test]
fn lines_3_and_4_need_the_second_model_for_the_same_classes() {
    for mut req in listed().into_iter().filter(|r| r.line != L2) {
        let free = matches!(req.action, CollectEvidence | BlockAddress);
        for (armed, owner, alone) in [
            (Yes, OwnerAnswer::None, No),
            (Yes, OwnerAnswer::None, NotSupplied),
            (No, OwnerAnswer::None, No),
            (No, OwnerAnswer::Approve, NotSupplied),
        ] {
            (req.yolo_armed_by_owner, req.owner) = (armed, owner);
            let got = with(req, |r| r.two_models_agree = alone);
            if free {
                assert_eq!(got, evaluate_proposal(&req), "{req:?}");
            } else {
                assert_eq!(got, refused(RefusalReason::NoTwoModelAgreement), "{req:?}");
            }
        }
    }
    // Blocking an address asks for none, on either line, wherever it is listed.
    for id in [S::ExternalBruteForceNoSuccess, S::BruteForceThenLoginSuccess] {
        for line in [L3, L4] {
            let got = with(good(id, line, BlockAddress), |r| r.two_models_agree = No);
            assert_eq!(got, PermittedForExecution, "{id:?} {line:?}");
        }
    }
    for line in [L3, L4] {
        let req = good(S::GatewayExploitAgainstExposedService, line, BlockAddress);
        assert_eq!(with(req, |r| r.two_models_agree = No), RequiresHumanApproval, "{line:?}");
    }
}

#[test]
fn lines_3_and_4_wait_for_the_owner_where_the_class_does() {
    for line in [L3, L4] {
        for id in [S::BruteForceThenLoginSuccess, S::CrossSourceIntrusionChain] {
            let restrict = good(id, line, RestrictGuest);
            assert_eq!(evaluate_proposal(&restrict), PermittedForExecution);
            for still_open in [No, NotSupplied] {
                assert_eq!(with(restrict, |r| r.owner_window_elapsed = still_open), RequiresHumanApproval, "{line:?}");
                let yes = with(restrict, |r| {
                    r.owner_window_elapsed = still_open;
                    r.owner = OwnerAnswer::Approve;
                });
                assert_eq!(yes, PermittedForExecution, "{line:?}");
            }
        }
        // A block and a probe do not wait, even where another class of the scenario does.
        for action in [BlockAddress, CollectEvidence] {
            let req = good(S::BruteForceThenLoginSuccess, line, action);
            assert_eq!(with(req, |r| r.owner_window_elapsed = No), PermittedForExecution, "{line:?} {action:?}");
        }
    }
    // A yes is not a signature: what always needs one still does.
    let isolate = with(good(S::CrossSourceIntrusionChain, L3, IsolateGuest), |r| r.owner = OwnerAnswer::Approve);
    assert_eq!(isolate, RequiresHumanApproval);
}

#[test]
fn a_class_with_no_timed_effect_takes_no_time() {
    for req in listed().into_iter().filter(|r| r.action.rules().max_seconds == 0) {
        assert_eq!(book(req.scenario).lease_cap_secs(req.line, req.action), 0, "{req:?}");
        for secs in [1, 60, 600, 900] {
            assert_eq!(
                with(req, |r| r.lease_secs = Some(secs)),
                refused(RefusalReason::LeaseTooLong),
                "{req:?} {secs}"
            );
        }
    }
}

#[test]
fn a_lease_is_bounded_by_the_scenario_and_the_class() {
    for req in listed().into_iter().filter(|r| r.action.rules().max_seconds > 0) {
        let cap = book(req.scenario).lease_cap_secs(req.line, req.action);
        assert!(cap <= req.action.rules().max_seconds, "{req:?}");
        assert!(req.line != L4 || cap <= 900, "{req:?}");
        let clean = evaluate_proposal(&req);
        assert_eq!(with(req, |r| r.lease_secs = Some(cap)), clean, "{req:?}");
        assert_eq!(with(req, |r| r.lease_secs = Some(60)), clean, "{req:?}");
        assert_eq!(with(req, |r| r.lease_secs = Some(cap + 1)), refused(RefusalReason::LeaseTooLong), "{req:?}");
        assert_eq!(with(req, |r| r.lease_secs = Some(59)), refused(RefusalReason::LeaseTooShort), "{req:?}");
        assert_eq!(with(req, |r| r.lease_secs = None), refused(RefusalReason::MissingExpiryOrUndo), "{req:?}");
    }
    let chain = book(S::CrossSourceIntrusionChain);
    assert_eq!(chain.lease_cap_secs(L3, RestrictGuest), 1800);
    assert_eq!(chain.lease_cap_secs(L4, RestrictGuest), 900);
    assert_eq!(book(S::BruteForceThenLoginSuccess).lease_cap_secs(L3, BlockAddress), 900);
}

#[test]
fn severity_holds_at_the_floor_and_isolating_needs_critical() {
    for req in listed() {
        let floor = book(req.scenario).severity_floor;
        for severity in Severity::ALL {
            let enough = severity >= floor && (req.action != IsolateGuest || severity == Severity::Critical);
            let got = with(req, |r| r.severity = Some(severity));
            let want = if enough { evaluate_proposal(&req) } else { refused(RefusalReason::SeverityBelowFloor) };
            assert_eq!(got, want, "{req:?} {severity:?}");
        }
    }
}

#[test]
fn what_may_run_without_the_owner_matches_the_compiled_classes() {
    for class in ActionClass::ALL {
        if may_run_without_owner(class) {
            assert!(class.rules().may_act, "{class:?}");
        }
    }
    assert!(!may_run_without_owner(IsolateGuest) && !may_run_without_owner(ExactUndoFix));
}

#[test]
fn codes_are_distinct() {
    let reasons: BTreeSet<_> = [
        RefusalReason::UnknownScenario,
        RefusalReason::OwnerDenied,
        RefusalReason::ProtectedTarget,
        RefusalReason::EvidenceDigestMismatch,
        RefusalReason::ActionNotPermitted,
        RefusalReason::SeverityBelowFloor,
        RefusalReason::MissingExpiryOrUndo,
        RefusalReason::LeaseTooShort,
        RefusalReason::LeaseTooLong,
        RefusalReason::SingleUnauthenticatedFlow,
        RefusalReason::ReadinessGateNotPassed,
        RefusalReason::NoActiveLease,
        RefusalReason::TargetNotEligible,
        RefusalReason::CorroborationMissing,
        RefusalReason::LookalikeNotRuledOut,
        RefusalReason::NoTwoModelAgreement,
        RefusalReason::ScenarioDisabledByOverride,
    ]
    .into_iter()
    .map(RefusalReason::code)
    .collect();
    assert_eq!(reasons.len(), 17);
    assert_eq!(HardStop::ALL.map(HardStop::code).into_iter().collect::<BTreeSet<_>>().len(), 7);
    assert_eq!(YoloMode::ALL.map(YoloMode::code).into_iter().collect::<BTreeSet<_>>().len(), 3);
    assert_eq!(ResponseLine::ALL.map(ResponseLine::code).into_iter().collect::<BTreeSet<_>>().len(), 3);
}

fn fact() -> impl proptest::strategy::Strategy<Value = Fact> {
    proptest::sample::select(vec![Yes, Yes, Yes, No, No, No, NotSupplied])
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4096))]

    /// Whatever is asked, a permit to act implies every safeguard at once.
    #[test]
    fn a_permit_implies_every_safeguard(
        scenario in proptest::sample::select(ScenarioId::ALL.to_vec()),
        line in proptest::sample::select(ResponseLine::ALL.to_vec()),
        action in proptest::sample::select(ActionClass::ALL.to_vec()),
        severity in proptest::sample::select(vec![None, Some(Severity::Low), Some(Severity::High), Some(Severity::Critical)]),
        lease in proptest::sample::select(vec![None, Some(0), Some(59), Some(60), Some(600), Some(900), Some(901), Some(1800), Some(1801)]),
        facts in proptest::array::uniform12(fact()),
        owner in proptest::sample::select(vec![OwnerAnswer::None, OwnerAnswer::Approve, OwnerAnswer::Deny]),
    ) {
        let [protected, eligible, ready, digest, corroborated, excluded, flow, agree, leased, undo, armed, waited] = facts;
        let req = ActionProposalCheck {
            scenario, line, action, severity, lease_secs: lease,
            target_protected: protected, target_eligible: eligible, readiness_gate_passed: ready,
            evidence_digest_matches: digest, corroboration_met: corroborated, lookalikes_ruled_out: excluded,
            single_unauthenticated_flow_only: flow, two_models_agree: agree, under_active_lease: leased,
            undo_tested: undo, yolo_armed_by_owner: armed, owner, owner_window_elapsed: waited,
        };
        let got = evaluate_proposal(&req);
        proptest::prop_assert_eq!(got, evaluate_proposal(&req));
        if protected != No || digest != Yes || owner == OwnerAnswer::Deny || lease == Some(0) || severity.is_none() {
            proptest::prop_assert!(matches!(got, ProposalVerdict::Refused { .. }), "{:?}", req);
        }
        if got == RequiresHumanApproval || got == PermittedForExecution {
            proptest::prop_assert!(line != L2 && ready == Yes && eligible == Yes, "{:?}", req);
        }
        if got == PermittedForExecution {
            let p = book(scenario);
            proptest::prop_assert!(p.permitted(line).contains(&action));
            proptest::prop_assert!(p.line4_yolo.mode != YoloMode::HumanApprovalRequired);
            proptest::prop_assert!(line != L4 || armed == Yes);
            if action == CollectEvidence {
                proptest::prop_assert!(leased == Yes && lease.is_none());
            } else {
                proptest::prop_assert!(matches!(action, BlockAddress | RestrictGuest));
                proptest::prop_assert!(p.line4_yolo.mode == YoloMode::AutonomousReversible);
                proptest::prop_assert!(flow == No && corroborated == Yes && excluded == Yes);
                proptest::prop_assert!(lease.is_some_and(|s| (60..=action.rules().max_seconds).contains(&s)));
                proptest::prop_assert!(action == BlockAddress || agree == Yes);
                proptest::prop_assert!(action == BlockAddress || waited == Yes || owner == OwnerAnswer::Approve);
            }
        }

        // Line 4 never goes further than line 3 would on the same facts.
        let reach = |line| match evaluate_proposal(&ActionProposalCheck { line, ..req }) {
            ProposalVerdict::Refused { .. } | PermittedForProposalOnly => 0,
            RequiresHumanApproval => 1,
            PermittedForExecution => 2,
        };
        proptest::prop_assert!(reach(L4) <= reach(L3), "{:?}", req);
    }
}
