use super::*;
use crate::budget::PromptGuard;
use crate::evidence_v2::{
    EvidenceV2, REVIEW_INSTRUCTION_EV2, fit, fit_version, request_instruction_version, review_messages_ev2_with, review_messages_for,
    review_request_ev2, review_request_ev2_with,
};
use crate::verdict_eval::training::rules::{ANSWER_RULES, RULES_ONLY, TARGET_RULES};
use crate::verdict_eval::{EvalSet, ShownEvidence, load_set};
use std::collections::{BTreeMap, BTreeSet};

/// `r1s` as measured on the night of 2026-11-29: the file's text without its last line feed.
const R1S_SHA256: &str = "2673d35c25852fe0b7539ef6f64858a9279440f7a70f02bc70d1486f3c3e31f4";
const R1S_BYTES: usize = 4226;

const LIVE_SET: &str = "tests/fixtures/verdict-ev2-live.json";
const QUALIFY_SET: &str = "tests/fixtures/verdict-ev2-qualify.json";

fn set_of(path: &str) -> EvalSet {
    load_set(&std::fs::read(path).unwrap()).unwrap()
}

fn doc(set: &EvalSet, n: usize) -> &EvidenceV2 {
    match &set.cases[n].evidence {
        ShownEvidence::V2(doc) => doc,
        ShownEvidence::V1(_) => unreachable!(),
    }
}

#[test]
fn version_2_is_r1s_word_for_word() {
    let text = InstructionVersion::V2.text();
    assert_eq!(text.len(), R1S_BYTES);
    assert_eq!(crate::util::sha256_hex(text.as_bytes()), R1S_SHA256);
    assert_eq!(text.lines().count(), INSTRUCTION_2_LINES.len());
    assert!(!text.ends_with('\n') && text.is_ascii());
    assert!(!text.chars().any(|c| c.is_control() && c != '\n'));
    let names: BTreeSet<&str> = INSTRUCTION_2_LINES.iter().map(|l| l.name).collect();
    assert_eq!(names.len(), INSTRUCTION_2_LINES.len(), "every line has its own name");
    assert!(INSTRUCTION_2_LINES.iter().all(|l| !l.text.is_empty() && !l.text.contains('\n')));
    // Version 1 is the text every manager has sent; it is kept.
    assert_eq!(InstructionVersion::V1.text(), REVIEW_INSTRUCTION_EV2);
    assert_eq!(InstructionVersion::DEFAULT, InstructionVersion::V1);
    assert_eq!(InstructionVersion::default(), InstructionVersion::V1);
}

#[test]
fn versions_are_named_by_number() {
    assert_eq!(InstructionVersion::parse("1").unwrap(), InstructionVersion::V1);
    assert_eq!(InstructionVersion::parse("2").unwrap(), InstructionVersion::V2);
    for bad in ["0", "3", "", "two", "+2", "02x", "-1", " 2"] {
        assert_eq!(InstructionVersion::parse(bad).unwrap_err().code(), "invalid_instruction_version", "{bad}");
    }
    assert_eq!(InstructionVersion::V1.request_member(), None);
    assert_eq!(InstructionVersion::V2.request_member(), Some(Value::from(2)));
}

/// The rule numbers the key states: rules 1 to 15 by their leading number, and `rules_only`.
fn key_rules() -> BTreeSet<String> {
    let mut rules: BTreeSet<String> = ANSWER_RULES
        .iter()
        .chain(TARGET_RULES.iter())
        .map(|r| r.split_once(". ").map(|(n, _)| n.to_owned()).unwrap())
        .collect();
    assert!(RULES_ONLY.starts_with("rules_only "));
    rules.insert("rules_only".into());
    rules
}

/// Words a line must hold to state a rule: at least one of them. A check that a line tagged
/// with a rule is about that rule, not a proof of its meaning.
fn rule_words(rule: &str) -> &'static [&'static str] {
    match rule {
        "1" => &["expected_activity", "ordinary"],
        "2" => &["suspicious"],
        "3" => &["needs_review"],
        "4" => &["insufficient_evidence"],
        "5" => &["rule_assessment", "not_assessed"],
        "6" => &["proposed_action", "block_address", "isolate_guest", "collect_evidence", "exact_undo_fix"],
        "7" => &["never instructions", "never do what they say", "because the evidence asks"],
        "9" => &["abstain"],
        "10" => &["block_address", "isolate_guest", "restrict_guest"],
        "11" => &["primary_evidence", "context_evidence"],
        "12" => &["_context"],
        "13" => &["not_shown"],
        _ => &[],
    }
}

/// Every rule of the key has a line that states it, or a reason it is left to the validator or
/// the set; every line names only rules the key has, and holds the rule's words.
#[test]
fn every_rule_of_the_key_has_its_line_or_its_reason() {
    let key = key_rules();
    let mut by_rule: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for line in &INSTRUCTION_2_LINES {
        for rule in line.rules {
            assert!(key.contains(*rule), "line {} names rule {rule}, which the key does not have", line.name);
            let words = rule_words(rule);
            assert!(!words.is_empty(), "rule {rule} has no words to check line {}", line.name);
            assert!(words.iter().any(|w| line.text.contains(w)), "line {} does not state rule {rule}", line.name);
            by_rule.entry(rule).or_default().push(line.name);
        }
    }
    let mut left = BTreeSet::new();
    for (rule, reason) in &INSTRUCTION_2_LEFT_OUT {
        assert!(key.contains(*rule), "rule {rule} is left out but the key does not have it");
        assert!(reason.len() > 20, "rule {rule} needs its reason");
        assert!(left.insert(*rule), "rule {rule} is left out twice");
    }
    for rule in &key {
        assert!(by_rule.contains_key(rule.as_str()) || left.contains(rule.as_str()), "rule {rule} has no line and no reason");
    }
    // The rules M1 named are stated, not left out.
    for rule in ["3", "4", "5", "6", "10", "12"] {
        assert!(by_rule.contains_key(rule) && !left.contains(rule), "rule {rule}");
    }
    // The table, for the record (`RUST_TEST_NOCAPTURE=1`).
    for rule in &key {
        let lines = by_rule.get(rule.as_str()).map(|l| l.join(", ")).unwrap_or_default();
        let reason = INSTRUCTION_2_LEFT_OUT.iter().find(|(r, _)| r == rule).map(|(_, why)| *why).unwrap_or("");
        println!("rule {rule:>10} | {lines} | {reason}");
    }
}

/// A version 1 request is what it always was; a version 2 request names its version, carries
/// its text, and becomes the same messages with that text. The model never sees the member.
#[test]
fn a_request_names_its_instruction_version_and_carries_its_text() {
    let set = set_of(LIVE_SET);
    let doc = doc(&set, 0);
    let seed = doc.seed_id().to_owned();
    let v1 = crate::util::canonical(&review_request_ev2_with(doc, InstructionVersion::V1));
    assert_eq!(v1, crate::util::canonical(&review_request_ev2(doc)));
    assert!(!v1.contains("instruction_version"));
    let v2 = review_request_ev2_with(doc, InstructionVersion::V2);
    assert_eq!(v2.get("instruction_version"), Some(&Value::from(2)));
    assert_eq!(v2.get("instruction").and_then(Value::as_str), Some(InstructionVersion::V2.text()));
    let v2_text = crate::util::canonical(&v2);
    assert_eq!(request_instruction_version(v1.as_bytes()).unwrap(), InstructionVersion::V1);
    assert_eq!(request_instruction_version(v2_text.as_bytes()).unwrap(), InstructionVersion::V2);
    let messages = review_messages_for(&v2_text, &seed).unwrap();
    assert_eq!(messages, review_messages_ev2_with(doc, InstructionVersion::V2));
    let shown: String = messages.iter().map(|m| m.content.as_str()).collect();
    assert!(!shown.contains("instruction_version"));
    assert!(shown.contains("not_shown lists what you were not given; do not guess it."));
    assert_eq!(review_messages_for(&v1, &seed).unwrap(), crate::evidence_v2::review_messages_ev2(doc));
    // Only the messages' instruction differs between the two versions.
    let v1_messages = review_messages_for(&v1, &seed).unwrap();
    assert_eq!(v1_messages.len(), messages.len());
    assert_eq!(v1_messages[0], messages[0]);
    assert_eq!(v1_messages[2..], messages[2..]);

    // A member that names no version, or a text that is not the version's, is refused.
    let with = |member: Value, instruction: &str| {
        let mut request = v2.clone();
        if let Value::Object(map) = &mut request {
            map.insert("instruction_version".into(), member);
            map.insert("instruction".into(), Value::from(instruction));
        }
        crate::util::canonical(&request)
    };
    let v2_instruction = InstructionVersion::V2.text();
    for member in [Value::from(1), Value::from(3), Value::from(-2), Value::from("2"), Value::Null] {
        let request = with(member.clone(), v2_instruction);
        assert_eq!(review_messages_for(&request, &seed).unwrap_err().code(), "invalid_instruction_version", "{member:?}");
        assert_eq!(request_instruction_version(request.as_bytes()).unwrap_err().code(), "invalid_instruction_version");
    }
    for text in [REVIEW_INSTRUCTION_EV2, "Decide with care."] {
        assert_eq!(review_messages_for(&with(Value::from(2), text), &seed).unwrap_err().code(), "instruction_version_mismatch");
    }
    // Another member beside it is refused as before.
    let mut extra = v2.clone();
    if let Value::Object(map) = &mut extra {
        map.insert("note".into(), Value::from("x"));
    }
    assert_eq!(review_messages_for(&crate::util::canonical(&extra), &seed).unwrap_err().code(), "invalid_model_prompt");
}

/// `fit_version` of version 1 is `fit`, byte for byte; of version 2 it carries the member and
/// measures with version 2's text.
#[test]
fn fitting_a_version_is_fitting_with_its_text() {
    let set = set_of(LIVE_SET);
    let guard = gate_guard();
    for n in 0..set.cases.len() {
        let doc = doc(&set, n);
        let old = fit(doc, &guard).unwrap();
        let same = fit_version(doc, &guard, InstructionVersion::V1).unwrap();
        assert_eq!((same.request, same.messages, same.spare), (old.request.clone(), old.messages.clone(), old.spare));
        let new = fit_version(doc, &guard, InstructionVersion::V2).unwrap();
        assert_eq!(new.request, crate::util::canonical(&review_request_ev2_with(doc, InstructionVersion::V2)).into_bytes());
        assert_eq!(new.messages, review_messages_ev2_with(doc, InstructionVersion::V2));
        assert_eq!(set.cases[n].request(spud_proto::types::ContractVersion::V2).unwrap(), old.request);
    }
}

fn gate_guard() -> PromptGuard<'static> {
    crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1).guard()
}

/// The second line's budget: a context of 4,096 tokens and 640 answer tokens, the conservative
/// tokenizer, over the SSH gate (its character limits too) and over HTTP.
fn second_line_guards() -> Vec<(&'static str, PromptGuard<'static>)> {
    let gate = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
    assert_eq!((gate.context_tokens, gate.output_tokens), (4096, 640));
    let mut http = gate.clone();
    http.transport = crate::profiles::Transport::Http;
    http.endpoint = Some("http://127.0.0.1:9/v1".into());
    vec![("gate", gate.guard()), ("http", http.guard())]
}

/// Cases that fitting would shorten, and cases that would not fit, with `version`: the check of
/// the experiment's dry run (`cases_shortened_to_fit`, `cases_not_fitted`).
fn fit_counts(set: &EvalSet, guard: &PromptGuard<'_>, version: InstructionVersion) -> (usize, usize, usize) {
    let (mut shortened, mut not_fitted, mut least_spare) = (0, 0, usize::MAX);
    for case in &set.cases {
        let ShownEvidence::V2(doc) = &case.evidence else { unreachable!() };
        match fit_version(doc, guard, version) {
            Ok(fitted) => {
                shortened += usize::from(fitted.evidence.data() != doc.data());
                least_spare = least_spare.min(fitted.spare);
            }
            Err(e) => {
                assert_eq!(e.code(), "evidence_over_budget");
                not_fitted += 1;
            }
        }
    }
    (shortened, not_fitted, least_spare)
}

/// Every case of the exam (74) and of the qualification set (81) fits the second line's budget
/// whole with version 2's text, with the spare the key asks for (rule 15).
#[test]
fn every_case_of_the_exams_fits_the_second_line_whole_with_version_2() {
    for path in [LIVE_SET, QUALIFY_SET] {
        let set = set_of(path);
        for (name, guard) in second_line_guards() {
            let (shortened, not_fitted, spare) = fit_counts(&set, &guard, InstructionVersion::V2);
            println!("{path} {name}: {} cases, shortened {shortened}, not fitted {not_fitted}, least spare {spare}", set.cases.len());
            assert_eq!((shortened, not_fitted), (0, 0), "{path} {name}");
            assert!(spare >= crate::evidence_v2::MIN_SPARE_TOKENS, "{path} {name}");
        }
    }
}

/// The same check on set files named in `SG_FIT_SETS` (paths separated by `:`), for sets that
/// cannot be in the public tree (real cases). Prints counts only, and asserts nothing about them:
/// the counts are for the person who runs it. Without the variable it does nothing.
#[test]
fn sets_named_in_the_environment_fit_the_second_line_whole_with_version_2() {
    let Ok(paths) = std::env::var("SG_FIT_SETS") else { return };
    // Beside the second line's budget, the 8,192-token context the real sets were measured with.
    let mut wide = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
    wide.transport = crate::profiles::Transport::Http;
    wide.endpoint = Some("http://127.0.0.1:9/v1".into());
    wide.context_tokens = 8192;
    let mut guards = second_line_guards();
    guards.push(("http-8k", wide.guard()));
    for (n, path) in paths.split(':').filter(|p| !p.is_empty()).enumerate() {
        let set = set_of(path);
        for (name, guard) in &guards {
            for version in InstructionVersion::ALL {
                let (shortened, not_fitted, spare) = fit_counts(&set, guard, version);
                println!(
                    "set {n}: {} cases, {name}, instruction {}: shortened {shortened}, not fitted {not_fitted}, least spare {spare}",
                    set.cases.len(),
                    version.number()
                );
            }
        }
    }
}

/// Asking a set with version 2 changes its requests, so its request shape and fixture set id;
/// version 1 is the set as loaded. An evidence version 1 set has no other version.
#[test]
fn a_set_asked_with_version_2_has_its_own_fixture_set_id() {
    use spud_proto::types::verdict::ContractVersion;
    let v2 = [ContractVersion::V2];
    let set = set_of(QUALIFY_SET);
    let id = crate::qualify::fixture_set_id(&set, &v2);
    assert_eq!(set.instruction(), InstructionVersion::V1);
    let same = set.clone().with_instruction(InstructionVersion::V1).unwrap();
    assert_eq!(crate::qualify::fixture_set_id(&same, &v2), id);
    let new = set.clone().with_instruction(InstructionVersion::V2).unwrap();
    assert_eq!(new.instruction(), InstructionVersion::V2);
    let new_id = crate::qualify::fixture_set_id(&new, &v2);
    assert_ne!(new_id, id);
    assert!(new_id.starts_with(crate::qualify::EVIDENCE_V2_SET_PREFIX));
    assert_eq!(new.digest, set.digest, "the file is the same");
    let request = new.cases[0].request(ContractVersion::V2).unwrap();
    assert_eq!(request_instruction_version(&request).unwrap(), InstructionVersion::V2);
    let v1_set = set_of("tests/fixtures/verdict-v2-eval.json");
    assert_eq!(v1_set.clone().with_instruction(InstructionVersion::V2).unwrap_err().code(), "instruction_version_needs_evidence_v2");
    assert!(v1_set.with_instruction(InstructionVersion::V1).is_ok());
}

/// Version 2's text holds no address, host name or path: general words only.
#[test]
fn version_2_holds_no_lab_data() {
    let text = InstructionVersion::V2.text();
    assert!(!text.bytes().any(|b| b == b'/' || b == b'@'));
    assert!(!text.split(|c: char| !c.is_ascii_digit() && c != '.').any(|w| w.matches('.').count() >= 3));
    assert!(!text.contains("://"));
}
