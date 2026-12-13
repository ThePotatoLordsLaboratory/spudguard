//! The scenario playbooks in shadow, which the owner turns on: `[ai_layers]
//! enable_scenario_playbooks_shadow` of the site file ([`crate::opt_in_line1_guard`]), nothing
//! unless set. Not to be confused with the playbooks per alert type ([`crate::playbook_shadow`])
//! or line 2's case playbook (`[review] case_playbook`).
//!
//! **Off is as before.** Without the key nothing here runs: no file is read or written, and line
//! 2's cases, requests, answers, rows and health record are what they were.
//!
//! **What it does when on.** When a review by line 2 has been collected and recorded, the case is
//! looked at again by itself ([`ScenarioShadow::consider`]):
//!
//! 1. its rule and signal codes are looked up in the scenario catalogue
//!    ([`spud_response::scenario_playbooks`]); a case no scenario names is recorded as
//!    [`NO_SCENARIO`];
//! 2. the checklist ([`spud_ai::line2_checklist`]) and the action plan
//!    ([`spud_ai::playbook_action`]) that scenario asks of line 2 are built, with the evidence
//!    version 2 document line 2 was shown;
//! 3. what the catalogue would say to each class it lets line 2 name is recorded per line, every
//!    fact nobody has checked counting as the unsafe answer;
//! 4. where a playbook model is given ([`PlaybookModels`]), its two answers are validated and
//!    scored here, the action it names is held against the scenario, and only a proposal that
//!    passes is put to the line 3 critic ([`spud_ai::line3_critic`]), which must be of another
//!    model family: one of the same family, or of none known, is refused before it is asked.
//!
//! **The manager gives it no model.** The pinned gate's command takes the request forms it was
//! qualified with, and these are not among them, so in the manager step 4 does not happen: the
//! record says `not_asked` (`no_playbook_model`). [`PlaybookModels`] is for tests and embedding.
//!
//! **The floor.** What the case is called (a record's `disposition`) is never milder than
//! its severity, its signals and the checklist's answers allow, whatever a model claims; an answer
//! that is missing or refused leaves it at `needs_review` or worse.
//!
//! **Nothing acts.** Every record says `execution: none` and `authority: none`, whatever the
//! catalogue's verdict is called; nothing here queues, signs, approves, arms or sends anything,
//! no verdict or closing reads it, and a failure here never reaches the review.
//!
//! **The file.** [`FILE`] in the state directory (owner-only, replaced atomically, canonical
//! JSON): one record per case, the last [`MAX_RECORDS`], in the order they were made, so a clock
//! set back costs none and keeps none longer. It holds codes, digests and the manager's own ids:
//! no text of a model or of the evidence. A file that is there and cannot be read is left as it
//! is and nothing is written; health names the fault.
use crate::Result;
use crate::opt_in_line1_guard::case_codes;
use spud_ai::budget::Message;
use spud_ai::evidence_v2::EvidenceV2;
use spud_ai::line1_guard::NeverExcuseSignal;
use spud_ai::line2_checklist::{
    CheckAnswer, CheckResult, ChecklistRequest, ComputedFloor, EXECUTION_AUTHORITY, ScoredChecklist, SeverityFloor,
    build_checklist_prompt, parse_and_score_checklist,
};
use spud_ai::line3_critic::{
    CriticEnvelope, ValidatedCriticVerdict, build_adversarial_critic_prompt, parse_and_validate_critic_reply,
};
use spud_ai::playbook_action::{
    ModelLine, PlanVerdict, PlaybookActionClass, PlaybookEnvelope, ValidatedActionPlan, build_playbook_prompt,
    parse_and_validate_reply,
};
use spud_proto::types::Severity;
use spud_proto::{Map, Value, canonical, map_of, strict};
use spud_response::auto::address::{self, AddressRefusal, SiteAddresses};
use spud_response::auto::decide::OwnerAnswer;
use spud_response::auto::{ActionClass, Fact};
use spud_response::scenario_playbooks::{
    ActionProposalCheck, CATALOGUE_VERSION, HardStop, ProposalVerdict, ResponseLine, ScenarioPlaybook,
    evaluate_proposal, match_signal,
};
use spud_store::StoreError;
use spud_store::fs::{ModeRule, read_private_file_bounded, write_private_file_atomic};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The shadow's records in the state directory.
pub const FILE: &str = "scenario-playbooks-shadow.json";
/// `schema` of [`FILE`].
pub const SCHEMA: &str = "spudguard.scenario-playbooks-shadow.v1";
/// Most records kept; the oldest goes first.
pub const MAX_RECORDS: usize = 256;
/// Largest file.
pub const MAX_FILE_BYTES: usize = 1024 * 1024;
/// The status of a case no scenario names.
pub const NO_SCENARIO: &str = "no_scenario_match";

/// Longest id or code kept.
const MAX_ID: usize = 256;
/// Most citable ids of one request (the library's bound).
const MAX_CITED: usize = 32;
/// Longest code of a check (the library's bound).
const MAX_CHECK_CODE: usize = 64;

const INVALID: &str = "scenario_playbooks_state_invalid";
const UNREADABLE: &str = "scenario_playbooks_state_unreadable";
const SAVE_FAILED: &str = "scenario_playbooks_save_failed";

// ---------------------------------------------------------------------------------- the case

/// What the shadow knows of a case line 2 was asked about: the manager's own facts, and the
/// document line 2 was shown.
#[derive(Clone, Debug)]
pub struct ShadowCase {
    pub case_id: String,
    pub severity: Option<Severity>,
    /// Every rule and signal code of the case, its own first.
    pub codes: Vec<String>,
    /// The evidence version 2 document, as sent. `None` for version 1.
    pub document: Option<String>,
    /// The site's reference of the case's machine, when the site names it.
    pub machine: Option<String>,
    /// The machine is protected; a machine the site does not name is.
    pub machine_protected: bool,
    /// The site lets a containment name the machine.
    pub machine_eligible: bool,
    /// The case's source, when it is an address outside the site's own networks.
    pub outside_source: Option<String>,
    /// That address may never be blocked: it is of special use, or one the site protects. Not to
    /// be confused with `machine_protected`, which is about the machine it reached. Not supplied
    /// while that cannot be told.
    pub outside_source_protected: Fact,
    /// The only evidence is an unauthenticated network sighting.
    pub network_only: Fact,
}

/// Whether `addr` may never be blocked, by the action library's own address rules: special-use
/// ranges, then the site's `lists`. A list that is not given leaves it untold, unless another
/// list names the address.
fn address_protected(addr: &str, lists: Option<&SiteAddresses>) -> Fact {
    let Some(addr) = address::parse_strict(addr) else { return Fact::NotSupplied };
    let none = SiteAddresses::default();
    let lists = lists.unwrap_or(&none);
    let named = [
        &lists.gateways,
        &lists.name_servers,
        &lists.time_sources,
        &lists.notification_route,
        &lists.approved_machines,
        &lists.owner_sessions,
    ];
    let within = [&lists.management, &lists.site_networks];
    let listed = named.into_iter().flatten().any(|l| l.contains(&addr))
        || within.into_iter().flatten().flatten().any(|n| n.contains(&addr));
    match address::check(addr, lists) {
        Ok(()) => Fact::No,
        Err(AddressRefusal::ListNotSupplied) if !listed => Fact::NotSupplied,
        Err(_) => Fact::Yes,
    }
}

impl ShadowCase {
    /// The case of `event`. `more`: the codes its decision rows recorded as second opinions.
    /// `addresses`: the site's addresses as the action step knows them now, `None` when they
    /// could not be read.
    pub(crate) fn of(
        case_id: &str,
        event: &Map,
        document: Option<String>,
        more: &[String],
        machines: &crate::live_review::MachineFacts,
        says: crate::runtime::MachineSays,
        addresses: Option<&SiteAddresses>,
    ) -> Self {
        let text = |key: &str| event.get(key).and_then(Value::as_str);
        let doc = document.as_deref().and_then(|d| EvidenceV2::from_slice(d.as_bytes()).ok());
        let agent = event.get("source_metadata").and_then(|m| m.get("agent_id_claim")).and_then(Value::as_str);
        let is_agent = crate::agent_decide::is_agent_case(event);
        let outside_source =
            text("src_ip").filter(|a| a.parse().ok().and_then(|ip| machines.outside(ip)) == Some(true));
        Self {
            case_id: case_id.to_owned(),
            severity: text("detector_severity").and_then(Severity::parse),
            codes: case_codes(event, doc.as_ref(), more).0,
            document,
            machine: agent.filter(|a| is_agent && machines.named(a).is_some()).map(|a| format!("asset-{a}")),
            machine_protected: says.protected,
            machine_eligible: says.containment_eligible,
            outside_source: outside_source.map(str::to_owned),
            outside_source_protected: outside_source.map_or(Fact::NotSupplied, |a| address_protected(a, addresses)),
            network_only: match crate::review_native::Native::of(event) {
                Some(crate::review_native::Native::Flow) => Fact::Yes,
                None if is_agent => Fact::No,
                _ => Fact::NotSupplied,
            },
        }
    }

    /// The facts of the `target` a class is aimed at, the outside address for a block and the
    /// machine for any other: (protected, eligible). A target that is not the kind its class
    /// takes is as unsafe as one not known.
    fn target(&self, class: ActionClass, target: Option<&str>) -> (Fact, Fact) {
        if target.is_none() || target != self.target_for(class) {
            return (Fact::NotSupplied, Fact::NotSupplied);
        }
        let machine = Fact::from_bool(self.machine_protected);
        match class {
            ActionClass::BlockAddress => (self.outside_source_protected, Fact::NotSupplied),
            ActionClass::RestrictGuest | ActionClass::IsolateGuest => (machine, Fact::from_bool(self.machine_eligible)),
            _ => (machine, Fact::NotSupplied),
        }
    }

    /// The target a class would take here.
    fn target_for(&self, class: ActionClass) -> Option<&str> {
        if class == ActionClass::BlockAddress { self.outside_source.as_deref() } else { self.machine.as_deref() }
    }
}

// ------------------------------------------------------------------------------ the scenario

/// A scenario the codes of a case lead to.
#[derive(Clone, Debug)]
pub struct ScenarioMatch {
    /// The first code's scenario.
    pub playbook: &'static ScenarioPlaybook,
    /// That code.
    pub signal: String,
    /// The other scenarios the case's other codes lead to.
    pub also: Vec<&'static str>,
}

/// The scenario `codes` lead to: the first code that names one decides. `None`: none does.
pub fn match_scenario(codes: &[String]) -> Option<ScenarioMatch> {
    let mut found: Option<ScenarioMatch> = None;
    for code in codes {
        for playbook in match_signal(code) {
            match &mut found {
                None => found = Some(ScenarioMatch { playbook, signal: code.clone(), also: Vec::new() }),
                Some(m) if m.playbook.id != playbook.id && !m.also.contains(&playbook.code) => {
                    m.also.push(playbook.code)
                }
                Some(_) => {}
            }
        }
    }
    found
}

/// A catalogue sentence as a check's code: its list's letter, its place, and as many of its
/// words as fit, so the model reads what is asked. Distinct for every sentence of a scenario.
fn check_code(list: char, n: usize, sentence: &str) -> String {
    let mut out = format!("{list}{n}");
    for word in sentence.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()) {
        if out.len() + 1 + word.len() > MAX_CHECK_CODE {
            break;
        }
        out.push('_');
        out.push_str(&word.to_ascii_lowercase());
    }
    out
}

fn check_codes(list: char, sentences: &[&str]) -> Vec<String> {
    sentences.iter().enumerate().map(|(n, s)| check_code(list, n + 1, s)).collect()
}

/// The least a case may be called before any model answers: suspicious when critical, for review
/// when high, not known, or carrying a never-excused signal.
pub fn severity_floor(case: &ShadowCase) -> SeverityFloor {
    match case.severity {
        Some(Severity::Critical) => SeverityFloor::Suspicious,
        Some(Severity::High) | None => SeverityFloor::NeedsReview,
        _ if case.codes.iter().any(|c| NeverExcuseSignal::from_trigger_code(c).is_some()) => SeverityFloor::NeedsReview,
        _ => SeverityFloor::Routine,
    }
}

fn class_for_model(class: ActionClass) -> PlaybookActionClass {
    match class {
        ActionClass::BlockAddress => PlaybookActionClass::BlockAddress,
        ActionClass::RestrictGuest => PlaybookActionClass::RestrictGuest,
        ActionClass::IsolateGuest => PlaybookActionClass::IsolateGuest,
        ActionClass::CollectEvidence => PlaybookActionClass::CollectEvidence,
        ActionClass::ExactUndoFix => PlaybookActionClass::ExactUndoFix,
    }
}

fn class_of(class: PlaybookActionClass) -> Option<ActionClass> {
    Some(match class {
        PlaybookActionClass::None => return None,
        PlaybookActionClass::BlockAddress => ActionClass::BlockAddress,
        PlaybookActionClass::RestrictGuest => ActionClass::RestrictGuest,
        PlaybookActionClass::IsolateGuest => ActionClass::IsolateGuest,
        PlaybookActionClass::CollectEvidence => ActionClass::CollectEvidence,
        PlaybookActionClass::ExactUndoFix => ActionClass::ExactUndoFix,
    })
}

fn cited(doc: &EvidenceV2) -> Vec<String> {
    doc.items().iter().take(MAX_CITED).map(|i| i.event_id.clone()).collect()
}

/// The checklist line 2 is asked under `playbook` about the case `doc` shows.
pub fn checklist_request(playbook: &ScenarioPlaybook, case: &ShadowCase, doc: &EvidenceV2) -> ChecklistRequest {
    ChecklistRequest {
        scenario_code: playbook.code.to_owned(),
        evidence_digest: doc.fingerprint().to_owned(),
        seed_event_id: doc.seed_id().to_owned(),
        known_citation_ids: cited(doc),
        required_corroboration: check_codes('c', playbook.required_corroboration),
        lookalike_disqualifiers: check_codes('l', playbook.lookalike_disqualifiers),
        severity_floor: severity_floor(case),
    }
}

/// The action plan line 2 is asked under `playbook`: only the classes and the time the catalogue
/// lets line 2 name, and only targets the manager itself resolved from the case.
pub fn plan_envelope(playbook: &ScenarioPlaybook, case: &ShadowCase, doc: &EvidenceV2) -> PlaybookEnvelope {
    let line = ModelLine::Line2Investigator;
    let classes = playbook.permitted(ResponseLine::Line2Investigator);
    let mut permitted_actions = vec![PlaybookActionClass::None];
    permitted_actions.extend(classes.iter().map(|c| class_for_model(*c)));
    let lease = |c: &ActionClass| {
        playbook.lease_cap_secs(ResponseLine::Line2Investigator, *c).min(class_for_model(*c).max_lease_secs(line))
    };
    let targets = [&case.machine, &case.outside_source];
    PlaybookEnvelope {
        line,
        scenario_code: playbook.code.to_owned(),
        playbook_version: playbook.version,
        evidence_digest: doc.fingerprint().to_owned(),
        seed_event_id: doc.seed_id().to_owned(),
        known_citation_ids: cited(doc),
        known_target_refs: targets.into_iter().flatten().cloned().collect(),
        permitted_actions,
        max_lease_secs: classes.iter().map(lease).max().unwrap_or(0),
        required_corroboration: check_codes('c', playbook.required_corroboration),
        hard_stops: playbook.line4_yolo.hard_stops.iter().map(|h: &HardStop| h.code().to_owned()).collect(),
        required_recovery_steps: playbook.line4_yolo.post_action_recovery.iter().map(|s| (*s).to_owned()).collect(),
        prior_line_verdict_digest: None,
    }
}

// ------------------------------------------------------------------------------ the proposal

/// What was established about a proposal besides the case's own facts.
#[derive(Clone, Copy, Debug)]
pub struct Established {
    pub evidence_digest_matches: Fact,
    pub corroboration_met: Fact,
    pub lookalikes_ruled_out: Fact,
    pub two_models_agree: Fact,
}

impl Established {
    /// Nothing.
    pub const NOTHING: Self = Self {
        evidence_digest_matches: Fact::NotSupplied,
        corroboration_met: Fact::NotSupplied,
        lookalikes_ruled_out: Fact::NotSupplied,
        two_models_agree: Fact::NotSupplied,
    };
}

/// Hold one proposal against its scenario. What the shadow cannot know is never supplied, which
/// counts as the unsafe answer: the readiness gate, a lease in force, a tested undo, line 4's
/// arming, the owner's answer and window. Whatever comes back, nothing is done with it.
pub fn check_proposal(
    playbook: &ScenarioPlaybook,
    case: &ShadowCase,
    line: ResponseLine,
    class: ActionClass,
    target: Option<&str>,
    lease_secs: u32,
    established: Established,
) -> ProposalVerdict {
    let (target_protected, target_eligible) = case.target(class, target);
    evaluate_proposal(&ActionProposalCheck {
        scenario: playbook.id,
        line,
        action: class,
        severity: case.severity,
        lease_secs: (class.rules().max_seconds > 0 || lease_secs > 0).then_some(lease_secs),
        target_protected,
        target_eligible,
        readiness_gate_passed: Fact::NotSupplied,
        evidence_digest_matches: established.evidence_digest_matches,
        corroboration_met: established.corroboration_met,
        lookalikes_ruled_out: established.lookalikes_ruled_out,
        single_unauthenticated_flow_only: case.network_only,
        two_models_agree: established.two_models_agree,
        under_active_lease: Fact::NotSupplied,
        undo_tested: Fact::NotSupplied,
        yolo_armed_by_owner: Fact::NotSupplied,
        owner: OwnerAnswer::None,
        owner_window_elapsed: Fact::NotSupplied,
    })
}

fn verdict_value(line: ResponseLine, class: ActionClass, verdict: ProposalVerdict) -> Value {
    let (code, reason) = match verdict {
        ProposalVerdict::PermittedForExecution => ("permitted_for_execution", None),
        ProposalVerdict::PermittedForProposalOnly => ("permitted_for_proposal_only", None),
        ProposalVerdict::RequiresHumanApproval => ("requires_human_approval", None),
        ProposalVerdict::Refused { reason } => ("refused", Some(reason.code())),
    };
    Value::Object(map_of([
        ("line", Value::from(line.code())),
        ("action", Value::from(class.code())),
        ("verdict", Value::from(code)),
        ("reason", reason.map_or(Value::Null, Value::from)),
        ("execution", Value::from(EXECUTION_AUTHORITY)),
    ]))
}

// -------------------------------------------------------------------------------- the models

/// What a playbook model is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Line 2's checklist.
    Checklist,
    /// Line 2's action plan.
    Plan,
    /// Line 3's criticism of the plan.
    Critic,
}

/// The models a playbook may be put to. The manager has none ([module documentation](self)); an
/// answer is waited for, so this is for tests and embedding.
pub trait PlaybookModels {
    /// The model behind line 2 or line 3, by a name that tells its family.
    fn family(&self, line: ModelLine) -> String;
    /// The model's answer, or a fixed code.
    fn ask(&mut self, ask: Ask, messages: &[Message]) -> std::result::Result<Vec<u8>, &'static str>;
}

fn rank(v: PlanVerdict) -> u8 {
    match v {
        PlanVerdict::Routine => 0,
        PlanVerdict::NeedsReview => 1,
        PlanVerdict::Suspicious => 2,
    }
}

fn stricter(a: PlanVerdict, b: PlanVerdict) -> PlanVerdict {
    if rank(a) >= rank(b) { a } else { b }
}

/// `status` and `reason` of a part that did not come to a result.
fn part(status: &str, reason: &str) -> Value {
    Value::Object(map_of([("status", Value::from(status)), ("reason", Value::from(reason))]))
}

fn checklist_value(scored: &ScoredChecklist) -> Value {
    let list = |checks: &[CheckResult]| {
        let one = |c: &CheckResult| {
            Value::Object(map_of([("code", Value::from(c.code.as_str())), ("answer", Value::from(c.answer.code()))]))
        };
        Value::Array(checks.iter().map(one).collect())
    };
    Value::Object(map_of([
        ("status", Value::from("scored")),
        ("claimed_disposition", Value::from(scored.claimed_disposition().code())),
        ("computed_floor", Value::from(scored.computed_floor().code())),
        ("model_overruled_by_floor", Value::from(scored.model_overruled_by_floor())),
        ("disposition", Value::from(scored.disposition().code())),
        ("required_corroboration", list(scored.corroboration())),
        ("lookalike_disqualifiers", list(scored.lookalikes())),
        ("digest", Value::from(scored.digest())),
    ]))
}

fn plan_value(plan: &ValidatedActionPlan) -> Value {
    let p = plan.plan();
    Value::Object(map_of([
        ("status", Value::from("validated")),
        ("disposition", Value::from(p.disposition.code())),
        ("abstain", Value::from(p.abstain)),
        ("confidence_bps", Value::from((p.confidence * 10_000.0).round() as i64)),
        ("proposed_action", Value::from(p.proposed_action.code())),
        // One of the manager's own targets: the envelope holds no other.
        ("target_ref", p.target_ref.as_deref().map_or(Value::Null, Value::from)),
        ("lease_secs", Value::from(i64::from(p.lease_secs))),
        ("plan_disposition", Value::from(plan.disposition().code())),
        ("digest", Value::from(plan.digest())),
    ]))
}

fn critic_value(critic: &ValidatedCriticVerdict) -> Value {
    let axes = critic.axes().iter().map(|a| (a.axis.code(), Value::from(a.finding.code())));
    Value::Object(map_of([
        ("status", Value::from("validated")),
        ("verdict", Value::from(critic.verdict().code())),
        ("agrees", Value::from(critic.is_agreement())),
        ("axes", Value::Object(map_of(axes))),
        ("digest", Value::from(critic.digest())),
    ]))
}

fn established(scored: Option<&ScoredChecklist>, agree: Fact) -> Established {
    // Every check of the list answered so, and there was one.
    let all = |list: &[CheckResult], answer: CheckAnswer| {
        Fact::from_bool(!list.is_empty() && list.iter().all(|c| c.answer == answer))
    };
    Established {
        // The answers were held to this document's digest when they were read.
        evidence_digest_matches: Fact::Yes,
        corroboration_met: scored.map_or(Fact::NotSupplied, |s| all(s.corroboration(), CheckAnswer::Yes)),
        lookalikes_ruled_out: scored.map_or(Fact::NotSupplied, |s| all(s.lookalikes(), CheckAnswer::No)),
        two_models_agree: agree,
    }
}

/// Look at a case under its scenario: the record of it. Pure but for `models`, which are asked
/// when given. Never fails: what could not be done is named in the record.
pub fn evaluate(case: &ShadowCase, models: Option<&mut dyn PlaybookModels>, now: f64) -> Map {
    let mut out = map_of([
        ("case_id", Value::from(case.case_id.as_str())),
        ("at", Value::from(now.max(0.0).floor() as i64)),
        ("severity", case.severity.map_or(Value::Null, |s| Value::from(s.as_str()))),
        ("catalogue_version", Value::from(CATALOGUE_VERSION)),
        ("execution", Value::from(EXECUTION_AUTHORITY)),
        ("authority", Value::from(EXECUTION_AUTHORITY)),
    ]);
    let Some(found) = match_scenario(&case.codes) else {
        out.insert("status".into(), Value::from(NO_SCENARIO));
        return out;
    };
    let playbook = found.playbook;
    out.extend(map_of([
        ("scenario", Value::from(playbook.code)),
        ("scenario_version", Value::from(playbook.version)),
        ("signal", Value::from(found.signal.as_str())),
        ("also_matched", Value::Array(found.also.iter().map(|c| Value::from(*c)).collect())),
    ]));
    // What the catalogue would say now, with the document line 2 was shown and nothing else.
    let shown = Established {
        evidence_digest_matches: if case.document.is_some() { Fact::Yes } else { Fact::NotSupplied },
        ..Established::NOTHING
    };
    let mut preview = Vec::new();
    for line in ResponseLine::ALL {
        for class in playbook.permitted(line) {
            let lease = playbook.lease_cap_secs(line, *class);
            let verdict = check_proposal(playbook, case, line, *class, case.target_for(*class), lease, shown);
            preview.push(verdict_value(line, *class, verdict));
        }
    }
    out.insert("catalogue_preview".into(), Value::Array(preview));

    let floor = severity_floor(case);
    let least = match floor {
        SeverityFloor::Suspicious => PlanVerdict::Suspicious,
        // With no valid answer a case is never called routine.
        SeverityFloor::NeedsReview | SeverityFloor::Routine => PlanVerdict::NeedsReview,
    };
    out.insert("disposition".into(), Value::from(least.code()));
    let Some(document) = case.document.as_deref() else {
        out.insert("status".into(), Value::from("evidence_not_v2"));
        return out;
    };
    let built = (|| -> Result<_> {
        let doc = EvidenceV2::from_slice(document.as_bytes())?;
        let checklist = checklist_request(playbook, case, &doc);
        let envelope = plan_envelope(playbook, case, &doc);
        let asked = (build_checklist_prompt(&checklist, document)?, build_playbook_prompt(&envelope, document)?);
        Ok((checklist, envelope, asked))
    })();
    let (checklist, envelope, (checklist_prompt, plan_prompt)) = match built {
        Ok(built) => built,
        Err(error) => {
            out.insert("status".into(), Value::from("request_refused"));
            out.insert("reason".into(), Value::from(error.code()));
            return out;
        }
    };
    out.extend(map_of([
        ("evidence_digest", Value::from(checklist.evidence_digest.as_str())),
        ("checklist_prompt_sha256", Value::from(checklist_prompt.sha256())),
        ("plan_prompt_sha256", Value::from(plan_prompt.sha256())),
    ]));
    let Some(models) = models else {
        out.insert("status".into(), Value::from("requests_built"));
        out.insert("models".into(), part("not_asked", "no_playbook_model"));
        return out;
    };

    // Line 2: the checklist, then the plan.
    let scored = models
        .ask(Ask::Checklist, &checklist_prompt.messages())
        .and_then(|raw| parse_and_score_checklist(&raw, &checklist).map_err(|e| e.code()));
    let plan = models
        .ask(Ask::Plan, &plan_prompt.messages())
        .and_then(|raw| parse_and_validate_reply(&raw, &envelope).map_err(|e| e.code()));
    out.insert("status".into(), Value::from("evaluated"));
    out.insert(
        "checklist".into(),
        match &scored {
            Ok(scored) => checklist_value(scored),
            Err(code) => part("refused", code),
        },
    );
    out.insert(
        "plan".into(),
        match &plan {
            Ok(plan) => plan_value(plan),
            Err(code) => part("refused", code),
        },
    );
    // The floor only rises: the checklist's own (its request's severity floor included), then a
    // plan that calls the case worse. A plan refused or missing is no answer, whatever the
    // checklist said.
    let called = scored.as_ref().map_or(least, ScoredChecklist::disposition);
    let called = stricter(called, plan.as_ref().map_or(least, |p| p.plan().disposition));
    out.insert("disposition".into(), Value::from(called.code()));

    // The action it names, if any.
    let proposed = plan.as_ref().ok().and_then(|p| Some((p, class_of(p.plan().proposed_action)?)));
    let Some((plan, class)) = proposed else {
        out.insert("critic".into(), part("not_asked", "nothing_proposed"));
        return out;
    };
    let (target, lease) = (plan.plan().target_ref.as_deref(), plan.plan().lease_secs);
    let scored = scored.as_ref().ok();
    let mut proposals = Vec::new();
    let verdict = check_proposal(
        playbook,
        case,
        ResponseLine::Line2Investigator,
        class,
        target,
        lease,
        established(scored, Fact::NotSupplied),
    );
    proposals.push(verdict_value(ResponseLine::Line2Investigator, class, verdict));
    // A refused proposal, or one of a case the floor does not call suspicious, goes no further.
    let critic = if verdict != ProposalVerdict::PermittedForProposalOnly {
        Err(("not_asked", "proposal_refused"))
    } else if called != PlanVerdict::Suspicious
        || scored.is_none_or(|s| s.computed_floor() != ComputedFloor::MustEscalateSuspicious)
    {
        Err(("not_asked", "not_corroborated"))
    } else {
        ask_critic(models, plan, &envelope, document)
    };
    let agree = Fact::from_bool(critic.as_ref().is_ok_and(ValidatedCriticVerdict::is_agreement));
    for line in [ResponseLine::Line3ActionReviewer, ResponseLine::Line4AutonomousYolo] {
        let verdict = check_proposal(playbook, case, line, class, target, lease, established(scored, agree));
        proposals.push(verdict_value(line, class, verdict));
    }
    out.insert(
        "critic".into(),
        match &critic {
            Ok(critic) => critic_value(critic),
            Err((status, reason)) => part(status, reason),
        },
    );
    out.insert("proposals".into(), Value::Array(proposals));
    out
}

/// Put a plan to line 3. The two models' families are compared before anything is asked.
fn ask_critic(
    models: &mut dyn PlaybookModels,
    plan: &ValidatedActionPlan,
    asked: &PlaybookEnvelope,
    document: &str,
) -> std::result::Result<ValidatedCriticVerdict, (&'static str, &'static str)> {
    let p = plan.plan();
    let envelope = CriticEnvelope {
        evidence_digest: asked.evidence_digest.clone(),
        line2_model_family: models.family(ModelLine::Line2Investigator),
        line3_model_family: models.family(ModelLine::Line3ActionReviewer),
        line2_plan_digest: plan.digest(),
        proposed_action: p.proposed_action,
        target_ref: p.target_ref.clone().unwrap_or_default(),
        lease_secs: p.lease_secs,
        undo_basis: p.undo_basis.clone().unwrap_or_default(),
        scenario_code: asked.scenario_code.clone(),
        known_citation_ids: asked.known_citation_ids.clone(),
    };
    let prompt = build_adversarial_critic_prompt(&envelope, document).map_err(|e| ("not_asked", e.code()))?;
    let raw = models.ask(Ask::Critic, &prompt.messages()).map_err(|code| ("refused", code))?;
    parse_and_validate_critic_reply(&raw, &envelope).map_err(|e| ("refused", e.code()))
}

// --------------------------------------------------------------------------------- the record

/// The records as kept.
#[derive(Default)]
struct Kept {
    next_seq: i64,
    dropped: i64,
    /// By sequence, oldest first.
    records: Vec<Map>,
}

fn encode(kept: &Kept) -> Vec<u8> {
    canonical::to_vec(&Value::Object(map_of([
        ("schema", Value::from(SCHEMA)),
        ("execution", Value::from(EXECUTION_AUTHORITY)),
        ("authority", Value::from(EXECUTION_AUTHORITY)),
        ("next_seq", Value::from(kept.next_seq)),
        ("dropped", Value::from(kept.dropped)),
        ("records", Value::Array(kept.records.iter().cloned().map(Value::Object).collect())),
    ])))
}

fn none_of_it(m: &Map) -> bool {
    ["execution", "authority"].iter().all(|k| m.get(*k).and_then(Value::as_str) == Some(EXECUTION_AUTHORITY))
}

/// Read the file strictly: exactly the canonical text this module writes, and no record that
/// claims an authority.
fn decode(bytes: &[u8]) -> Option<Kept> {
    let value = strict::parse(bytes, &strict::Limits::with_max_bytes(MAX_FILE_BYTES)).ok()?;
    let m = value.as_object().filter(|m| m.len() == 6)?;
    if m.get("schema").and_then(Value::as_str) != Some(SCHEMA) || !none_of_it(m) || canonical::to_vec(&value) != bytes {
        return None;
    }
    let number = |key: &str| m.get(key)?.as_i64().filter(|n| *n >= 0);
    let mut kept = Kept { next_seq: number("next_seq")?, dropped: number("dropped")?, records: Vec::new() };
    let list = m.get("records")?.as_array().filter(|l| l.len() <= MAX_RECORDS)?;
    let mut last = -1;
    for record in list {
        let r = record.as_object().filter(|r| none_of_it(r))?;
        let seq = r.get("seq")?.as_i64().filter(|s| *s > last && *s < kept.next_seq)?;
        r.get("case_id")?.as_str().filter(|id| (1..=MAX_ID).contains(&id.len()))?;
        last = seq;
        kept.records.push(r.clone());
    }
    Some(kept)
}

/// The shadow in the running manager.
pub struct ScenarioShadow {
    file: PathBuf,
    kept: Kept,
    models: Option<Box<dyn PlaybookModels + Send>>,
    /// Why the file could not be used. Nothing is looked at or written then.
    fault: Option<&'static str>,
    save_fault: Option<&'static str>,
    counts: BTreeMap<String, u64>,
}

impl ScenarioShadow {
    /// The shadow of the state directory `state`. Never fails.
    pub fn open(state: &Path) -> Self {
        let file = state.join(FILE);
        let (kept, fault) = match read_private_file_bounded(&file, MAX_FILE_BYTES as u64, ModeRule::ExactlyOwnerRw) {
            Ok(bytes) => match decode(&bytes) {
                Some(kept) => (kept, None),
                None => (Kept::default(), Some(INVALID)),
            },
            Err(StoreError::Missing) => (Kept::default(), None),
            Err(_) => (Kept::default(), Some(UNREADABLE)),
        };
        if let Some(code) = fault {
            eprintln!("spudd: the scenario playbooks' shadow records cannot be used: {code}; none is made");
        }
        Self { file, kept, models: None, fault, save_fault: None, counts: BTreeMap::new() }
    }

    /// Put the playbooks to these models (tests and embedding).
    pub fn set_models(&mut self, models: Box<dyn PlaybookModels + Send>) {
        self.models = Some(models);
    }

    /// Look at a case line 2's review of which was just recorded (its outcome and disposition
    /// codes), and keep the record. Never fails.
    pub fn consider(&mut self, case: &ShadowCase, outcome: &str, disposition: Option<&str>, now: f64) {
        if self.fault.is_some() || !(1..=MAX_ID).contains(&case.case_id.len()) {
            *self.counts.entry("not_kept".into()).or_default() += 1;
            return;
        }
        let models = self.models.as_deref_mut().map(|m| m as &mut dyn PlaybookModels);
        let mut record = evaluate(case, models, now);
        let review =
            map_of([("outcome", Value::from(outcome)), ("disposition", disposition.map_or(Value::Null, Value::from))]);
        record.insert("live_review".into(), Value::Object(review));
        let status = record.get("status").and_then(Value::as_str).unwrap_or("unknown").to_owned();
        *self.counts.entry(status).or_default() += 1;
        record.insert("seq".into(), Value::from(self.kept.next_seq));
        self.kept.next_seq = self.kept.next_seq.saturating_add(1);
        self.kept.records.retain(|r| r.get("case_id").and_then(Value::as_str) != Some(case.case_id.as_str()));
        self.kept.records.push(record);
        self.save();
    }

    fn save(&mut self) {
        let mut bytes = encode(&self.kept);
        while self.kept.records.len() > MAX_RECORDS || (bytes.len() > MAX_FILE_BYTES && !self.kept.records.is_empty()) {
            self.kept.records.remove(0);
            self.kept.dropped = self.kept.dropped.saturating_add(1);
            bytes = encode(&self.kept);
        }
        self.save_fault = write_private_file_atomic(&self.file, &bytes).err().map(|_| SAVE_FAILED);
    }

    /// The records kept, oldest first.
    pub fn records(&self) -> &[Map] {
        &self.kept.records
    }

    /// Why no record is made, or none could be saved.
    pub fn fault(&self) -> Option<&'static str> {
        self.fault.or(self.save_fault)
    }

    /// The `scenario_playbooks` object of line 2's health.
    pub fn health(&self) -> serde_json::Value {
        serde_json::json!({
            "mode": "shadow",
            "catalogue_version": CATALOGUE_VERSION,
            "models": if self.models.is_some() { "injected" } else { "none" },
            "cases": self.counts,
            "counter_scope": "since_start",
            "records_kept": self.kept.records.len(),
            "records_dropped": self.kept.dropped,
            "fault": self.fault(),
            "execution": EXECUTION_AUTHORITY,
            "authority": EXECUTION_AUTHORITY,
        })
    }
}
