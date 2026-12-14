//! Line 3, the big model, in trial (`docs/MODEL-LINES.md`, sections 2, 3, 6 and build slices 5
//! and 6).
//!
//! **What it does.** A large language model is asked about a case **only when an action is on
//! the table**: a class's shadow decision in the action step is a would-act or a wait, or, only
//! with `use_line2_proposals = true` (off by default), line 2 said `suspicious` with a class. It is shown the evidence version 2 document line 2 was shown
//! (the stored one, `manager_review_sent`), so both answers name one fingerprint; when none was
//! kept, line 3 builds one, keeps it with the round, and line 2 (which saw another, or none)
//! cannot agree. It answers in verdict version 2, its reasoning in the contract's summary and
//! uncertainties: untrusted text, kept for the owner, read by nothing that decides.
//!
//! **The agreement rule.** Line 2 is the response library's role `Large`, line 3 its role
//! `Decision` (line 1 is `Small` and is never given). The action step decides the class again
//! with both verdicts, line 3's proposal and line 2's only with `use_line2_proposals` (otherwise
//! line 2's proposal is recorded only, as `[review] use_proposals` says), and the stored fingerprint as the evidence digest each
//! model saw ([`crate::actions::decide_with_lines`]); the library's model check is unchanged: two
//! agreeing models by name, one of them `Decision`, both on the same evidence, and any dissent
//! or doubt stops it. **Two lines must be two models** for a class that needs two agreeing models
//! (`restrict_guest`, `isolate_guest`, `exact_undo_fix`): line 2's profile (the models file's one
//! `investigate` profile, for the answer it kept with that profile) and line 3's, with the model
//! each server named, must be different models by `spud_ai::profiles::distinct_models` (two routes
//! or two pinned weights, never one served name). Otherwise "would act" is not recorded and the
//! round's reasons say `not_two_distinct_models`; line 2's profile unknown counts as one model.
//! Health's `two_models_check` says how it is checked. **Line 2 in advice mode is never given**
//! (advice has no power): then no
//! agreement is possible and line 3's answer is recorded only (`advice_only`). Without a line 2
//! verdict: `no_second_line`.
//!
//! **Nothing is performed.** The decision is made with every class in shadow and written only
//! to line 3's own table ([`crate::action_store`]): a recorded "would act" or "would not act,
//! because …". No ledger row, no wait, no dispatch, no executor: this module has no route to
//! one. An "act now" (impossible with that board) is recorded as `refused_live`.
//!
//! **Off unless set.** Without `[review.action]` there is no line 3: no table, no call, no offer,
//! no health member, exactly as before. With it, `mode = "trial"` is the only value.
//!
//! **When a round starts.** At most one at a time, checked in upkeep before line 2 and line 1 (a
//! round goes first), never while their call runs, and they wait for it (one gate, one call).
//! A round needs all of: no pressure; not standing back (after [`FAILURES_BEFORE_STANDING_BACK`]
//! failed rounds in a row, [`STAND_BACK_SECONDS`]); fewer than `max_rounds_per_day` rounds this
//! UTC day (counted from the table, so a restart grants none); a place in the **same** hourly
//! budget as line 2 (`[review] max_per_hour`, counted in `live_review_calls`, which line 2 and
//! `spudd qualify-model` share) and its spacing; the quiet-host permit (`[review] permit_file`),
//! read fresh; the SSH gate's pinned files. A case the action step put on the table waits for
//! line 2's answer about it, at most [`LINE2_WAIT_SECONDS`].
//!
//! **Time.** One call of at most `call_seconds` (the profile's own `timeout_seconds` must be no
//! longer; the gate's backend loads the model on demand). `load_wait_seconds` is the round's
//! overall deadline: a round still running then is recorded `timed_out`, and whatever it answers
//! later is dropped (counted `late_answers`). The round's place in the shared schedule
//! (`live_review_calls.next_at`, which line 2 and `spudd qualify-model` read) is reserved to
//! `load_wait_seconds` plus the spacing when it starts, kept at least the spacing ahead of every
//! pass while its call still runs (past the deadline too), and set to its end plus the spacing
//! when it answers, late or not (review 2026-11-27, decisions F4).
use crate::{
    Error, Result,
    action_store::{self, Answer, Begin, Line2, Waiting},
    actions::LinesDecision,
    console_changes::model_control::{self, Choice},
    model_permit::{GateFiles, Look, PermitSettings},
    runtime::Manager,
};
use serde::Deserialize;
use spud_ai::inference::transport::InferenceTransport;
use spud_console::model_control::Selection;
use spud_proto::{Map, Value, types::Timestamp};
use spud_response::auto::{
    ActionClass,
    decide::{self, Confidence, Decision, ModelRole, Says, Stance, Verdict},
};
use std::collections::BTreeMap;

pub mod door;
pub mod door_relay;
pub mod door_socket;
pub(crate) mod door_store;

/// The only mode this build accepts.
pub const MODE_TRIAL: &str = "trial";
/// Default rounds in a UTC day.
pub const DEFAULT_MAX_ROUNDS_PER_DAY: u32 = 6;
/// Highest `max_rounds_per_day`.
pub const MAX_ROUNDS_PER_DAY: u32 = 48;
/// Default limit for one call, seconds.
pub const DEFAULT_CALL_SECONDS: u64 = 600;
/// Default overall deadline of a round, seconds.
pub const DEFAULT_LOAD_WAIT_SECONDS: u64 = 900;
/// Highest overall deadline of a round, seconds.
pub const MAX_LOAD_WAIT_SECONDS: u64 = 3600;
/// How long a case the action step put on the table waits for line 2's answer, seconds.
pub const LINE2_WAIT_SECONDS: f64 = 900.0;
/// Failed rounds in a row before line 3 stands back.
pub const FAILURES_BEFORE_STANDING_BACK: u32 = 3;
/// How long it stands back.
pub const STAND_BACK_SECONDS: f64 = 3600.0;
/// Cases tried per pass before one is asked (the rest not asked for their own reasons).
const TRIED_PER_PASS: u32 = 8;
/// The faults line 3 reports, and no others.
pub const FAULTS: [&str; 7] = [
    "no_model_service",
    "no_review_budget",
    "budget_without_permit_file",
    "model_settings_invalid",
    "action_store",
    "action_worker_lost",
    "action_thread",
];
/// Reasons a ready round did not start, in a fixed order (with every permit refusal and the
/// gate files' codes).
pub const SKIPS: [&str; 8] = [
    "round_running",
    "other_line_running",
    "host_pressure",
    "standing_back",
    "rounds_used",
    "budget_used",
    "spacing",
    "nothing_to_ask",
];

/// `[review.action]` of the site file: line 3, the big model.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionSection {
    /// `"trial"`: ask and record only. Required.
    #[serde(default)]
    pub mode: Option<String>,
    /// Rounds in a UTC day, 1 to [`MAX_ROUNDS_PER_DAY`]. Absent: [`DEFAULT_MAX_ROUNDS_PER_DAY`].
    #[serde(default = "default_rounds")]
    pub max_rounds_per_day: u32,
    /// The longest one call may take, seconds (5 to
    /// `spud_ai::inference::router::MAX_ACTION_CALL_SECONDS`, 900). Absent:
    /// [`DEFAULT_CALL_SECONDS`]. The profile's `timeout_seconds` must be no longer.
    #[serde(default = "default_call_seconds")]
    pub call_seconds: u64,
    /// The round's overall deadline, seconds (`call_seconds` to [`MAX_LOAD_WAIT_SECONDS`]):
    /// the gate's backend loads the model on demand, so the manager does not wait for a load of
    /// its own. Absent: [`DEFAULT_LOAD_WAIT_SECONDS`].
    #[serde(default = "default_load_wait")]
    pub load_wait_seconds: u64,
    /// Let line 2's proposed class reach line 3: a proposal puts a case on line 3's table and is
    /// one of the classes the agreement is decided on. Off by default (review 2026-11-27,
    /// decisions F3): line 2's proposals are recorded only (`[review] use_proposals` is refused by
    /// this build), so without this setting a round is started only by the action step's own
    /// would-act or wait and decided only on its classes. An explicit owner setting; trial only.
    #[serde(default)]
    pub use_line2_proposals: bool,
    /// Who drives line 3: `"round"` (absent: the manager's own one-call round, as before) or
    /// `"door"` (the harness door, [`crate::live_action::door`]; needs `[review.action.door]`). With the
    /// door the one-call round does not run: a case is never asked twice.
    #[serde(default)]
    pub driver: Option<String>,
    /// `[review.action.door]`: the harness door's bounds, only with `driver = "door"`.
    #[serde(default)]
    pub door: Option<crate::live_action::door::DoorSection>,
}

fn default_rounds() -> u32 {
    DEFAULT_MAX_ROUNDS_PER_DAY
}
fn default_call_seconds() -> u64 {
    DEFAULT_CALL_SECONDS
}
fn default_load_wait() -> u64 {
    DEFAULT_LOAD_WAIT_SECONDS
}

impl ActionSection {
    /// Check the bounds.
    pub fn validate(&self) -> std::result::Result<(), String> {
        match self.mode.as_deref() {
            Some(MODE_TRIAL) => {}
            Some(_) => return Err("review.action.mode: only_trial_in_this_build".into()),
            None => return Err("review.action.mode: required".into()),
        }
        if !(1..=MAX_ROUNDS_PER_DAY).contains(&self.max_rounds_per_day) {
            return Err("review.action.max_rounds_per_day: out_of_range".into());
        }
        if !spud_ai::inference::router::action_call_seconds_allowed(self.call_seconds) {
            return Err("review.action.call_seconds: out_of_range".into());
        }
        if !(self.call_seconds..=MAX_LOAD_WAIT_SECONDS).contains(&self.load_wait_seconds) {
            return Err("review.action.load_wait_seconds: out_of_range".into());
        }
        crate::live_action::door::validate_driver(self.driver.as_deref(), self.door.as_ref())
    }

    /// The harness door drives line 3 (`driver = "door"` with its section, both checked).
    pub fn door_driven(&self) -> bool {
        self.door.is_some()
    }
}

/// The real client as a transport: one profile asked once per request.
struct OneCall {
    model: spud_ai::inference::router::OneModel,
}

impl InferenceTransport for OneCall {
    fn exchange(&mut self, _: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        Err(spud_ai::error::AiError::rejected("inference_scope_required"))
    }
    fn review(&mut self, request: &[u8], scope: &spud_ai::verdict::VerdictScope) -> spud_ai::error::AiResult<Vec<u8>> {
        self.model.review(request, scope)
    }
    fn adapter_name(&self) -> &'static str {
        "configured_models"
    }
    fn served_model(&self) -> Option<String> {
        self.model.served_model()
    }
}

/// Who line 2 and line 3 are, for the rule that two agreeing lines must be two models. One per
/// line 3, so the size of its larger variant does not matter.
#[allow(clippy::large_enum_variant)]
enum LineModels {
    /// From the models file: line 2's one `investigate` profile (`None` when the file does not
    /// name exactly one) and line 3's `action_review` profile.
    Configured { line2: Option<spud_ai::profiles::Profile>, line3: spud_ai::profiles::Profile },
    /// Transports injected by an embedder or a test: two separate transports, not checked.
    Injected,
    /// The harness door drives line 3: its model's name is the driver's claim, never checked
    /// (coordinator's decision 6).
    DriverClaimed,
}

/// Whether line 2's answer and line 3's may count as two different models
/// (`spud_ai::profiles::distinct_models`, review 2026-11-27, model library F6). `None` for injected
/// transports. Fails closed: `false` when line 2's profile is not known, or when the answer it
/// kept was made with another profile than the one the models file names now.
fn two_models(models: &LineModels, line2: &Line2, line3_served: Option<&str>) -> Option<bool> {
    let LineModels::Configured { line2: profile2, line3 } = models else { return None };
    let Some(profile2) = profile2 else { return Some(false) };
    let same_setup = match (&line2.profile_sha256, profile2.hash()) {
        (Some(kept), Ok(now)) => *kept == now,
        _ => false,
    };
    Some(same_setup && spud_ai::profiles::distinct_models((profile2, line2.served_model.as_deref()), (line3, line3_served)))
}

/// The reason recorded when the two lines agreed on a class that needs two agreeing models but
/// are not two different models: "would act" is not recorded.
pub const NOT_TWO_MODELS: &str = "not_two_distinct_models";
/// The reason recorded, with the harness door as driver, for a class that needs two agreeing
/// models: the driver's model name is its own claim, so "would act" is never recorded
/// (coordinator's decision 6).
pub const DRIVER_CLAIMED: &str = "driver_claimed_not_checked";

/// How the rule that two agreeing lines must be two models is checked for one answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TwoModels {
    /// By the models file ([`two_models`]): whether they are two models.
    Checked(bool),
    /// Injected transports, or line 2 unknown: not checked (as before).
    NotChecked,
    /// The harness door's driver named the model: a claim, never checked.
    DriverClaimed,
}

/// What building a case's document needs besides the transaction.
struct Gathered<'a> {
    names: &'a spud_ai::registry::SiteEnrollment,
    state: &'a std::path::Path,
    closing: &'a crate::closing::Slot,
    now: Timestamp,
}

type Model = Box<dyn InferenceTransport + Send>;
type Outcome = (Model, Result<Map>, u64);

struct Job {
    seq: i64,
    waiting: Waiting,
    fingerprint: String,
    asked_at: f64,
    /// The overall deadline passed: the round is recorded `timed_out` already.
    expired: bool,
    handle: std::thread::JoinHandle<Outcome>,
}

/// Line 3 in the live manager.
pub(crate) struct ActionLine {
    section: ActionSection,
    fault: Option<&'static str>,
    fault_detail: Option<&'static str>,
    model: Option<Model>,
    model_name: String,
    profile_sha256: Option<String>,
    /// Line 2's and line 3's profiles, for the two-models rule.
    models: LineModels,
    guard: spud_ai::budget::PromptGuard<'static>,
    budget_per_hour: u32,
    spacing_seconds: u32,
    permit: Option<PermitSettings>,
    gate_files: Option<GateFiles>,
    machines: crate::live_review::MachineFacts,
    /// The instruction version the site sets for the second line's requests (`[review]
    /// instruction_version`): the version of the document line 3 is shown (decision K5). Line
    /// 3's own instruction is not changed by it.
    instruction: spud_ai::evidence_v2::InstructionVersion,
    job: Option<Job>,
    look: Option<(f64, Look)>,
    failures_in_a_row: u32,
    standing_back_until: f64,
    pruned_day: i64,
    skips: BTreeMap<&'static str, u64>,
    rounds_since_start: u64,
    since: BTreeMap<String, u64>,
    offer_errors_counted: u64,
    state_seen: Option<(&'static str, f64)>,
    /// The harness door, when it drives line 3 (`driver = "door"`); `None` otherwise.
    door: Option<crate::live_action::door::DoorLine>,
    /// A model chosen from the console: its answers are recorded and decide nothing, not even
    /// the recorded "would act".
    advice: bool,
    /// The owner paused the models from the console ([`crate::console_changes::model_control`]): no round starts.
    paused: bool,
    /// Another model is about to take this one's place: no round starts until then.
    switching: bool,
}

/// The profile line 3 is given when a transport is injected (tests and embedding). Built through
/// the profile's own reader, so members a newer `spud-ai` adds take their defaults.
fn injected_profile(call_seconds: u64) -> Result<spud_ai::profiles::Profile> {
    use spud_ai::profiles::{Mode, PromptFormat, Role, TokenizerMode, Transport};
    let value = serde_json::json!({
        "id": "defense-big",
        "roles": [Role::ActionReview],
        "mode": Mode::Shadow,
        "transport": Transport::SshGate,
        "endpoint": null,
        "allow_external": false,
        "key_file": null,
        "context_tokens": 8192,
        "output_tokens": 640,
        "tokenizer": TokenizerMode::Conservative,
        "prompt_format": PromptFormat::Chat,
        "constrained_json": true,
        "concurrency": 1,
        "timeout_seconds": call_seconds,
        "connect_timeout_seconds": 8,
    });
    serde_json::from_value(value).map_err(|_| Error::new("invalid_model_profile"))
}

impl ActionLine {
    /// Line 3 as the site and the command line ask for it: `None` without `[review.action]`.
    /// Never fails: a line 3 that cannot work is a fault shown in health, and the manager runs
    /// on. Opened after the action step, which it asks to offer cases.
    pub(crate) fn open(
        site: &crate::site::SiteConfig,
        config: Option<&crate::live_review::ReviewConfig>,
        manager: &mut Manager,
    ) -> Option<Self> {
        Self::open_with(site, config, manager, Choice::SITE)
    }

    /// [`ActionLine::open`] with the model chosen from the console ([`crate::console_changes::model_control`]):
    /// any but the site's own only gives advice.
    pub(crate) fn open_with(
        site: &crate::site::SiteConfig,
        config: Option<&crate::live_review::ReviewConfig>,
        manager: &mut Manager,
        choice: Choice<'_>,
    ) -> Option<Self> {
        let section = site.review().action.as_ref()?;
        let mut line = Self::with_settings(site, section);
        if let Some(door) = &section.door {
            // The door's driver asks its own model: no model service, budget or permit of the
            // manager's is used, and the one-call round never runs.
            line.models = LineModels::DriverClaimed;
            line.activate_door(manager, door);
            return Some(line);
        }
        if site.review().max_per_hour == 0 {
            return Some(line.faulted("no_review_budget", None));
        }
        if line.permit.is_none() {
            return Some(line.faulted("budget_without_permit_file", None));
        }
        line.advice = *choice.selection != Selection::Default;
        if let Some(config) = config {
            line.spacing_seconds = config.budget.spacing_seconds;
        }
        let made = match (choice.selection, config) {
            (Selection::Custom(custom), _) => custom_client(custom, choice, section.call_seconds),
            (Selection::OAuth(oauth), _) => oauth_client(oauth, choice, section.call_seconds),
            (_, None) => return Some(line.faulted("no_model_service", None)),
            (selection, Some(config)) => {
                let selection = model_control::resolved(site, config, spud_console::model_control::Slot::Big, selection);
                client(config, section.call_seconds, &selection)
            }
        };
        match made {
            Ok((model, profile, line2, gate_files)) => {
                line.model_name.clone_from(&profile.id);
                line.profile_sha256 = match choice.selection {
                    Selection::Custom(_) | Selection::OAuth(_) => Some(choice.digest()),
                    _ => profile.hash().ok(),
                };
                line.guard = profile.guard();
                line.gate_files = gate_files;
                line.models = LineModels::Configured { line2, line3: profile };
                line.activate(manager, model);
            }
            Err(error) => return Some(line.faulted("model_settings_invalid", Some(error.code()))),
        }
        Some(line)
    }

    /// Line 3 with an injected transport (tests and embedding), with the site's settings, as a
    /// made-up `defense-big` profile whose time limit is the site's `call_seconds`.
    pub(crate) fn injected(site: &crate::site::SiteConfig, manager: &mut Manager, transport: Model, spacing_seconds: u32) -> Result<Self> {
        let section = site.review().action.as_ref().ok_or(Error::new("action_line_not_set"))?;
        if section.door_driven() {
            return Err(Error::new("action_driver_is_door"));
        }
        let mut line = Self::with_settings(site, section);
        if site.review().max_per_hour == 0 {
            return Err(Error::new("no_review_budget"));
        }
        if line.permit.is_none() {
            return Err(Error::new("budget_without_permit_file"));
        }
        let profile = injected_profile(section.call_seconds)?;
        profile.validate()?;
        line.model_name.clone_from(&profile.id);
        line.profile_sha256 = profile.hash().ok();
        line.guard = profile.guard();
        line.spacing_seconds = spacing_seconds.max(1);
        line.activate(manager, transport);
        match line.fault {
            Some(code) => Err(Error::new(code)),
            None => Ok(line),
        }
    }

    fn with_settings(site: &crate::site::SiteConfig, section: &ActionSection) -> Self {
        Self {
            section: section.clone(),
            fault: None,
            fault_detail: None,
            model: None,
            model_name: String::new(),
            profile_sha256: None,
            models: LineModels::Injected,
            guard: crate::live_review::default_guard(),
            budget_per_hour: site.review().max_per_hour,
            spacing_seconds: 30,
            permit: site.review().permit(),
            gate_files: None,
            machines: crate::live_review::MachineFacts::from_site(site),
            instruction: site.review().instruction_version(),
            job: None,
            look: None,
            failures_in_a_row: 0,
            standing_back_until: 0.0,
            pruned_day: i64::MIN,
            skips: BTreeMap::new(),
            rounds_since_start: 0,
            since: BTreeMap::new(),
            offer_errors_counted: 0,
            state_seen: None,
            door: None,
            advice: false,
            paused: false,
            switching: false,
        }
    }

    fn faulted(mut self, code: &'static str, detail: Option<&'static str>) -> Self {
        debug_assert!(FAULTS.contains(&code));
        self.fault = Some(code);
        self.fault_detail = detail;
        match detail {
            Some(detail) => eprintln!("spudd: line 3 cannot work: {code} ({detail})"),
            None => eprintln!("spudd: line 3 cannot work: {code}"),
        }
        self
    }

    fn activate(&mut self, manager: &mut Manager, model: Model) {
        let prepared = (|| -> Result<(u32, f64)> {
            let tx = manager.queue.0.db_mut().immediate()?;
            // The shared hourly budget's table (line 2 creates it too; idempotent).
            crate::review_store::prepare(&tx)?;
            action_store::prepare(&tx)?;
            let state = action_store::state(&tx)?;
            tx.commit()?;
            Ok(state)
        })();
        match prepared {
            Ok((failures, until)) => {
                self.failures_in_a_row = failures;
                self.standing_back_until = until;
                self.model = Some(model);
                crate::actions::set_line3_offers(manager.actions_slot(), true);
            }
            Err(error) => {
                self.fault = Some("action_store");
                self.fault_detail = Some(error.code());
            }
        }
    }

    /// Line 3's tables and the door's, for the harness door: no model of the manager's is kept.
    fn activate_door(&mut self, manager: &mut Manager, section: &crate::live_action::door::DoorSection) {
        let prepared = (|| -> Result<(u32, f64)> {
            let tx = manager.queue.0.db_mut().immediate()?;
            action_store::prepare(&tx)?;
            crate::live_action::door_store::prepare(&tx)?;
            let state = action_store::state(&tx)?;
            tx.commit()?;
            Ok(state)
        })();
        match prepared {
            Ok((failures, until)) => match door::DoorLine::new(section) {
                Ok(line) => {
                    self.failures_in_a_row = failures;
                    self.standing_back_until = until;
                    self.door = Some(line);
                    crate::actions::set_line3_offers(manager.actions_slot(), true);
                }
                // Refused when the site file is read; never reached.
                Err(error) => {
                    self.fault = Some("model_settings_invalid");
                    self.fault_detail = Some(error.code);
                }
            },
            Err(error) => {
                self.fault = Some("action_store");
                self.fault_detail = Some(error.code());
            }
        }
    }

    /// Answer one request of the harness door's driver: the reply's bytes.
    pub(crate) fn door_request(&mut self, manager: &mut Manager, now: Timestamp, request: &[u8]) -> Result<Vec<u8>> {
        if self.fault.is_some() {
            return Err(Error::new("action_line_fault"));
        }
        let Some(mut door) = self.door.take() else { return Err(Error::new("door_not_set")) };
        let result = door.request(self, manager, now, request, None);
        self.door = Some(door);
        result.map(|(bytes, _)| bytes)
    }

    /// Answer the requests waiting on the door's socket (at most `limit`), in this thread.
    pub(crate) fn door_pump(&mut self, manager: &mut Manager, now: Timestamp, limit: usize) -> Result<usize> {
        if self.fault.is_some() {
            return Ok(0);
        }
        let Some(mut door) = self.door.take() else { return Ok(0) };
        let result = door.pump(self, manager, now, limit);
        self.door = Some(door);
        result
    }

    /// Bind the door's socket and start its thread: false without its settings.
    pub(crate) fn start_door_transport(&mut self, test: door_socket::TestTransport) -> bool {
        self.fault.is_none() && self.door.as_mut().is_some_and(|d| d.start_transport(test))
    }

    /// Stop the door's socket thread and remove the socket.
    pub(crate) fn stop_door_transport(&mut self) {
        if let Some(door) = &mut self.door {
            door.stop_transport();
        }
    }

    /// What wakes the manager's loop when a request arrives on the door's socket.
    pub(crate) fn door_wake(&self) -> Option<std::sync::Arc<tokio::sync::Notify>> {
        self.door.as_ref().and_then(door::DoorLine::transport_wake)
    }

    /// Give the harness door a drill double (tests only). False without the door.
    pub(crate) fn set_drill(&mut self, drill: Box<dyn door::DrillExecutor>) -> bool {
        match &mut self.door {
            Some(door) => {
                door.set_drill(drill);
                true
            }
            None => false,
        }
    }

    /// The spacing a round reserves before the next: the configured spacing, shortened when the
    /// hourly number asks for more than it lets through (`3600 / budget_per_hour`, at least 1;
    /// [`crate::live_review::Budget::effective_spacing_seconds`]). Unchanged at 120 an hour and
    /// below with the default 30 seconds.
    pub(crate) fn effective_spacing_seconds(&self) -> u32 {
        (3600 / self.budget_per_hour.max(1)).clamp(1, self.spacing_seconds.max(1))
    }

    /// Change the hourly budget it shares with the second line while running (a change from the
    /// console, checked by [`crate::console_changes`]), 0 to
    /// [`crate::live_review::MAX_PER_HOUR`]. 0: no round is started. The spacing follows it
    /// ([`Self::effective_spacing_seconds`]).
    pub(crate) fn set_budget_per_hour(&mut self, max_per_hour: u32) {
        if (0..=crate::live_review::MAX_PER_HOUR).contains(&max_per_hour) {
            self.budget_per_hour = max_per_hour;
        }
    }

    /// Pause the models, or ask them again (a change from the console). A round already running
    /// is let finish; the harness door opens no new case.
    pub(crate) fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    /// Start no more rounds: another model is about to take this one's place.
    pub(crate) fn set_switching(&mut self, switching: bool) {
        self.switching = switching;
    }

    /// Nothing is running and nothing waits to be collected.
    pub(crate) fn idle(&self) -> bool {
        if self.fault.is_some() { !self.call_running() } else { self.job.is_none() }
    }

    /// The fault, and the code behind it.
    pub(crate) fn fault(&self) -> Option<(&'static str, Option<&'static str>)> {
        self.fault.map(|code| (code, self.fault_detail))
    }

    /// Take over the counts of the line 3 this one replaces.
    pub(crate) fn follow(&mut self, old: &mut Self, manager: &mut Manager) -> Result<()> {
        self.offer_errors_counted = old.offer_errors_counted;
        self.skips = std::mem::take(&mut old.skips);
        self.since = std::mem::take(&mut old.since);
        self.rounds_since_start = old.rounds_since_start;
        self.pruned_day = old.pruned_day;
        self.paused = old.paused;
        // The failures were the other model's.
        self.failures_in_a_row = 0;
        self.standing_back_until = 0.0;
        if self.fault.is_none() {
            action_store::set_state(manager.queue.0.db(), 0, 0.0)?;
        }
        Ok(())
    }

    /// A round's call is running now (lines 1 and 2 wait for it: one gate).
    pub(crate) fn call_running(&self) -> bool {
        self.job.as_ref().is_some_and(|j| !j.handle.is_finished())
    }

    fn state_now(&self, t: f64) -> &'static str {
        match self.fault {
            Some(_) => "fault",
            None if self.job.is_some() => "round_running",
            None if t < self.standing_back_until => "standing_back",
            None => "on",
        }
    }

    fn note_state(&mut self, t: f64) {
        let state = self.state_now(t);
        if self.state_seen.map(|(s, _)| s) != Some(state) {
            self.state_seen = Some((state, t));
        }
    }

    /// One upkeep pass: collect a finished round, mark a round past its deadline, and start the
    /// next round when everything allows it. `pressure`: the host is under pressure;
    /// `other_running`: line 1's or line 2's call is running.
    pub(crate) fn pass(&mut self, manager: &mut Manager, now: Timestamp, pressure: bool, other_running: bool) -> Result<()> {
        let t = now.as_f64();
        self.note_state(t);
        let result = self.pass_once(manager, now, pressure, other_running);
        self.note_state(t);
        result
    }

    fn pass_once(&mut self, manager: &mut Manager, now: Timestamp, pressure: bool, other_running: bool) -> Result<()> {
        if self.fault.is_some() {
            return Ok(());
        }
        let t = now.as_f64();
        if self.job.as_ref().is_some_and(|j| j.handle.is_finished()) {
            self.collect(manager, now)?;
        }
        self.standing_back_until = crate::front_store::stand_back_until(self.standing_back_until, t, STAND_BACK_SECONDS);
        let deadline = self.section.load_wait_seconds as f64;
        // A call still running keeps its place in the shared schedule, past its deadline too:
        // `spudd qualify-model`, in another process, sees only the schedule.
        if let Some(asked_at) = self.job.as_ref().filter(|j| !j.handle.is_finished()).map(|j| j.asked_at) {
            let tx = manager.queue.0.db_mut().immediate()?;
            action_store::hold_schedule(&tx, asked_at, t + f64::from(self.effective_spacing_seconds()))?;
            tx.commit()?;
        }
        let overdue = self.job.as_ref().filter(|j| !j.expired && t >= j.asked_at + deadline).map(|j| j.seq);
        if let Some(seq) = overdue {
            let tx = manager.queue.0.db_mut().immediate()?;
            action_store::deadline_passed(&tx, seq, t)?;
            tx.commit()?;
            if let Some(job) = self.job.as_mut() {
                job.expired = true;
            }
            *self.since.entry("timed_out".into()).or_default() += 1;
            self.failed_round(manager, t)?;
        }
        {
            let today = action_store::day_of(t);
            let errors = crate::actions::line3_offer_errors(manager.actions_slot());
            let tx = manager.queue.0.db_mut().immediate()?;
            action_store::prune(&tx, t, self.pruned_day != today)?;
            if self.door.is_some() && self.pruned_day != today {
                crate::live_action::door_store::prune(&tx, t)?;
            }
            action_store::bump(&tx, today, "offer_errors", errors.saturating_sub(self.offer_errors_counted))?;
            self.offer_errors_counted = errors;
            tx.commit()?;
            self.pruned_day = today;
        }
        if let Some(mut door) = self.door.take() {
            // The door drives line 3: the one-call round never starts. A session whose driver
            // went quiet, or whose wall time passed, ends here.
            let result = door.pass(self, manager, now, pressure);
            self.door = Some(door);
            return result;
        }
        let ready = action_store::ready(manager.queue.0.db(), t, LINE2_WAIT_SECONDS, TRIED_PER_PASS)?;
        if ready.is_empty() {
            return Ok(());
        }
        let look = self.permit.as_ref().map(|p| crate::model_permit::check(p, t));
        let (calls, next_at) = crate::review_store::calls(manager.queue.0.db(), t)?;
        let granted = look.as_ref().is_some_and(Look::granted);
        let refusal = look.as_ref().and_then(|l| l.refused).unwrap_or("permit_missing");
        if let Some(look) = look {
            self.look = Some((t, look));
        }
        let gate: std::result::Result<(), &'static str> = if self.job.is_some() {
            Err("round_running")
        } else if self.paused {
            Err(model_control::PAUSED)
        } else if self.switching {
            Err(model_control::SWITCHING)
        } else if other_running {
            Err("other_line_running")
        } else if pressure {
            Err("host_pressure")
        } else if t < self.standing_back_until {
            Err("standing_back")
        } else if action_store::rounds_today(manager.queue.0.db(), t)? >= self.section.max_rounds_per_day {
            Err("rounds_used")
        } else if calls >= self.budget_per_hour {
            Err("budget_used")
        } else if !granted {
            Err(refusal)
        } else if t < next_at {
            Err("spacing")
        } else if let Some(Err(code)) = self.gate_files.as_ref().map(GateFiles::check) {
            Err(code)
        } else {
            Ok(())
        };
        if let Err(reason) = gate {
            *self.skips.entry(reason).or_default() += 1;
            return Ok(());
        }
        let mut started = false;
        for case_id in ready {
            if self.start(manager, &case_id, now)? {
                started = true;
                break;
            }
        }
        if !started {
            *self.skips.entry("nothing_to_ask").or_default() += 1;
        }
        Ok(())
    }

    /// Try to start a round about `case_id`: true when a round started; false when the case was
    /// not asked for its own reason (recorded) or is gone, so the next case may be tried.
    fn start(&mut self, manager: &mut Manager, case_id: &str, now: Timestamp) -> Result<bool> {
        let t = now.as_f64();
        let names = manager.names.clone();
        let state = manager.state_dir().to_owned();
        let closing = manager.closing_slot().clone();
        // The round's place in the shared schedule lasts as long as the round may: to its overall
        // deadline and the spacing after it (review 2026-11-27, decisions F4). A round that
        // answers sooner moves it to its answer and the spacing.
        let next_at = t + self.section.load_wait_seconds as f64 + f64::from(self.effective_spacing_seconds());
        let (budget, model_name, profile) = (self.budget_per_hour, self.model_name.clone(), self.profile_sha256.clone());
        let tx = manager.queue.0.db_mut().immediate()?;
        // Checked again where the round's place is written: line 2 and `qualify-model` share it.
        let (calls, earliest) = crate::review_store::calls(&tx, t)?;
        if calls >= budget || t < earliest {
            tx.commit()?;
            return Ok(false);
        }
        let Some(mut waiting) = action_store::take(&tx, case_id)? else {
            tx.commit()?;
            return Ok(false);
        };
        let mut round = Begin {
            case_id,
            triggers: waiting.triggers(),
            model: &model_name,
            profile_sha256: profile.as_deref(),
            fingerprint: None,
            document_from: None,
            document: None,
        };
        let gathered = Gathered { names: &names, state: &state, closing: &closing, now };
        let (fitted, from) = match self.document_for(&tx, &mut waiting, &gathered)? {
            Ok(found) => found,
            Err(code) => {
                action_store::not_asked(&tx, &round, code, t)?;
                tx.commit()?;
                return Ok(false);
            }
        };
        let fingerprint = fitted.evidence.fingerprint().to_owned();
        let built_text = (from == "built").then(|| spud_proto::canonical::to_string(fitted.evidence.data()));
        round.fingerprint = Some(&fingerprint);
        round.document_from = Some(from);
        round.document = built_text.as_deref();
        let seq = action_store::begin(&tx, &round, t, next_at)?;
        tx.commit()?;
        let request = crate::runtime::ReviewRequest::from_fitted(fitted);
        let Some(model) = self.model.take() else { return Err(Error::new("action_model_missing")) };
        self.rounds_since_start += 1;
        let spawned = std::thread::Builder::new().name("spudd-line3".into()).spawn(move || {
            let mut model = model;
            let mut provenance = Map::new();
            let began = std::time::Instant::now();
            let detection = Value::Object(crate::object([("status", "not_asked".into())]));
            let outcome = request.ask(model.as_mut(), detection, &mut provenance);
            let millis = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
            (model, outcome, millis)
        });
        match spawned {
            Ok(handle) => {
                self.job = Some(Job { seq, waiting, fingerprint, asked_at: t, expired: false, handle });
                Ok(true)
            }
            Err(_) => {
                self.fault = Some("action_thread");
                Err(Error::new("action_thread"))
            }
        }
    }

    /// The document a case is shown, for either driver: the stored document line 2 was shown
    /// (whole, or the case is not asked), or one built now when none was kept, fitted to line 3's
    /// budget. A stored document made for another instruction version than the site sets now is
    /// not reused: one is built now, in the site's version, as when none was kept (decision K5;
    /// the stored one is kept). `Ok(Err(code))`: the case is not asked, for that reason (the
    /// caller records it).
    fn document_for(
        &self,
        tx: &spud_store::rusqlite::Connection,
        waiting: &mut Waiting,
        g: &Gathered<'_>,
    ) -> Result<std::result::Result<(spud_ai::evidence_v2::Fitted, &'static str), &'static str>> {
        let case_id = waiting.case_id.clone();
        let stored = action_store::stored_document(tx, &case_id, self.instruction)?;
        let (doc, from) = match stored {
            Some((fingerprint, text)) => match spud_ai::evidence_v2::EvidenceV2::from_slice(text.as_bytes()) {
                Ok(doc) if doc.fingerprint() == fingerprint => (doc, "line2"),
                _ => return Ok(Err("stored_document_invalid")),
            },
            None => {
                if waiting.named.is_none()
                    && let Some((facts, named)) = crate::closing::kept_with_case(tx, &case_id)?
                {
                    waiting.facts = facts;
                    waiting.named = named;
                }
                let mut stores = crate::review_gather::LiveStores {
                    conn: tx,
                    state: g.state,
                    closing: g.closing,
                    opened_at: Timestamp::from_secs_f64(waiting.opened).unwrap_or(g.now),
                    now: g.now,
                };
                let kept = crate::review_gather::Kept { named: waiting.named, facts: waiting.facts };
                match crate::review_gather::gather_in(&waiting.event, &self.machines, g.names, kept, &mut stores, self.instruction) {
                    Ok(doc) => (doc, "built"),
                    Err(error) => {
                        let code = if error.code() == crate::review_gather::KIND_NOT_BUILT {
                            crate::review_gather::KIND_NOT_BUILT
                        } else {
                            "evidence_refused"
                        };
                        return Ok(Err(code));
                    }
                }
            }
        };
        // Fitted to line 3's own budget. The stored document must be shown whole: a layer left
        // out would be another fingerprint, and the two lines would not have seen one document.
        Ok(match spud_ai::evidence_v2::fit(&doc, &self.guard) {
            Ok(fitted) if from == "built" || fitted.dropped.is_empty() => Ok((fitted, from)),
            Ok(_) => Err("document_not_whole_in_budget"),
            Err(_) => Err("evidence_over_budget"),
        })
    }

    fn failed_round(&mut self, manager: &mut Manager, t: f64) -> Result<()> {
        let tx = manager.queue.0.db_mut().immediate()?;
        self.failed_round_in(&tx, t)?;
        tx.commit()?;
        Ok(())
    }

    /// A failed round, for standing back, in the caller's transaction (both drivers).
    fn failed_round_in(&mut self, tx: &spud_store::rusqlite::Connection, t: f64) -> Result<()> {
        self.failures_in_a_row = self.failures_in_a_row.saturating_add(1);
        if self.failures_in_a_row >= FAILURES_BEFORE_STANDING_BACK {
            self.standing_back_until = t + STAND_BACK_SECONDS;
        }
        action_store::set_state(tx, self.failures_in_a_row, self.standing_back_until)
    }

    /// A round that answered, for standing back, in the caller's transaction (both drivers).
    fn answered_round_in(&mut self, tx: &spud_store::rusqlite::Connection) -> Result<()> {
        if self.failures_in_a_row > 0 {
            self.failures_in_a_row = 0;
            action_store::set_state(tx, 0, self.standing_back_until)?;
        }
        Ok(())
    }

    /// Collect the running round's answer, decide the agreement and record it.
    fn collect(&mut self, manager: &mut Manager, now: Timestamp) -> Result<()> {
        let Some(job) = self.job.take() else { return Ok(()) };
        let t = now.as_f64();
        let (outcome, millis, served) = match job.handle.join() {
            Ok((model, outcome, millis)) => {
                let served = model.served_model().filter(|m| crate::review_store::served_name_ok(m));
                self.model = Some(model);
                (outcome, millis, served)
            }
            Err(_) => {
                self.fault = Some("action_worker_lost");
                (Err(Error::new("action_worker_lost")), 0, None)
            }
        };
        let next_at = t + f64::from(self.effective_spacing_seconds());
        if job.expired {
            // Recorded `timed_out` at the deadline; the answer is dropped. The call ended only
            // now: the spacing follows it.
            let tx = manager.queue.0.db_mut().immediate()?;
            action_store::bump(&tx, action_store::day_of(t), "late_answers", 1)?;
            action_store::hold_schedule(&tx, job.asked_at, next_at)?;
            tx.commit()?;
            return Ok(());
        }
        let limit_ms = self.section.call_seconds.saturating_mul(1000);
        let mut answer = read_answer(outcome, millis, limit_ms);
        if answer.outcome == "verdict" && self.advice {
            // A model chosen from the console: advice, never given to the action step.
            answer.agreement = "advice_only".to_owned();
            answer.result = Some("would_not_act");
        } else if answer.outcome == "verdict" {
            let conn = manager.queue.0.db();
            let line2 = action_store::line2(conn, &job.waiting.case_id, self.instruction)?;
            let slot = manager.actions_slot().clone();
            let two = match line2.as_ref().and_then(|l| two_models(&self.models, l, served.as_deref())) {
                Some(checked) => TwoModels::Checked(checked),
                None => TwoModels::NotChecked,
            };
            let proposals = self.section.use_line2_proposals;
            agree(&slot, conn, &job.waiting, line2, &mut answer, &self.model_name, &job.fingerprint, two, proposals, now)?;
        }
        if answer.decision == Some("refused_live") {
            // Impossible with an all-shadow board: recorded, never applied.
            answer.result = Some("would_not_act");
        }
        let failed = answer.outcome != "verdict";
        {
            let tx = manager.queue.0.db_mut().immediate()?;
            action_store::finish(&tx, job.seq, job.asked_at, &answer, next_at, t)?;
            tx.commit()?;
        }
        *self.since.entry(action_store::agreement_kind(&answer.agreement).to_owned()).or_default() += 1;
        if failed {
            self.failed_round(manager, t)?;
        } else if self.failures_in_a_row > 0 {
            let tx = manager.queue.0.db_mut().immediate()?;
            self.answered_round_in(&tx)?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Wait for a running round and collect it (close, and tests).
    pub(crate) fn finish(&mut self, manager: &mut Manager, now: Timestamp) -> Result<()> {
        if self.job.is_some() { self.collect(manager, now) } else { Ok(()) }
    }

    /// The SSH gate's pinned files to check before every round (tests: the injected service has
    /// no gate of its own).
    pub(crate) fn set_gate_files(&mut self, files: GateFiles) {
        self.gate_files = Some(files);
    }

    /// The `review_action` object of the health record.
    pub(crate) fn health(&self, manager: &Manager, now: Timestamp) -> serde_json::Value {
        let t = now.as_f64();
        let mut since = serde_json::Map::new();
        for a in action_store::AGREEMENTS {
            since.insert(a.to_owned(), self.since.get(a).copied().unwrap_or(0).into());
        }
        let mut out = serde_json::json!({
            "mode": MODE_TRIAL,
            "state": self.state_now(t),
            "state_since": self.state_seen.filter(|(s, _)| *s == self.state_now(t)).map(|(_, at)| at),
            "fault": self.fault,
            "fault_detail": self.fault_detail,
            "model": (!self.model_name.is_empty()).then_some(self.model_name.as_str()),
            "profile_sha256": self.profile_sha256,
            // How the two-models rule can be checked: from the models file, or not for injected
            // transports; `line2_profile_unknown` means "would act" is never recorded for a class
            // that needs two agreeing models.
            "two_models_check": match &self.models {
                LineModels::Configured { line2: Some(_), .. } => "profiles",
                LineModels::Configured { line2: None, .. } => "line2_profile_unknown",
                LineModels::Injected => "injected_not_checked",
                LineModels::DriverClaimed => "driver_claimed_not_checked",
            },
            "performs_nothing": true,
            "max_rounds_per_day": self.section.max_rounds_per_day,
            "call_seconds": self.section.call_seconds,
            "round_deadline_seconds": self.section.load_wait_seconds,
            "since_start": {"rounds": self.rounds_since_start, "by_agreement": since},
            "skips_since_start": self.skips,
            "failures_in_a_row": self.failures_in_a_row,
            "standing_back_until": (t < self.standing_back_until).then_some(self.standing_back_until),
        });
        if self.fault.is_some() {
            return out;
        }
        let read = || -> Result<serde_json::Value> {
            let conn = manager.queue.0.db();
            let counts = action_store::day_counts(conn, action_store::day_of(t))?;
            Ok(serde_json::json!({
                "rounds_today": action_store::rounds_today(conn, t)?,
                "today": action_store::counts_object(&counts),
                "last_round_at": action_store::last_round_at(conn)?,
                "waiting": action_store::waiting_count(conn)?,
            }))
        };
        if let serde_json::Value::Object(map) = &mut out {
            match read() {
                Ok(serde_json::Value::Object(more)) => map.extend(more),
                Ok(_) => {}
                Err(error) => {
                    map.insert("health_error".into(), error.code().into());
                }
            }
            map.insert("round_running".into(), self.job.is_some().into());
            // The harness door, only when it drives line 3: without it the record is as before.
            if let Some(door) = &self.door {
                map.insert("door".into(), door.health(manager, t, t < self.standing_back_until));
            }
            map.insert(
                "permit".into(),
                match &self.look {
                    Some((at, look)) => serde_json::json!({"state": look.refused.unwrap_or("granted"), "checked_at": at}),
                    None => serde_json::json!({"state": "not_checked_yet"}),
                },
            );
        }
        out
    }
}

/// A client, its profile, line 2's if it has one, and the gate's files.
type Client = (Model, spud_ai::profiles::Profile, Option<spud_ai::profiles::Profile>, Option<GateFiles>);

/// The real client: the models file's one `action_review` profile, loaded without a receipt
/// check (line 3 is in trial and decides nothing alone), over the SSH gate when one is named.
fn client(
    config: &crate::live_review::ReviewConfig,
    call_seconds: u64,
    selection: &Selection,
) -> Result<Client> {
    let models = model_control::models_with(config, spud_ai::profiles::Role::ActionReview, selection)?;
    let profile = models.action_review_profile()?.clone();
    // Line 2's profile: the file's one `investigate` profile (as line 2 loads it), else unknown.
    let line2 = match models.fallback.get(&spud_ai::profiles::Role::Investigate).map(Vec::as_slice) {
        Some([one]) => models.profile(one).cloned(),
        _ => None,
    };
    let gate = config.ssh_gate.as_deref().map(spud_ai::inference::ssh_process::GateConnection::load).transpose()?;
    let gate_files = gate.as_ref().map(GateFiles::of);
    let model = spud_ai::inference::router::OneModel::action_review_within(&profile, gate, call_seconds)?;
    Ok((Box::new(OneCall { model }), profile, line2, gate_files))
}

/// The client of a model named by its address: no gate, and no line 2 it could agree with.
fn custom_client(
    custom: &spud_console::model_control::CustomModel,
    choice: Choice<'_>,
    call_seconds: u64,
) -> Result<Client> {
    let id = "custom-big";
    let profile = spud_ai::inference::http::custom::custom_profile(id, call_seconds)?;
    let target = choice.target(spud_console::model_control::Slot::Big, custom)?;
    let model = spud_ai::inference::router::OneModel::custom(target, id, call_seconds)?;
    Ok((Box::new(OneCall { model }), profile, None, None))
}

/// The client of a model reached through a signed-in OAuth provider: advice only, no gate, and
/// no line 2 it could agree with.
fn oauth_client(
    oauth: &spud_console::model_control::OAuthModel,
    choice: Choice<'_>,
    call_seconds: u64,
) -> Result<Client> {
    let id = "oauth-big";
    let profile = spud_ai::inference::http::oauth_profile(id, call_seconds)?;
    let (target, roots) = choice.oauth_target(oauth)?;
    let model = spud_ai::inference::router::OneModel::oauth(target, roots, id, call_seconds)?;
    Ok((Box::new(OneCall { model }), profile, None, None))
}

/// A bounded code: lowercase letters, digits and `_`, at most 64; anything else is `other`.
fn bounded(code: &str) -> String {
    if (1..=64).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        code.to_owned()
    } else {
        "other".to_owned()
    }
}

/// Read a call's result into the round's answer (the agreement is decided after, for a verdict).
fn read_answer(outcome: Result<Map>, millis: u64, limit_ms: u64) -> Answer {
    let result = match outcome {
        Ok(result) => result,
        Err(error) => {
            let reason = error.code();
            let took_all = millis.saturating_add(100) >= limit_ms;
            let kind = match reason {
                "inference_contract_unsupported" => "contract_unsupported",
                "inference_deadline" => "timeout",
                "inference_transport_failed" if took_all => "timeout",
                "inference_transport_failed" | "inference_unavailable" | "inference_busy" | "inference_rate_limited"
                | "inference_backend_unavailable" | "action_worker_lost" => "transport_error",
                _ => "invalid_answer",
            };
            let agreement = if kind == "timeout" { "timed_out".to_owned() } else { format!("refused:{}", bounded(reason)) };
            return Answer {
                outcome: kind,
                reason: Some(bounded(reason)),
                millis,
                result: Some("would_not_act"),
                agreement,
                ..Answer::default()
            };
        }
    };
    let verdict = result.get("verdict");
    let text = |key: &str| verdict.and_then(|v| v.get(key)).and_then(Value::as_str).map(str::to_owned);
    // The model's own words, for either driver, cleaned and masked as the evidence's untrusted
    // values are (a model may repeat what it saw), at the verdict contract's own bounds: text
    // with nothing to clean is kept byte for byte.
    let words = |s: &str, max: usize| spud_ai::evidence_v2::clean::clean(s, max).text;
    let uncertainty = verdict.and_then(|v| v.get("uncertainty")).and_then(Value::as_array).map(|list| {
        let lines = list.iter().filter_map(Value::as_str).map(|s| words(s, spud_ai::verdict::MAX_UNCERTAINTY_CHARS).into());
        serde_json::Value::Array(lines.collect()).to_string()
    });
    Answer {
        outcome: "verdict",
        disposition: text("disposition"),
        confidence: text("confidence"),
        abstained: verdict.and_then(|v| v.get("abstain")).and_then(Value::as_bool),
        rule_assessment: text("rule_assessment"),
        proposed_action: text("proposed_action"),
        summary: text("summary_untrusted").map(|s| words(&s, spud_proto::types::verdict::MAX_SUMMARY_CHARS)),
        uncertainty,
        millis,
        ..Answer::default()
    }
}

/// A verdict as the library reads one: what it says, how sure, the class it proposes (only with
/// `suspicious` and no abstention, the contract's own rule).
fn as_verdict(
    model: String,
    role: ModelRole,
    disposition: Option<&str>,
    confidence: Option<&str>,
    abstained: bool,
    proposed: Option<&str>,
    seen: &str,
) -> Option<Verdict> {
    let says = match disposition? {
        _ if abstained => Says::Unsure,
        "expected_activity" => Says::DoNotAct,
        "suspicious" => Says::Act,
        "needs_review" | "insufficient_evidence" => Says::Unsure,
        _ => return None,
    };
    let confidence = [Confidence::Low, Confidence::Medium, Confidence::High].into_iter().find(|c| Some(c.code()) == confidence)?;
    let proposes = match proposed {
        Some(code) if says == Says::Act && !abstained && code != "none" => Some(ActionClass::parse(code).ok()?),
        _ => None,
    };
    Some(Verdict {
        model,
        version: "unspecified".to_owned(),
        role,
        says,
        confidence,
        proposes,
        seen_digest: spud_proto::Sha256Hex::parse(seen).ok()?,
    })
}

/// Why one line's verdict is not for this class, as a code, `prefix` naming the line; `None`
/// when it agrees.
fn not_for(v: &Verdict, class: ActionClass, prefix: &str) -> Option<String> {
    match decide::stance(v, class) {
        Stance::Agrees => None,
        Stance::Disagrees => Some(format!("{prefix}_expected")),
        Stance::Doubts if decide::proposes_other(v, class) => Some(format!("{prefix}_other_class")),
        Stance::Doubts => Some(format!("{prefix}_leans_harmless")),
        Stance::Neither => Some(format!("{prefix}_not_for_it")),
    }
}

/// Line 2's answer as the response library reads a verdict: the role `Large`, named by its
/// profile, its proposal only when the owner lets it reach line 3.
fn line2_verdict(line2: &Line2, use_line2_proposals: bool) -> Option<Verdict> {
    let name2 = format!("line2:{}", line2.profile_sha256.as_deref().or(line2.model.as_deref()).unwrap_or("unnamed"));
    as_verdict(
        name2,
        ModelRole::Large,
        line2.disposition.as_deref(),
        line2.confidence.as_deref(),
        line2.abstained,
        // Line 2's proposal is recorded only unless the owner lets it reach line 3.
        line2.proposed_action.as_deref().filter(|_| use_line2_proposals),
        line2.fingerprint.as_deref().unwrap_or(""),
    )
}

/// The classes on the table for a case, in the library's order: the action step's would-acts
/// and waits, and line 2's proposal when it may reach line 3.
fn classes_for(conn: &spud_store::rusqlite::Connection, case_id: &str, line2_proposes: Option<ActionClass>) -> Result<Vec<ActionClass>> {
    let mut classes = crate::actions::classes_on_table(conn, case_id)?;
    if let Some(c) = line2_proposes
        && !classes.contains(&c)
    {
        classes.push(c);
    }
    classes.sort_by_key(|c| ActionClass::ALL.iter().position(|a| a == c));
    Ok(classes)
}

/// The classes the agreement would decide a case on, as [`agree`] finds them (none without a
/// line 2 verdict that may be given to the action step).
fn table_for(conn: &spud_store::rusqlite::Connection, case_id: &str, line2: Option<&Line2>, use_line2_proposals: bool) -> Result<Vec<ActionClass>> {
    let proposes = line2
        .filter(|l| l.outcome == "verdict" && !l.advice)
        .and_then(|l| line2_verdict(l, use_line2_proposals))
        .and_then(|v| v.proposes);
    classes_for(conn, case_id, proposes)
}

/// The agreement rule for line 3's answer when it is a verdict, **for both drivers** (the
/// one-call round and the harness door): fill in line 2's answer, the class, the action step's
/// decision, the result and the agreement. Returns the class decided and the action step's
/// decision about it, when one was made.
#[allow(clippy::too_many_arguments)]
fn agree(
    slot: &crate::actions::Slot,
    conn: &spud_store::rusqlite::Connection,
    waiting: &Waiting,
    line2: Option<Line2>,
    answer: &mut Answer,
    model_name: &str,
    fingerprint: &str,
    two_models: TwoModels,
    use_line2_proposals: bool,
    now: Timestamp,
) -> Result<Option<(ActionClass, LinesDecision)>> {
    answer.result = Some("would_not_act");
    let line3 = as_verdict(
        model_name.to_owned(),
        ModelRole::Decision,
        answer.disposition.as_deref(),
        answer.confidence.as_deref(),
        answer.abstained.unwrap_or(true),
        answer.proposed_action.as_deref(),
        fingerprint,
    );
    answer.line2.clone_from(&line2);
    let Some(line2) = line2.filter(|l| l.outcome == "verdict") else {
        answer.agreement = "no_second_line".to_owned();
        return Ok(None);
    };
    if line2.advice {
        // Advice has no power: never given to the action step.
        answer.agreement = "advice_only".to_owned();
        return Ok(None);
    }
    let (Some(line2_verdict), Some(line3)) = (line2_verdict(&line2, use_line2_proposals), line3) else {
        answer.agreement = "no_second_line".to_owned();
        return Ok(None);
    };
    // The classes on the table: line 2's proposal and the action step's would-acts and waits.
    let classes = classes_for(conn, &waiting.case_id, line2_verdict.proposes)?;
    if classes.is_empty() {
        answer.agreement = "disagreed:no_class_on_table".to_owned();
        return Ok(None);
    }
    let verdicts = [line2_verdict.clone(), line3.clone()];
    let seen = spud_proto::Sha256Hex::parse(fingerprint).map_err(|_| Error::new("action_fingerprint_invalid"))?;
    let mut decided: Vec<(ActionClass, LinesDecision)> = Vec::new();
    for class in classes {
        let d = crate::actions::decide_with_lines(slot, conn, &waiting.event, class, &verdicts, &seen, waiting.authenticated, now)?;
        decided.push((class, d));
    }
    let acts = |d: &LinesDecision| matches!(d, LinesDecision::Decided(d) if matches!(**d, Decision::WouldAct(_) | Decision::AskOwner { .. }));
    let chosen = decided
        .iter()
        .position(|(_, d)| acts(d))
        .or_else(|| decided.iter().position(|(c, _)| Some(*c) == line2_verdict.proposes))
        .unwrap_or(0);
    let Some((class, decision)) = decided.get(chosen) else { return Ok(None) };
    let chosen = Some((*class, decision.clone()));
    answer.class = Some(class.code());
    let (code, reasons) = match decision {
        LinesDecision::NotDecided(r) => ("not_decided", (*r).to_owned()),
        LinesDecision::NotProposed(r) => ("not_proposed", (*r).to_owned()),
        LinesDecision::Decided(d) => match &**d {
            Decision::WouldAct(_) => ("would_act", String::new()),
            Decision::AskOwner { .. } => ("would_act_after_wait", String::new()),
            Decision::ActNow(_) => ("refused_live", String::new()),
            Decision::NoAction { reason, .. } => ("no_action", reason.code().to_owned()),
            Decision::Card(card) => ("card", card.reasons.iter().map(|r| r.code()).collect::<Vec<_>>().join(",")),
        },
    };
    answer.decision = Some(code);
    answer.reasons = (!reasons.is_empty()).then_some(reasons);
    // Agreement: both on this class, on the one document.
    let why = if line2_verdict.seen_digest != seen {
        Some("not_same_evidence".to_owned())
    } else {
        not_for(&line3, *class, "line3").or_else(|| not_for(&line2_verdict, *class, "line2"))
    };
    answer.agreement = match &why {
        None => "agreed".to_owned(),
        Some(why) => format!("disagreed:{why}"),
    };
    let add_reason = |answer: &mut Answer, reason: &str| {
        answer.reasons = Some(match answer.reasons.take() {
            Some(r) if !r.is_empty() => format!("{r},{reason}"),
            _ => reason.to_owned(),
        });
    };
    let needs_two = class.rules().agreeing_models >= 2;
    // With the harness door as driver, line 3's model name is the driver's claim: a class that
    // needs two agreeing models is never a "would act", and the reason always says why.
    if needs_two && two_models == TwoModels::DriverClaimed {
        add_reason(answer, DRIVER_CLAIMED);
        return Ok(chosen);
    }
    // A class that needs two agreeing models needs two different models: two lines that are one
    // model (by `spud_ai::profiles::distinct_models`) do not count as two. In trial this changes
    // only what is recorded: no "would act", and the reason says why.
    let one_model = needs_two && two_models == TwoModels::Checked(false);
    if why.is_none() && one_model && matches!(code, "would_act" | "would_act_after_wait") {
        add_reason(answer, NOT_TWO_MODELS);
        return Ok(chosen);
    }
    // "Would act" only when the lines agree and every condition of the class holds.
    if why.is_none() && matches!(code, "would_act" | "would_act_after_wait") {
        answer.result = Some("would_act");
    }
    Ok(chosen)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn profile(id: &str, roles: &str, transport: &str, endpoint: Option<&str>, weights: Option<char>) -> spud_ai::profiles::Profile {
        let endpoint = endpoint.map(|e| format!("endpoint = \"{e}\"\n")).unwrap_or_default();
        let revision = weights
            .map(|w| format!("[profiles.revision]\nweights_sha256 = \"{}\"\nserving_bundle_sha256 = \"{}\"\n", w.to_string().repeat(64), "c".repeat(64)))
            .unwrap_or_default();
        let text = format!(
            "[fallback]\n{roles} = [\"{id}\"]\n[[profiles]]\nid = \"{id}\"\nroles = [\"{roles}\"]\nmode = \"shadow\"\ntransport = \"{transport}\"\n{endpoint}\
             context_tokens = 8192\noutput_tokens = 640\ntokenizer = \"conservative\"\nprompt_format = \"chat\"\n\
             constrained_json = true\nconcurrency = 1\ntimeout_seconds = 30\nconnect_timeout_seconds = 8\n{revision}"
        );
        spud_ai::profiles::Config::parse(&text).unwrap().profiles.remove(0)
    }

    fn line2_of(profile: &spud_ai::profiles::Profile, served: Option<&str>) -> Line2 {
        Line2 {
            outcome: "verdict".into(),
            profile_sha256: Some(profile.hash().unwrap()),
            served_model: served.map(str::to_owned),
            ..Line2::default()
        }
    }

    /// Two lines count as two models only by `spud_ai::profiles::distinct_models`, and only for
    /// the answer line 2 kept with the profile the models file names now; line 2's profile
    /// unknown is never two models; injected transports are not checked (review 2026-11-27, F6).
    #[test]
    fn two_lines_are_two_models_only_when_the_library_says_so_and_line_2_is_known() {
        let gate2 = profile("reviewer-a", "investigate", "ssh_gate", None, None);
        let gate3 = profile("reviewer-b", "action_review", "ssh_gate", None, None);
        let http2 = profile("reviewer-a", "investigate", "http", Some("http://127.0.0.1:8080/v1"), None);
        let http3 = profile("reviewer-b", "action_review", "http", Some("http://127.0.0.1:8081/v1"), None);
        let configured = |l2: &spud_ai::profiles::Profile, l3: &spud_ai::profiles::Profile| LineModels::Configured {
            line2: Some(l2.clone()),
            line3: l3.clone(),
        };
        // Both behind the one gate, no pinned weights: one route, so one model.
        assert_eq!(two_models(&configured(&gate2, &gate3), &line2_of(&gate2, None), None), Some(false));
        // Two servers: two models, unless both name the same model.
        assert_eq!(two_models(&configured(&http2, &http3), &line2_of(&http2, None), None), Some(true));
        assert_eq!(two_models(&configured(&http2, &http3), &line2_of(&http2, Some("w-q4")), Some("W-Q4")), Some(false));
        // Pinned different weights behind the one gate: two models.
        let pinned2 = profile("reviewer-a", "investigate", "ssh_gate", None, Some('a'));
        let pinned3 = profile("reviewer-b", "action_review", "ssh_gate", None, Some('b'));
        assert_eq!(two_models(&configured(&pinned2, &pinned3), &line2_of(&pinned2, None), None), Some(true));
        // Line 2's answer was made with another profile than the file names now: not known.
        assert_eq!(two_models(&configured(&http2, &http3), &line2_of(&gate2, None), None), Some(false));
        let mut unkept = line2_of(&http2, None);
        unkept.profile_sha256 = None;
        assert_eq!(two_models(&configured(&http2, &http3), &unkept, None), Some(false));
        // Line 2's profile not known at all.
        let unknown = LineModels::Configured { line2: None, line3: http3.clone() };
        assert_eq!(two_models(&unknown, &line2_of(&http2, None), None), Some(false));
        assert_eq!(two_models(&LineModels::Injected, &line2_of(&http2, None), None), None);
        // The classes the rule touches are exactly those that need two agreeing models.
        let two: Vec<&str> = ActionClass::ALL.iter().filter(|c| c.rules().agreeing_models >= 2).map(|c| c.code()).collect();
        assert_eq!(two, ["restrict_guest", "isolate_guest", "exact_undo_fix"]);
    }

    /// A stand-back stored by a clock since set back holds no round up.
    #[test]
    fn a_stand_back_far_ahead_of_now_is_over() {
        let state = tempfile::Builder::new()
            .prefix("shadow-manager-action-")
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()
            .unwrap();
        let mut manager = Manager::open_shadow_live(state.path(), Default::default()).unwrap();
        let section = toml::from_str("mode='trial'").unwrap();
        let mut line = ActionLine::with_settings(&crate::site::testing::site(), &section);
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        crate::review_store::prepare(&tx).unwrap();
        action_store::prepare(&tx).unwrap();
        tx.commit().unwrap();
        for (until, kept) in [(1_000.0 + STAND_BACK_SECONDS, 1_000.0 + STAND_BACK_SECONDS), (90_000.0, 1_000.0)] {
            line.standing_back_until = until;
            line.pass(&mut manager, Timestamp::from_secs(1_000).unwrap(), false, false).unwrap();
            assert_eq!(line.standing_back_until, kept);
        }
    }

    /// Raising line 3's hourly number from the console paces its rounds faster: unchanged at 120
    /// an hour and below, 6 seconds at 600, 1 second at 3,600; out of range changes nothing.
    #[test]
    fn line_3_spacing_follows_its_hourly_number() {
        let section = toml::from_str("mode='trial'").unwrap();
        let mut line = ActionLine::with_settings(&crate::site::testing::site(), &section);
        assert_eq!(line.spacing_seconds, 30);
        for (per_hour, spacing) in [(20, 30), (120, 30), (600, 6), (3_600, 1), (0, 30)] {
            line.set_budget_per_hour(per_hour);
            assert_eq!((line.budget_per_hour, line.effective_spacing_seconds()), (per_hour, spacing));
        }
        line.set_budget_per_hour(crate::live_review::MAX_PER_HOUR + 1);
        assert_eq!(line.budget_per_hour, 0, "out of range: unchanged");
    }

    /// Line 3's own code has no route to anything that performs: no ledger write, no standing
    /// authorisation, no dispatch, no executor, no notification. Its only route into the action
    /// step is the read-only [`crate::actions::decide_with_lines`].
    #[test]
    fn line_3_has_no_route_to_anything_that_performs() {
        let code = |text: &'static str| text.split("#[cfg(test)]").next().unwrap_or(text);
        for (name, text) in [("live_action.rs", code(include_str!("live_action.rs"))), ("action_store.rs", code(include_str!("action_store.rs")))] {
            for forbidden in ["ledger::", "standing::", "spud_execd", "execd", "outbox", "Notifier", "set_mode"] {
                let found = text.lines().filter(|l| !l.trim_start().starts_with("//")).any(|l| l.contains(forbidden));
                assert!(!found, "{name} names {forbidden}");
            }
        }
        let actions = include_str!("actions.rs");
        let start = actions.find("pub(crate) fn decide_with_lines(").unwrap();
        let body = &actions[start..start + actions[start..].find("\n}\n").unwrap()];
        for forbidden in ["ledger::begin", "ledger::advance", "ledger::record_event", "INSERT", "UPDATE", "DELETE", "bump("] {
            assert!(!body.contains(forbidden), "decide_with_lines names {forbidden}");
        }
        assert!(body.contains("shadow_board()"), "every class in shadow");
    }

    #[test]
    fn the_section_is_trial_only_bounded_and_absent_by_default() {
        let parse = |text: &str| toml::from_str::<ActionSection>(text).map_err(|_| "parse".to_owned()).and_then(|s| s.validate().map(|()| s));
        let on = parse("mode = \"trial\"").unwrap();
        assert_eq!((on.max_rounds_per_day, on.call_seconds, on.load_wait_seconds), (6, 600, 900));
        assert!(parse("mode = \"trial\"\ncall_seconds = 900\nload_wait_seconds = 900").is_ok());
        for bad in [
            "",
            "mode = \"live\"",
            "mode = \"trial\"\nmax_rounds_per_day = 0",
            "mode = \"trial\"\nmax_rounds_per_day = 49",
            "mode = \"trial\"\ncall_seconds = 901",
            "mode = \"trial\"\ncall_seconds = 4",
            "mode = \"trial\"\nload_wait_seconds = 599",
            "mode = \"trial\"\nload_wait_seconds = 3601",
            "mode = \"trial\"\nunknown = 1",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// The model's words are cleaned and masked where both drivers read an answer; words with
    /// nothing to clean are kept byte for byte (so rows of answers like that do not change).
    #[test]
    fn the_model_s_words_are_cleaned_and_plain_words_are_kept_as_they_were() {
        let answer = |summary: &str, uncertainty: &[&str]| {
            let verdict = serde_json::json!({"disposition": "suspicious", "confidence": "high", "abstain": false,
                "summary_untrusted": summary, "uncertainty": uncertainty, "proposed_action": "block_address"});
            let mut result = Map::new();
            result.insert("verdict".into(), Value::try_from(verdict).unwrap());
            read_answer(Ok(result), 10, 600_000)
        };
        let plain = "Synthetic reasoning, made up for the test: 20 failures (2 accounts) in 3 minutes.";
        let line = "Synthetic uncertainty, made up for the test.";
        let a = answer(plain, &[line, line]);
        assert_eq!(a.summary.as_deref(), Some(plain));
        assert_eq!(a.uncertainty.unwrap(), serde_json::json!([line, line]).to_string());
        let a = answer("It said password=hunter2 for user1.", &["token=abcd1234abcd1234abcd1234abcd"]);
        let words = format!("{:?} {:?}", a.summary, a.uncertainty);
        assert!(!words.contains("hunter2") && !words.contains("abcd1234abcd1234"), "{words}");
        assert!(words.contains("for user1"), "{words}");
    }

    #[test]
    fn a_failed_call_is_timed_out_or_refused_with_a_bounded_code() {
        let a = read_answer(Err(Error::new("inference_deadline")), 10, 600_000);
        assert_eq!((a.outcome, a.agreement.as_str(), a.result), ("timeout", "timed_out", Some("would_not_act")));
        let a = read_answer(Err(Error::new("inference_backend_unavailable")), 10, 600_000);
        assert_eq!((a.outcome, a.agreement.as_str()), ("transport_error", "refused:inference_backend_unavailable"));
        let a = read_answer(Err(Error::new("inference_transport_failed")), 600_000, 600_000);
        assert_eq!(a.agreement, "timed_out", "a transport failure that took the whole limit");
        assert_eq!(bounded("Not A Code"), "other");
    }

    #[test]
    fn a_verdict_proposes_a_class_only_with_suspicious_and_no_abstention() {
        let seen = "a".repeat(64);
        let v = as_verdict("m".into(), ModelRole::Decision, Some("suspicious"), Some("high"), false, Some("block_address"), &seen).unwrap();
        assert_eq!((v.says, v.proposes), (Says::Act, Some(ActionClass::BlockAddress)));
        assert_eq!(decide::stance(&v, ActionClass::BlockAddress), Stance::Agrees);
        let v = as_verdict("m".into(), ModelRole::Decision, Some("needs_review"), Some("high"), false, Some("block_address"), &seen).unwrap();
        assert_eq!(v.proposes, None);
        assert_eq!(not_for(&v, ActionClass::BlockAddress, "line3").as_deref(), Some("line3_not_for_it"));
        let v = as_verdict("m".into(), ModelRole::Decision, Some("expected_activity"), Some("high"), false, Some("none"), &seen).unwrap();
        assert_eq!(not_for(&v, ActionClass::BlockAddress, "line3").as_deref(), Some("line3_expected"));
        let v = as_verdict("m".into(), ModelRole::Decision, Some("suspicious"), Some("high"), false, Some("restrict_guest"), &seen).unwrap();
        assert_eq!(not_for(&v, ActionClass::BlockAddress, "line3").as_deref(), Some("line3_other_class"));
        assert!(as_verdict("m".into(), ModelRole::Decision, Some("suspicious"), Some("high"), false, Some("block_address"), "short").is_none());
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod console_fault_contract_tests {
    #[test]
    fn every_action_fault_has_operator_words_and_new_codes_stay_unknown() {
        for code in super::FAULTS {
            let (why, fix) = spud_console::model::action_fault_words(code)
                .unwrap_or_else(|| panic!("line-3 console words missing for {code}"));
            assert!(!why.is_empty() && !fix.is_empty());
        }
        assert!(spud_console::model::action_fault_words("future_unknown_fault").is_none());
    }
}
