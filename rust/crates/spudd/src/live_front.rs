//! Line 1, the front line, in trial (`docs/MODEL-LINES.md`, section 2 and build slice 1).
//!
//! **What it does.** A decision model is asked about every case the closing step decided and
//! the fixed rules alone would not close. It answers two typed questions with probabilities in
//! one pass (`spud_ai::front_line`); the manager records the answer and what line 1 would have
//! done (`would_clear` or `passed_on` with its reason code), and **nothing else**. Its answer is
//! never handed to the closing step as a verdict (it would trip the never-list's "model unsure"
//! and stop "unreviewed after a day" for an answer that only means "not mine"), never reaches
//! the action step and never changes the reviewer's (line 2's) order. Every closing and action
//! class stays exactly as it is with or without line 1.
//!
//! **Off unless set.** Without `[review.front]` in the site file there is no line 1: no table,
//! no call, no health member, exactly as before. With it, `mode = "trial"` is the only value this
//! build accepts: `"clear"` (feeding the closing class `model_expected`) needs a line 1
//! qualification receipt and is not built, and the site file is refused.
//!
//! **No receipt is needed to be asked in trial.** In trial line 1 has no power at all (the
//! coordinator's decision, 2026-11-13): the model is the models file's `screen` profile, used
//! as it is, whatever its qualification. A later slice that lets an answer close anything needs
//! a line 1 receipt for the profile and the thresholds version.
//!
//! **Which cases, in which order.** The closing step offers each case it decides, queue cases
//! when they end and would-be cases from agent records when they are made
//! ([`crate::front_store::offer`]), and the cases of the flow, gateway and storage inputs, which
//! no rule decides, when they end. Not asked, each counted under its code: the rules alone
//! would close it (`rules_closed`); a case from the alert file (the old system's), or a kind
//! the evidence builder refuses (`kind_not_built`); a document whose state is over 5,500
//! characters (`state_over_limit`, the library's code; never cut); the hour's budget is spent
//! (`budget`, also for a case dropped because more waited than line 1 could ask about); only
//! with `quiet_only = true`, the quiet-host permit says no (`permit`); the SSH gate's pinned
//! files do not pass their check (`gate_files`, counted only when it happens). Waiting cases are
//! asked in the
//! order the reviewer uses (`review_store::candidates`). One answer per case and evidence
//! fingerprint: a case whose document has not changed is not asked again. A gate refusal of
//! `admission_limit`, `busy` or `rate_limited` is tried again a minute later, at most
//! [`MAX_TRIES`] times in all, then counted as refused; after any such refusal line 1 asks
//! nothing for [`BACK_OFF_SECONDS`] (health says `standing_back` meanwhile).
//!
//! **The careful values are the defaults** (review of 2026-11-27). A site file that says nothing
//! gets `quiet_only = true` and [`DEFAULT_MAX_PER_HOUR`] (20) calls an hour, the owner's model
//! share. The permit ([`crate::model_permit`]) protects the older system's single-slot reviewer,
//! which line 1 never uses: line 1 asks another model, with its own allowance at the gate. Where
//! the older system always has a backlog the permit is practically never quiet, and line 1 would
//! never be asked; a site that wants line 1 asked regardless says `quiet_only = false` (and its
//! own `max_per_hour`) explicitly. Then line 1 is limited by its own `max_per_hour` and by the
//! gate's own refusals (`admission_limit`, `busy`, `rate_limited`). The reviewer's (line 2's)
//! use of the permit is exactly as it was.
//!
//! **The call** runs on a thread of its own, one at a time, never while the reviewer's call
//! runs (both use the same SSH gate, which takes one call at a time), and never blocks the
//! manager's polls or its stores: upkeep starts it and the follow loop collects the finished answer. The
//! transport's own time limit (the profile's `timeout_seconds`) bounds it; a call that ran out of
//! it is `inference_deadline`. A worker that dies is the fault `front_worker_lost`. After
//! [`FAILURES_BEFORE_STANDING_BACK`] refused cases in a row line 1 stands back for
//! [`STAND_BACK_SECONDS`]; cases keep waiting meanwhile.
use crate::{
    Error, Result,
    front_store::{self, Row},
    model_permit::{GateFiles, PermitSettings},
    console_changes::model_control::{self, Choice},
    opt_in_line1_guard::{self, Line1Guard, Screen, Screened},
    runtime::Manager,
};
use serde::Deserialize;
use spud_ai::{
    front_line::{Clearing, FrontLineAnswer, Thresholds},
    inference::transport::InferenceTransport,
};
use spud_console::model_control::Selection;
use spud_proto::types::Timestamp;
use std::{collections::BTreeMap, path::PathBuf};

mod checks;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod readiness_tests;
pub(crate) mod receipt;

/// The only mode this build accepts.
pub const MODE_TRIAL: &str = "trial";
/// Default calls in any hour: the owner's model share (20 an hour, quiet only). A site that
/// wants more says so.
pub const DEFAULT_MAX_PER_HOUR: u32 = 20;
/// Default of `quiet_only`: obey the quiet-host permit.
pub const DEFAULT_QUIET_ONLY: bool = true;
/// Highest `max_per_hour`.
pub const MAX_PER_HOUR: u32 = 3600;
/// Tries of one case, in all, when the gate turns it away as full or busy.
pub const MAX_TRIES: i64 = 3;
/// Seconds before a case turned away is tried again.
pub const RETRY_SECONDS: f64 = 60.0;
/// Seconds line 1 asks nothing after the gate turned a call away as full, busy or rate limited.
pub const BACK_OFF_SECONDS: f64 = 60.0;
/// Refused cases in a row before line 1 stands back.
pub const FAILURES_BEFORE_STANDING_BACK: u32 = 5;
/// How long it stands back.
pub const STAND_BACK_SECONDS: f64 = 900.0;
/// Waiting rows handled per pass at most (recorded or dropped).
const PER_PASS: u32 = 500;
/// Cases tried per pass before one is asked (the rest not asked for their own reasons).
const TRIED_PER_PASS: u32 = 16;
/// The not-asked code while the SSH gate's pinned files do not pass their check.
pub const GATE_FILES: &str = "gate_files";
/// The not-asked code of a case dropped while line 1 is in fault (only with
/// `not_screened_min_severity`; without it a line 1 in fault is offered nothing).
pub const FRONT_FAULT: &str = "front_fault";
/// The drop reason of a not-screened receipt for a case that waited too long (dropped to code
/// `budget`, as before).
const WAITING_TOO_OLD: &str = "waiting_too_old";
/// Documents built for not-screened receipts in one pass, at most, per kind of drop.
const UNSCREENED_PER_PASS: u32 = 32;
/// The gate's refusals that may be tried again.
pub(crate) const RETRYABLE: [&str; 3] = ["admission_limit", "busy", "rate_limited"];
/// The faults line 1 reports, and no others.
pub const FAULTS: [&str; 6] =
    ["no_model_service", "thresholds_missing", "thresholds_invalid", "model_settings_invalid", "front_store", "front_worker_lost"];

/// `[review.front]` of the site file: line 1, the front line.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontSection {
    /// `"trial"`: ask and record only. Required.
    #[serde(default)]
    pub mode: Option<String>,
    /// Calls in any hour (sliding), 1 to [`MAX_PER_HOUR`]. Absent: [`DEFAULT_MAX_PER_HOUR`].
    #[serde(default = "default_max_per_hour")]
    pub max_per_hour: u32,
    /// A thresholds file (`spud_ai::front_line::Thresholds::from_json`, which refuses bounds
    /// looser than the library's). Absent: the library's start thresholds. Unreadable or
    /// invalid: line 1 is in fault; the manager runs on.
    #[serde(default)]
    pub thresholds_file: Option<PathBuf>,
    /// Obey the quiet-host permit (`[review] permit_file`) as the reviewer does, and count
    /// `permit` when it says no. Absent: true ([`DEFAULT_QUIET_ONLY`]). `false`: line 1 asks
    /// another model than the reviewer and is limited by its own budget and the gate's own
    /// refusals.
    #[serde(default = "default_quiet_only")]
    pub quiet_only: bool,
    /// Record private, revision-bound observations from successful pinned SSH calls.
    #[serde(default)]
    pub capture_case_receipts: bool,
    /// Request loaded-model identity for each real trial screen over the pinned gate.
    #[serde(default)]
    pub attest_serving: bool,
    /// Keep a not-screened receipt for each case of a built kind, at or above this severity
    /// (`low`, `medium`, `high` or `critical`), that line 1 drops unasked. Absent: none. Needs
    /// `capture_case_receipts`. An older manager refuses this key.
    #[serde(default)]
    pub not_screened_min_severity: Option<String>,
    /// Hours a receipt is kept before it is written to the archive file and leaves the queue,
    /// 1 to [`receipt::MAX_KEEP_HOURS`]. Absent: receipts are never removed for age. Needs
    /// `capture_case_receipts`. An older manager refuses this key.
    #[serde(default)]
    pub case_receipt_keep_hours: Option<u32>,
    /// `[review.front.canary]`: line 1's daily check cases ([`crate::model_checks`]). Absent:
    /// none, and everything here works exactly as before. Needs `[review] permit_file`. An older
    /// manager refuses the table.
    #[serde(default)]
    pub canary: Option<crate::model_checks::CheckSection>,
}

fn default_max_per_hour() -> u32 {
    DEFAULT_MAX_PER_HOUR
}

fn default_quiet_only() -> bool {
    DEFAULT_QUIET_ONLY
}

impl FrontSection {
    /// Check the bounds.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.attest_serving && !self.capture_case_receipts {
            return Err("review.front.attest_serving needs capture_case_receipts".into());
        }
        match self.mode.as_deref() {
            Some(MODE_TRIAL) => {}
            Some("clear") => return Err("review.front.mode: clear_needs_a_line_1_receipt_and_is_not_built".into()),
            Some(_) => return Err("review.front.mode: unknown".into()),
            None => return Err("review.front.mode: required".into()),
        }
        if !(1..=MAX_PER_HOUR).contains(&self.max_per_hour) {
            return Err("review.front.max_per_hour: out_of_range".into());
        }
        if let Some(path) = &self.thresholds_file
            && (!path.is_absolute() || path.to_str().is_none_or(|t| t.len() > 512 || t.chars().any(char::is_control)))
        {
            return Err("review.front.thresholds_file: not_absolute".into());
        }
        if let Some(canary) = &self.canary {
            canary.validate("review.front.canary")?;
        }
        if let Some(text) = &self.not_screened_min_severity {
            if receipt::severity(text).is_none() {
                return Err("review.front.not_screened_min_severity: unknown".into());
            }
            if !self.capture_case_receipts {
                return Err("review.front.not_screened_min_severity: needs_capture_case_receipts".into());
            }
        }
        if let Some(hours) = self.case_receipt_keep_hours {
            if !(1..=receipt::MAX_KEEP_HOURS).contains(&hours) {
                return Err("review.front.case_receipt_keep_hours: out_of_range".into());
            }
            if !self.capture_case_receipts {
                return Err("review.front.case_receipt_keep_hours: needs_capture_case_receipts".into());
            }
        }
        Ok(())
    }

    /// The not-screened minimum, when set and valid.
    pub fn not_screened(&self) -> Option<spud_proto::types::Severity> {
        self.not_screened_min_severity.as_deref().and_then(receipt::severity)
    }
}

/// An injected or configured transport as one type for the profile's gate.
struct Dyn(Box<dyn InferenceTransport + Send>);
impl InferenceTransport for Dyn {
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        self.0.exchange(request)
    }
}

type Gate = spud_ai::inference::ssh::ProfileGate<Dyn>;
type Outcome = (Gate, spud_ai::error::AiResult<(FrontLineAnswer, Clearing, Option<spud_ai::front_line::ServingClaim>)>, u64);

/// What trying to start a call came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Begun {
    /// Try the next case.
    Next,
    /// A call started, or none can start in this pass.
    Stop,
}

struct Job {
    case_id: String,
    offered: f64,
    fingerprint: String,
    /// The document sent, as canonical JSON text (kept for the console's case page).
    document: String,
    projection: Option<serde_json::Value>,
    tries: i64,
    asked_at: f64,
    handle: std::thread::JoinHandle<()>,
    answer: tokio::sync::oneshot::Receiver<Outcome>,
    completed: Option<std::result::Result<Outcome, tokio::sync::oneshot::error::RecvError>>,
    /// What the hybrid guard holds the answer against; `None` without it.
    screened: Option<Screened>,
}

/// Counts since the manager started.
#[derive(Clone, Debug, Default)]
struct Since {
    asked: u64,
    would_clear: u64,
    passed_on: u64,
    not_asked: BTreeMap<String, u64>,
    refused: BTreeMap<String, u64>,
}

impl Since {
    fn add(&mut self, outcome: &str, code: &str) {
        match outcome {
            "would_clear" => {
                self.asked += 1;
                self.would_clear += 1;
            }
            "passed_on" => {
                self.asked += 1;
                self.passed_on += 1;
            }
            "refused" => {
                self.asked += 1;
                *self.refused.entry(code.to_owned()).or_default() += 1;
            }
            _ => *self.not_asked.entry(code.to_owned()).or_default() += 1,
        }
    }
    fn json(&self) -> serde_json::Value {
        let by = |known: &[&str], map: &BTreeMap<String, u64>| {
            let mut out = serde_json::Map::new();
            for code in known {
                out.insert((*code).to_owned(), map.get(*code).copied().unwrap_or(0).into());
            }
            for (code, n) in map {
                out.entry(code.clone()).or_insert_with(|| (*n).into());
            }
            serde_json::Value::Object(out)
        };
        serde_json::json!({
            "asked": self.asked,
            "would_clear": self.would_clear,
            "passed_on": self.passed_on,
            "not_asked": by(&front_store::NOT_ASKED, &self.not_asked),
            "refused": by(&front_store::REFUSED, &self.refused),
        })
    }
}

/// Line 1 in the live manager.
pub(crate) struct FrontLine {
    fault: Option<&'static str>,
    /// The code behind a fault, for the log.
    fault_detail: Option<&'static str>,
    model_name: Option<String>,
    profile_sha256: Option<String>,
    thresholds: Thresholds,
    budget_per_hour: u32,
    capture_case_receipts: bool,
    attest_serving: bool,
    case_playbook: bool,
    /// `not_screened_min_severity`.
    not_screened: Option<spud_proto::types::Severity>,
    /// `case_receipt_keep_hours`.
    keep_hours: Option<u32>,
    /// The tables are prepared (also in fault, with `not_screened_min_severity`).
    store_ready: bool,
    /// Why the last archive write failed (cleared by the next that works).
    archive_fault: Option<&'static str>,
    /// When line 1 last started a call.
    last_asked_at: Option<f64>,
    /// The permit, obeyed only with `quiet_only`.
    quiet_only: bool,
    permit: Option<PermitSettings>,
    gate_files: Option<GateFiles>,
    /// Tests only ([`crate::live::Live::front_as_pinned_gate`]): an injected transport stands for
    /// the pinned SSH gate, so case receipts are computed and kept as over that gate.
    pinned_stand_in: bool,
    gate: Option<Gate>,
    /// The transport's own time limit, in milliseconds.
    time_limit_ms: u64,
    machines: crate::live_review::MachineFacts,
    job: Option<Job>,
    failures_in_a_row: u32,
    standing_back_until: f64,
    /// The state seen at the last pass, and when it was first seen.
    state_seen: Option<(&'static str, f64)>,
    last_answer_at: Option<f64>,
    pruned_day: i64,
    /// Failed offers of the closing step already counted in the day counts.
    offer_errors_counted: u64,
    since: Since,
    /// `[review.front.canary]`: the daily check cases ([`crate::model_checks`]); `None` without it.
    checks: Option<crate::model_checks::Checks>,
    /// A check call under way (never beside a real call).
    check_job: Option<checks::CheckJob>,
    /// `[ai_layers] enable_hybrid_line1_guard` ([`crate::opt_in_line1_guard`]); `None` without it.
    guard: Option<Line1Guard>,
    /// The guard while the owner has it off from the console: kept as it was, so a drift guard
    /// that tripped is still tripped when it is on again.
    guard_off: Option<Line1Guard>,
    /// The owner paused the models from the console ([`crate::console_changes::model_control`]): no call starts.
    paused: bool,
    /// Another model is about to take this one's place: no call starts until then.
    switching: bool,
}

impl FrontLine {
    /// Line 1 as the site and the command line ask for it: `None` without `[review.front]`.
    /// Never fails: a line 1 that cannot work is a fault shown in health, and the manager runs
    /// on. An active line 1 asks the closing step to offer it every case it decides.
    pub(crate) fn open(
        site: &crate::site::SiteConfig,
        config: Option<&crate::live_review::ReviewConfig>,
        manager: &mut Manager,
    ) -> Option<Self> {
        Self::open_with(site, config, manager, Choice::SITE)
    }

    /// [`FrontLine::open`] with the model chosen from the console ([`crate::console_changes::model_control`]). A
    /// model named by its address has no pinned gate: no receipt is kept of its answers.
    pub(crate) fn open_with(
        site: &crate::site::SiteConfig,
        config: Option<&crate::live_review::ReviewConfig>,
        manager: &mut Manager,
        choice: Choice<'_>,
    ) -> Option<Self> {
        let section = site.review().front.as_ref()?;
        let mut front = Self::with_settings(site, section);
        front.open_guard(site, manager);
        front.thresholds = match read_thresholds(section) {
            Ok(t) => t,
            Err(code) => return Some(front.faulted(code, None).recording_unscreened(manager)),
        };
        let made = match (choice.selection, config) {
            (Selection::Custom(custom), _) => {
                front.attest_serving = false;
                custom_gate(custom, choice).map(|gate| (gate, None)).map_err(|e| (Some(custom.model.clone()), e))
            }
            (Selection::OAuth(oauth), _) => {
                front.attest_serving = false;
                oauth_gate(oauth, choice).map(|gate| (gate, None)).map_err(|e| (Some(oauth.model.clone()), e))
            }
            (_, None) => return Some(front.faulted("no_model_service", None).recording_unscreened(manager)),
            (selection, Some(config)) => {
                let selection = model_control::resolved(site, config, spud_console::model_control::Slot::Front, selection);
                client(config, &selection).map(|(gate, files)| (gate, Some(files)))
            }
        };
        match made {
            Ok((gate, files)) => {
                front.gate_files = files;
                front.activate(manager, gate);
            }
            Err((name, error)) => {
                front.model_name = name;
                return Some(front.faulted("model_settings_invalid", Some(error.code())).recording_unscreened(manager));
            }
        }
        if front.fault.is_some() {
            return Some(front.recording_unscreened(manager));
        }
        Some(front)
    }

    /// Line 1 with an injected transport (tests and embedding), with the site's settings, as the
    /// models file's shipped `screen` profile.
    pub(crate) fn injected(site: &crate::site::SiteConfig, manager: &mut Manager, transport: Box<dyn InferenceTransport + Send>) -> Result<Self> {
        let section = site.review().front.as_ref().ok_or(Error::new("front_line_not_set"))?;
        let mut front = Self::with_settings(site, section);
        front.open_guard(site, manager);
        front.thresholds = read_thresholds(section).map_err(Error::new)?;
        let config = spud_ai::profiles::Config::parse(spud_ai::profiles::DEFAULTS)?;
        let profile = screen_profile(&config)?;
        let gate = spud_ai::inference::ssh::ProfileGate::new(Dyn(transport), profile)?;
        front.activate(manager, gate);
        match front.fault {
            Some(code) => Err(Error::new(code)),
            None => Ok(front),
        }
    }

    fn with_settings(site: &crate::site::SiteConfig, section: &FrontSection) -> Self {
        Self {
            fault: None,
            fault_detail: None,
            model_name: None,
            profile_sha256: None,
            thresholds: Thresholds::default(),
            budget_per_hour: section.max_per_hour,
            capture_case_receipts: section.capture_case_receipts,
            not_screened: section.not_screened(),
            keep_hours: section.case_receipt_keep_hours,
            store_ready: false,
            archive_fault: None,
            last_asked_at: None,
            attest_serving: section.attest_serving,
            case_playbook: site.review().case_playbook,
            quiet_only: section.quiet_only,
            permit: site.review().permit(),
            gate_files: None,
            pinned_stand_in: false,
            gate: None,
            time_limit_ms: 30_000,
            machines: crate::live_review::MachineFacts::from_site(site),
            job: None,
            failures_in_a_row: 0,
            standing_back_until: 0.0,
            state_seen: None,
            last_answer_at: None,
            pruned_day: i64::MIN,
            offer_errors_counted: 0,
            since: Since::default(),
            checks: None,
            check_job: None,
            guard: None,
            guard_off: None,
            paused: false,
            switching: false,
        }
    }

    /// The hybrid line 1 guard, only when the site turns it on.
    fn open_guard(&mut self, site: &crate::site::SiteConfig, manager: &Manager) {
        self.guard = site.ai_layers().enable_hybrid_line1_guard.then(|| Line1Guard::open(manager.state_dir()));
    }

    /// Turn the hybrid guard on or off (a change from the console). Its saved state is never
    /// started over: off keeps it as it is, and on goes on from there.
    pub(crate) fn set_guard(&mut self, on: bool, state: &std::path::Path) {
        if on && self.guard.is_none() {
            self.guard = Some(self.guard_off.take().unwrap_or_else(|| Line1Guard::open(state)));
        } else if !on && self.guard.is_some() {
            self.guard_off = self.guard.take();
            if let Some(guard) = &mut self.guard_off {
                guard.keep();
            }
        }
    }

    /// Pause the models, or ask them again (a change from the console). A call already running
    /// is let finish.
    pub(crate) fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    /// Start no more calls: another model is about to take this one's place.
    pub(crate) fn set_switching(&mut self, switching: bool) {
        self.switching = switching;
    }

    /// Nothing is running and nothing waits to be collected.
    pub(crate) fn idle(&self) -> bool {
        if self.fault.is_some() { !self.call_running() } else { self.job.is_none() && self.check_job.is_none() }
    }

    /// The fault, and the code behind it.
    pub(crate) fn fault(&self) -> Option<(&'static str, Option<&'static str>)> {
        self.fault.map(|code| (code, self.fault_detail))
    }

    /// Take over the counts, the guard and the check cases of the line 1 this one replaces.
    pub(crate) fn follow(&mut self, old: &mut Self, manager: &mut Manager) -> Result<()> {
        self.offer_errors_counted = old.offer_errors_counted;
        self.since = std::mem::take(&mut old.since);
        self.pruned_day = old.pruned_day;
        self.guard = old.guard.take();
        self.guard_off = old.guard_off.take();
        self.paused = old.paused;
        // The failures were the other model's.
        self.failures_in_a_row = 0;
        self.standing_back_until = 0.0;
        if self.fault.is_none() {
            front_store::set_state(manager.queue.0.db(), 0, 0.0)?;
        }
        match old.take_checks() {
            Some(checks) => self.set_checks(checks, manager),
            None => Ok(()),
        }
    }

    fn faulted(mut self, code: &'static str, detail: Option<&'static str>) -> Self {
        self.set_fault(code, detail);
        self
    }

    /// Only with `not_screened_min_severity`: a line 1 in fault still takes the closing step's
    /// cases, to keep a not-screened receipt for each before it drops it (`front_fault`). Without
    /// the setting, or when the tables cannot be prepared, exactly as before: nothing is offered.
    fn recording_unscreened(mut self, manager: &mut Manager) -> Self {
        if self.not_screened.is_none() || self.store_ready {
            return self;
        }
        let prepared = (|| -> Result<()> {
            let tx = manager.queue.0.db_mut().immediate()?;
            front_store::prepare(&tx)?;
            receipt::prepare(&tx)?;
            tx.commit()?;
            Ok(())
        })();
        if prepared.is_ok() {
            self.store_ready = true;
            crate::closing::set_front_candidates(manager.closing_slot(), true);
        }
        self
    }

    /// Whether the closing step keeps offering cases after a fault: only while not-screened
    /// receipts are recorded.
    fn offers_in_fault(&self) -> bool {
        self.not_screened.is_some() && self.store_ready
    }

    fn set_fault(&mut self, code: &'static str, detail: Option<&'static str>) {
        debug_assert!(FAULTS.contains(&code));
        self.fault = Some(code);
        self.fault_detail = detail;
        if let Some(detail) = detail {
            eprintln!("spudd: line 1 cannot work: {code} ({detail})");
        } else {
            eprintln!("spudd: line 1 cannot work: {code}");
        }
    }

    fn activate(&mut self, manager: &mut Manager, gate: Gate) {
        let profile = gate.profile();
        self.model_name = Some(profile.id.clone());
        if self.attest_serving && (self.gate_files.is_none() || !profile.revision.as_ref().is_some_and(|p| !p.weights_catalog && !p.serving_catalog)) {
            self.set_fault("model_settings_invalid", Some("front_screen_needs_pinned_gate_and_revision"));
            return;
        }
        self.time_limit_ms = profile.timeout_seconds.saturating_mul(1000);
        if profile.revision.is_some() {
            match profile.hash() {
                Ok(hash) => self.profile_sha256 = Some(hash),
                Err(error) => {
                    self.fault = Some("model_settings_invalid");
                    self.fault_detail = Some(error.code());
                    return;
                }
            }
        }
        let (receipts, playbook) = (self.capture_case_receipts, self.case_playbook);
        // (failures in a row, standing back until), the last answer, the last call started.
        type Prepared = ((u32, f64), Option<f64>, Option<f64>);
        let prepared = (|| -> Result<Prepared> {
            let tx = manager.queue.0.db_mut().immediate()?;
            front_store::prepare(&tx)?;
            let asked = if receipts {
                receipt::prepare(&tx)?;
                if playbook { receipt::prepare_playbook(&tx)?; }
                receipt::last_asked_at(&tx)?
            } else {
                None
            };
            let state = front_store::state(&tx)?;
            let last = front_store::last_answer_at(&tx)?;
            tx.commit()?;
            Ok((state, last, asked))
        })();
        match prepared {
            Ok(((failures, until), last, asked)) => {
                self.failures_in_a_row = failures;
                self.standing_back_until = until;
                self.last_answer_at = last;
                self.last_asked_at = asked;
                self.store_ready = receipts;
                self.gate = Some(gate);
                crate::closing::set_front_candidates(manager.closing_slot(), true);
            }
            Err(error) => {
                self.fault = Some("front_store");
                self.fault_detail = Some(error.code());
            }
        }
    }

    /// Tests only: this line's injected transport stands for the pinned SSH gate.
    pub(crate) fn as_pinned_gate(&mut self) {
        self.pinned_stand_in = true;
    }

    /// Change the hourly budget while running (a change from the console, checked by
    /// [`crate::console_changes`]: 1 up to [`MAX_PER_HOUR`]).
    pub(crate) fn set_budget_per_hour(&mut self, max_per_hour: u32) {
        if (1..=MAX_PER_HOUR).contains(&max_per_hour) {
            self.budget_per_hour = max_per_hour;
        }
    }

    /// A call is running now (the reviewer waits for it: both use the one gate).
    pub(crate) fn call_running(&self) -> bool {
        self.job.as_ref().is_some_and(|j| !j.handle.is_finished()) || self.check_job.as_ref().is_some_and(checks::CheckJob::running)
    }

    /// Line 1 can answer now: not in fault and not standing back.
    pub(crate) fn answering(&self, t: f64) -> bool {
        self.state_now(t) == "on"
    }

    fn state_now(&self, t: f64) -> &'static str {
        match self.fault {
            Some(_) => "fault",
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

    /// One upkeep pass: collect a finished call, record the cases decided without a call, and
    /// start the next call when everything allows it. `pressure`: the host is under pressure;
    /// `other_running`: the reviewer's call is running. Cases keep waiting in both.
    pub(crate) fn pass(&mut self, manager: &mut Manager, now: Timestamp, pressure: bool, other_running: bool) -> Result<()> {
        let t = now.as_f64();
        self.note_state(t);
        let result = self.pass_once(manager, now, pressure, other_running);
        self.note_state(t);
        result
    }

    fn pass_once(&mut self, manager: &mut Manager, now: Timestamp, pressure: bool, other_running: bool) -> Result<()> {
        let t = now.as_f64();
        self.standing_back_until = front_store::stand_back_until(self.standing_back_until, t, STAND_BACK_SECONDS);
        // Receipts already staged are written to the archive whatever the settings say and in
        // any state (rows leave the answer table by its own bounds with the keys removed too).
        self.archive(manager, t);
        if self.fault.is_some() {
            self.checks_note(manager, t, "line_fault");
        } else {
            self.collect_if_ready(manager, t)?;
            self.collect_check_if_done(manager, t);
            if let Some(guard) = &mut self.guard {
                guard.settle(manager.queue.0.db(), t);
            }
        }
        // In fault nothing is done, unless not-screened receipts are kept (then every waiting
        // case is recorded and dropped as `front_fault`, below).
        let in_fault = self.fault.is_some();
        if in_fault && !self.offers_in_fault() {
            return Ok(());
        }
        // Prune, drop cases that waited too long, record the cases decided without a call.
        {
            let today = front_store::day_of(t);
            let errors = crate::closing::front_offer_errors(manager.closing_slot());
            // Not-screened documents for the cases that waited too long, built before the lock.
            let gathered = if self.not_screened.is_some() {
                let cases = front_store::expiring(manager.queue.0.db(), t)?;
                self.gather_unscreened(manager, &cases, WAITING_TOO_OLD, now)?
            } else {
                Gathered::default()
            };
            let tx = manager.queue.0.db_mut().immediate()?;
            front_store::prune(&tx, t, self.pruned_day != today)?;
            if !gathered.is_empty() {
                for (case_id, offered) in front_store::expiring(&tx, t)? {
                    self.keep_gathered(&tx, &gathered, &case_id, offered, WAITING_TOO_OLD, t)?;
                }
            }
            // Every case that waited too long is dropped, as without receipts.
            let expired = front_store::expire(&tx, t)?;
            front_store::bump(&tx, today, "waiting_too_old", expired)?;
            gathered.count(&tx, today)?;
            // Offers the closing step could not keep (each rolled back alone; its decision stood).
            front_store::bump(&tx, today, "offer_errors", errors.saturating_sub(self.offer_errors_counted))?;
            self.offer_errors_counted = errors;
            for (case_id, code, offered) in front_store::decided(&tx, PER_PASS)? {
                self.record_not_asked(&tx, &case_id, "", &code, t)?;
                front_store::remove(&tx, &case_id, offered)?;
            }
            if let (Some(hours), true) = (self.keep_hours, self.store_ready) {
                receipt::prune(&tx, t, hours)?;
            }
            tx.commit()?;
            self.pruned_day = today;
        }
        if in_fault {
            return self.drop_waiting(manager, now, FRONT_FAULT);
        }
        // Paused by the owner: every waiting case is not asked, under that code. While another
        // model takes this one's place, they wait.
        if self.paused {
            self.drop_waiting(manager, now, model_control::PAUSED)?;
            self.checks_note(manager, t, model_control::PAUSED);
            return Ok(());
        }
        if self.switching {
            return Ok(());
        }
        if self.job.is_some() || self.check_job.is_some() || pressure || other_running || t < self.standing_back_until {
            if pressure {
                self.checks_note(manager, t, "host_pressure");
            } else if t < self.standing_back_until && self.job.is_none() && self.check_job.is_none() && !other_running {
                self.checks_note(manager, t, "standing_back");
            }
            return Ok(());
        }
        // A call needs the budget, the gate's files and (only with `quiet_only`) the permit;
        // without any of them, every waiting case is not asked, under that code.
        let calls = front_store::calls_last_hour(manager.queue.0.db(), t)?;
        let granted = !self.quiet_only || self.permit.as_ref().is_some_and(|p| crate::model_permit::check(p, t).granted());
        let files = self.gate_files.as_ref().is_none_or(|f| f.check().is_ok());
        let refusal = if calls >= self.budget_per_hour {
            Some("budget")
        } else if !granted {
            Some("permit")
        } else if !files {
            Some(GATE_FILES)
        } else {
            None
        };
        if let Some(code) = refusal {
            self.drop_waiting(manager, now, code)?;
            self.checks_note(manager, t, if code == "budget" { "budget_used" } else { code });
            return Ok(());
        }
        // A daily check case goes first only from its hour on, taking turns with real cases
        // (`[review.front.canary]` only).
        if self.check_ahead(manager, now) {
            return Ok(());
        }
        let ready = front_store::ready(manager.queue.0.db(), t, TRIED_PER_PASS)?;
        for case_id in ready {
            if self.start(manager, &case_id, now)? == Begun::Stop {
                break;
            }
        }
        // With no real call started, a check case may be asked.
        self.check_after(manager, now);
        Ok(())
    }

    /// Drop every waiting case (at most [`PER_PASS`]) as not asked under `code`, exactly as
    /// without receipts. With `not_screened_min_severity`, the documents of the cases at or above
    /// it are built first, outside the lock ([`Self::gather_unscreened`]); a case still the same
    /// offer when it is dropped gets its not-screened receipt in the same transaction.
    fn drop_waiting(&mut self, manager: &mut Manager, now: Timestamp, code: &'static str) -> Result<()> {
        let t = now.as_f64();
        let gathered = if self.not_screened.is_some() {
            let cases = front_store::waiting_ids(manager.queue.0.db(), PER_PASS)?;
            self.gather_unscreened(manager, &cases, code, now)?
        } else {
            Gathered::default()
        };
        let tx = manager.queue.0.db_mut().immediate()?;
        for (case_id, offered) in front_store::waiting_ids(&tx, PER_PASS)? {
            self.keep_gathered(&tx, &gathered, &case_id, offered, code, t)?;
            self.record_not_asked(&tx, &case_id, "", code, t)?;
            front_store::remove(&tx, &case_id, offered)?;
        }
        gathered.count(&tx, front_store::day_of(t))?;
        tx.commit()?;
        Ok(())
    }

    /// Build, read-only and outside any write transaction, the not-screened projections of the
    /// `cases` (case id, offered) about to be dropped for `reason`: only cases whose event is at
    /// or above `not_screened_min_severity`, only while a receipt could be admitted (room in the
    /// not-screened table and in staging), and at most [`UNSCREENED_PER_PASS`] documents. A case
    /// past the limit is noted as deferred, and one met while admission is closed as an admission
    /// refusal; both are dropped without a receipt, as before, and counted only when the drop
    /// under the lock is of that same offer for that same reason ([`Gathered::dropping`]). A
    /// receipt the not-screened table already holds (same case and revision) uses no room. A case
    /// whose document cannot be built (a kind not built, a refusal) gets no receipt either.
    fn gather_unscreened(&self, manager: &Manager, cases: &[(String, f64)], reason: &'static str, now: Timestamp) -> Result<Gathered> {
        let mut out = Gathered::default();
        let Some(min) = self.not_screened else { return Ok(out) };
        let conn = manager.queue.0.db();
        let (_, unscreened, staged) = receipt::counts(conn)?;
        let mut room = if staged >= receipt::MAX_STAGED { 0 } else { (receipt::MAX_UNSCREENED - unscreened).max(0) };
        let context = DropContext::of(manager);
        let mut looked = 0;
        for (case_id, offered) in cases {
            let Some(case) = front_store::peek(conn, case_id)? else { continue };
            let severity = case.event.get("detector_severity").and_then(spud_proto::Value::as_str).and_then(receipt::severity);
            if case.offered != *offered || severity.is_none_or(|s| s < min) {
                continue;
            }
            if room <= 0 {
                out.closed.insert(case_id.clone(), (case.offered, reason));
                continue;
            }
            if looked >= UNSCREENED_PER_PASS {
                out.deferred.insert(case_id.clone(), (case.offered, reason));
                continue;
            }
            looked += 1;
            let mut stores = crate::review_gather::LiveStores {
                conn,
                state: &context.state,
                closing: &context.closing,
                opened_at: Timestamp::from_secs_f64(case.opened).unwrap_or(now),
                now,
            };
            let kept = crate::review_gather::Kept { named: case.named, facts: case.facts };
            let Ok(doc) = crate::review_gather::gather(&case.event, &self.machines, &context.names, kept, &mut stores) else {
                continue;
            };
            if let Some(projection) = receipt::projection(&doc, case_id) {
                // Room is charged only for a receipt that would be new.
                if !receipt::unscreened_held(conn, case_id, &projection)? {
                    room -= 1;
                }
                out.kept.insert(case_id.clone(), (case.offered, reason, projection));
            }
        }
        Ok(out)
    }

    /// Keep the gathered not-screened receipt of a case being dropped for `reason`, in the
    /// caller's transaction: only when it is still the same offer, dropped for the same reason.
    /// A case that changed gets none and is dropped as before. Called for every case the
    /// transaction drops, so a deferred or refused case is counted here, as dropped.
    fn keep_gathered(
        &self,
        tx: &spud_store::rusqlite::Connection,
        gathered: &Gathered,
        case_id: &str,
        offered: f64,
        reason: &str,
        t: f64,
    ) -> Result<()> {
        gathered.dropping(case_id, offered, reason);
        if let (Some(min), Some((at, kept_reason, projection))) = (self.not_screened, gathered.kept.get(case_id))
            && *at == offered
            && *kept_reason == reason
        {
            receipt::capture_unscreened(tx, case_id, projection.clone(), reason, min, t)?;
        }
        Ok(())
    }

    /// Write staged receipts to the archive file, then forget them. A failure is kept for health
    /// (`case_receipts.archive_fault`) and the rows stay staged; the manager runs on.
    fn archive(&mut self, manager: &mut Manager, t: f64) {
        let path = manager.state_dir().join(receipt::ARCHIVE_NAME);
        let result = (|| -> Result<()> {
            if !front_store::table_exists(manager.queue.0.db(), "manager_front_receipt_archive")? {
                return Ok(());
            }
            if let Some((done, length)) = receipt::archive_staged(manager.queue.0.db(), &path, t)? {
                let tx = manager.queue.0.db_mut().immediate()?;
                receipt::forget_staged(&tx, &done, length)?;
                tx.commit()?;
            }
            Ok(())
        })();
        self.archive_fault = result.err().map(|e| e.code());
    }

    /// What the case route's health needs of line 1 ([`crate::fxbot`]).
    pub(crate) fn route_facts(&self, manager: &Manager, t: f64) -> RouteFacts {
        let conn = manager.queue.0.db();
        let counts = if self.store_ready { receipt::counts(conn).ok() } else { None };
        let waiting = front_store::waiting_summary(conn).ok().flatten();
        let asked_zero_hours = waiting.filter(|(n, _)| *n > 0).map(|(_, oldest)| {
            let since = self.last_asked_at.map_or(oldest, |at| at.max(oldest));
            ((t - since).max(0.0) / 36.0).round() / 100.0
        });
        RouteFacts {
            receipts: self.store_ready,
            forward: counts.map(|c| c.0),
            unscreened: counts.map(|c| c.1),
            staged: counts.map(|c| c.2),
            unscreened_cap: if self.not_screened.is_some() { receipt::MAX_UNSCREENED } else { 0 },
            cases_waiting: waiting.map(|(n, _)| n),
            asked_zero_hours,
            archive_fault: self.archive_fault,
        }
    }

    fn record_not_asked(&mut self, conn: &spud_store::rusqlite::Connection, case_id: &str, fingerprint: &str, code: &str, t: f64) -> Result<()> {
        let row = Row { case_id, fingerprint, outcome: "not_asked", code, ..Row::default() };
        front_store::record(conn, &row, t)?;
        self.since.add("not_asked", code);
        Ok(())
    }

    /// Try to start a call about `case_id`. [`Begun::Next`] when it was not asked for its own
    /// reason (recorded) or is gone, so the next case may be tried; [`Begun::Stop`] when a call
    /// started or none can start in this pass.
    fn start(&mut self, manager: &mut Manager, case_id: &str, now: Timestamp) -> Result<Begun> {
        let t = now.as_f64();
        let names = manager.names.clone();
        let state = manager.state_dir().to_owned();
        let closing = manager.closing_slot().clone();
        let budget = self.budget_per_hour;
        let machines = &self.machines;
        let tx = manager.queue.0.db_mut().immediate()?;
        let Some(case) = front_store::waiting(&tx, case_id)? else {
            tx.commit()?;
            return Ok(Begun::Next);
        };
        // The document is built in this transaction, read-only, from the case's own stores.
        let mut stores = crate::review_gather::LiveStores {
            conn: &tx,
            state: &state,
            closing: &closing,
            opened_at: Timestamp::from_secs_f64(case.opened).unwrap_or(now),
            now,
        };
        let kept = crate::review_gather::Kept { named: case.named, facts: case.facts };
        let doc = match crate::review_gather::gather(&case.event, machines, &names, kept, &mut stores) {
            Ok(doc) => doc,
            Err(error) => {
                let code = if error.code() == crate::review_gather::KIND_NOT_BUILT {
                    crate::review_gather::KIND_NOT_BUILT
                } else {
                    front_store::EVIDENCE_REFUSED
                };
                self.record_not_asked(&tx, case_id, "", code, t)?;
                front_store::remove(&tx, case_id, case.offered)?;
                tx.commit()?;
                return Ok(Begun::Next);
            }
        };
        let fingerprint = doc.fingerprint().to_owned();
        if self.case_playbook {
            receipt::observe_revision(&tx, case_id, &fingerprint)?;
        }
        let seen = front_store::seen(&tx, case_id, &fingerprint, self.attest_serving)?;
        // The hybrid guard (`[ai_layers]` only): a case it keeps from line 1 is not asked, which
        // sends it to line 2. An earlier answer about the same document stands, except a clear:
        // that row is left as it is, and one under no fingerprint says the case is line 2's.
        let mut screened = None;
        if let Some(guard) = &mut self.guard {
            let more = match case.named {
                Some(named) => crate::review_gather::Stores::second_opinions(&mut stores, named).ok(),
                None => Some(Vec::new()),
            };
            let protected = machines.of(&case.event, &names).protected;
            let away = guard.owner_away(t);
            let facts = opt_in_line1_guard::case_facts(&case.event, &doc, machines, protected, more.as_deref(), away);
            match guard.screen(&facts) {
                Screen::Ask(asked) => screened = Some(asked),
                Screen::Line2(code) => {
                    if !seen || front_store::would_clear(&tx, case_id, &fingerprint)? {
                        let under = if seen { "" } else { fingerprint.as_str() };
                        self.record_not_asked(&tx, case_id, under, &code, t)?;
                        front_store::date_newest(&tx, case_id, under)?;
                        front_store::remove(&tx, case_id, case.offered)?;
                        tx.commit()?;
                        return Ok(Begun::Next);
                    }
                }
            }
        }
        if seen {
            // The same document as before: its answer stands.
            front_store::bump(&tx, front_store::day_of(t), "same_evidence", 1)?;
            front_store::remove(&tx, case_id, case.offered)?;
            tx.commit()?;
            return Ok(Begun::Next);
        }
        if let Err(error) = spud_ai::front_line::state(&doc) {
            let code = state_refusal(error.code());
            self.record_not_asked(&tx, case_id, &fingerprint, code, t)?;
            front_store::remove(&tx, case_id, case.offered)?;
            tx.commit()?;
            return Ok(Begun::Next);
        }
        // Checked again where the call's place is written.
        if front_store::calls_last_hour(&tx, t)? >= budget {
            return Ok(Begun::Stop);
        }
        let Some(gate) = self.gate.take() else { return Ok(Begun::Stop) };
        front_store::start_try(&tx, case_id, t, t + self.time_limit_ms as f64 / 1000.0 + RETRY_SECONDS)?;
        tx.commit()?;
        self.last_asked_at = Some(t);
        let thresholds = self.thresholds.clone();
        let document = spud_proto::canonical::to_string(doc.data());
        let projection = if self.capture_case_receipts && (self.gate_files.is_some() || self.pinned_stand_in) {
            receipt::projection(&doc, case_id)
        } else {
            None
        };
        let attested = self.attest_serving;
        let deadline_ms = self.time_limit_ms;
        let (send, answer) = tokio::sync::oneshot::channel();
        let spawned = std::thread::Builder::new().name("spudd-front".into()).spawn(move || {
            let _ = send.send(screen_call(gate, &doc, &thresholds, attested, deadline_ms));
        });
        match spawned {
            Ok(handle) => {
                self.job = Some(Job {
                    case_id: case_id.to_owned(),
                    offered: case.offered,
                    fingerprint,
                    document,
                    projection,
                    tries: case.tries + 1,
                    asked_at: t,
                    handle,
                    answer,
                    completed: None,
                    screened,
                });
                Ok(Begun::Stop)
            }
            Err(_) => {
                // The gate went with the closure that never ran.
                self.fault = Some("front_worker_lost");
                crate::closing::set_front_candidates(manager.closing_slot(), self.offers_in_fault());
                Err(Error::new("front_worker_lost"))
            }
        }
    }

    /// Wait for this case's worker. Cancellation leaves its answer available to upkeep or shutdown.
    pub(crate) async fn wait_for_answer(&mut self) {
        let Some(job) = self.job.as_mut().filter(|_| self.fault.is_none()) else {
            return std::future::pending().await;
        };
        if job.completed.is_none() {
            job.completed = Some((&mut job.answer).await);
        }
    }

    pub(crate) fn collect_if_ready(&mut self, manager: &mut Manager, t: f64) -> Result<()> {
        if self.fault.is_none() && self.job.as_ref().is_some_and(|j| j.completed.is_some() || j.handle.is_finished()) {
            let result = self.collect(manager, t);
            self.note_state(t);
            return result;
        }
        Ok(())
    }

    /// Collect one answer. Only shutdown or the explicit synchronous finish needs to wait for the worker.
    fn collect(&mut self, manager: &mut Manager, t: f64) -> Result<()> {
        let Some(mut job) = self.job.take() else { return Ok(()) };
        let reply = match job.completed {
            Some(result) => result.ok(),
            None => {
                let _ = job.handle.join();
                job.answer.try_recv().ok()
            }
        };
        let (outcome, millis) = match reply {
            Some((gate, outcome, millis)) => {
                self.gate = Some(gate);
                (outcome, millis)
            }
            None => {
                // The worker died: its gate is gone. The case stays waiting for a later start.
                self.fault = Some("front_worker_lost");
                crate::closing::set_front_candidates(manager.closing_slot(), self.offers_in_fault());
                return Ok(());
            }
        };
        let seconds = millis as f64 / 1000.0;
        let model = self.model_name.clone();
        let version = self.thresholds.version().to_owned();
        let tx = manager.queue.0.db_mut().immediate()?;
        match outcome {
            Ok((answer, clearing, claim)) => {
                // With the hybrid guard a clear stands only when the guard agrees.
                let stands = match (&mut self.guard, &job.screened) {
                    (Some(guard), Some(screened)) => {
                        let expected = answer.disposition.probabilities.expected_activity;
                        guard.answered(&job.case_id, screened, clearing.cleared(), expected, t)
                    }
                    _ => true,
                };
                let (outcome, code) = match (clearing.cleared(), stands) {
                    (true, true) => ("would_clear", clearing.code()),
                    (true, false) => ("passed_on", opt_in_line1_guard::CLEAR_WITHHELD),
                    (false, _) => ("passed_on", clearing.code()),
                };
                let row = Row {
                    case_id: &job.case_id,
                    fingerprint: &job.fingerprint,
                    outcome,
                    code,
                    asked_at: Some(job.asked_at),
                    answered_at: Some(t),
                    model: model.as_deref(),
                    profile_sha256: self.profile_sha256.as_deref(),
                    thresholds_version: Some(&version),
                    evidence_version: Some(2),
                    seconds: Some(seconds),
                    tries: job.tries,
                    answer: Some(&answer),
                };
                front_store::record(&tx, &row, t)?;
                if let Some(projection) = job.projection && millis < self.time_limit_ms {
                    receipt::capture(&tx, &row, clearing, projection, claim.as_ref())?;
                    if self.case_playbook {
                        receipt::offer_playbook(&tx, &row, &job.document)?;
                    }
                }
                front_store::keep_sent(&tx, &job.case_id, &job.fingerprint, &job.document, t)?;
                front_store::remove(&tx, &job.case_id, job.offered)?;
                self.since.add(outcome, code);
                self.failures_in_a_row = 0;
                self.last_answer_at = Some(t);
            }
            Err(error) => {
                let took_all = millis.saturating_add(100) >= self.time_limit_ms;
                let code = refused_code(error.code(), took_all);
                let readiness = front_store::attestation_unavailable(self.attest_serving, code);
                let turned_away = readiness || RETRYABLE.contains(&code);
                if turned_away {
                    self.standing_back_until = self.standing_back_until.max(t + BACK_OFF_SECONDS);
                }
                let retry = turned_away && job.tries < MAX_TRIES;
                if retry {
                    front_store::retry_at(&tx, &job.case_id, job.offered, t + RETRY_SECONDS)?;
                    front_store::bump(&tx, front_store::day_of(t), &format!("tried_again.{code}"), 1)?;
                }
                if readiness || !retry {
                    let row = Row {
                        case_id: &job.case_id,
                        fingerprint: &job.fingerprint,
                        outcome: "refused",
                        code,
                        asked_at: Some(job.asked_at),
                        model: model.as_deref(),
                        profile_sha256: self.profile_sha256.as_deref(),
                        thresholds_version: Some(&version),
                        evidence_version: Some(2),
                        seconds: Some(seconds),
                        tries: job.tries,
                        ..Row::default()
                    };
                    front_store::record(&tx, &row, t)?;
                    front_store::keep_sent(&tx, &job.case_id, &job.fingerprint, &job.document, t)?;
                    if !retry {
                        front_store::remove(&tx, &job.case_id, job.offered)?;
                    }
                    self.since.add("refused", code);
                    self.failures_in_a_row = self.failures_in_a_row.saturating_add(1);
                    if self.failures_in_a_row >= FAILURES_BEFORE_STANDING_BACK {
                        self.standing_back_until = self.standing_back_until.max(t + STAND_BACK_SECONDS);
                        self.failures_in_a_row = 0;
                    }
                }
            }
        }
        front_store::set_state(&tx, self.failures_in_a_row, self.standing_back_until)?;
        tx.commit()?;
        if let Some(guard) = &mut self.guard {
            guard.keep();
        }
        Ok(())
    }

    /// Wait for a running call and collect it (close, and tests).
    pub(crate) fn finish(&mut self, manager: &mut Manager, now: Timestamp) -> Result<()> {
        if self.job.is_some() {
            self.collect(manager, now.as_f64())?;
        }
        if self.check_job.is_some() {
            let kept = self.collect_check(manager, now.as_f64());
            self.keep_going(kept);
        }
        Ok(())
    }

    /// The `review_front` object of the health record.
    pub(crate) fn health(&self, manager: &Manager, now: Timestamp) -> serde_json::Value {
        let t = now.as_f64();
        let state = self.state_now(t);
        let whole = |t: f64| t.max(0.0).floor() as u64;
        let since = self.state_seen.filter(|(s, _)| *s == state).map(|(_, at)| whole(at));
        let mut today = front_store::counts_object(&BTreeMap::new());
        if let Some(map) = today.as_object_mut() {
            map.insert("median_seconds".into(), serde_json::Value::Null);
        }
        // Read whatever the store holds, in fault too (a line 1 that stopped keeps its day).
        let conn = manager.queue.0.db();
        let day = front_store::day_of(t);
        if let (Ok(counts), Ok(median)) = (front_store::day_counts(conn, day), front_store::median_seconds(conn, day)) {
            today = front_store::counts_object(&counts);
            if let Some(map) = today.as_object_mut() {
                map.insert("median_seconds".into(), serde_json::json!(median));
            }
        }
        // No thresholds are in force when their file could not be used.
        let thresholds = (!matches!(self.fault, Some("thresholds_missing" | "thresholds_invalid"))).then_some(&self.thresholds);
        let mut out = serde_json::json!({
            "mode": MODE_TRIAL,
            "state": state,
            "fault": self.fault,
            "state_since": since,
            "model": self.model_name,
            "thresholds_version": thresholds.map(Thresholds::version),
            "bounds": {
                "expected_at_least": thresholds.map(Thresholds::min_expected_activity),
                "suspicious_below": thresholds.map(Thresholds::max_suspicious),
                "rule": "consistent",
                // Since spud-ai's clearing change (review 2026-11-27, F7): the rule answer's
                // `consistent` probability a clear needs, at least.
                "rule_consistent_at_least": thresholds.map(Thresholds::min_rule_consistent),
                "context_clean_at_least": thresholds.and_then(Thresholds::min_context_clean),
            },
            "budget_per_hour": self.budget_per_hour,
            "today": today,
            "since_start": self.since.json(),
            "last_answer_at": self.last_answer_at.map(whole),
        });
        // With `capture_case_receipts`, or while the receipt tables exist (their staged rows are
        // still written to the archive with the keys removed). Without either, exactly as before.
        let tables = front_store::table_exists(conn, "manager_front_receipt_archive").ok();
        if (self.capture_case_receipts || tables != Some(false))
            && let Some(map) = out.as_object_mut()
        {
            let counts = if tables == Some(true) { receipt::counts(conn).ok() } else { None };
            let deferred = front_store::day_counts(conn, day).ok().map(|c| c.get("unscreened_deferred").copied().unwrap_or(0));
            map.insert("case_receipts".into(), serde_json::json!({
                "capture": self.capture_case_receipts,
                "transport": "pinned_ssh_only",
                "line1_qualification": "pending",
                "attest_serving": self.attest_serving,
                "line2_playbook_escalation": if self.case_playbook { "see_review_case_playbook" } else { "off" },
                "not_screened_min_severity": self.not_screened.map(spud_proto::types::Severity::as_str),
                "keep_hours": self.keep_hours,
                "archive_fault": self.archive_fault,
                "held_forward": counts.map(|c| c.0),
                "held_not_screened": counts.map(|c| c.1),
                "staged": counts.map(|c| c.2),
                "unscreened_deferred_today": deferred,
            }));
        }
        if self.attest_serving
            && let Some(detail) = self.fault_detail
            && let Some(map) = out.as_object_mut()
        {
            map.insert("fault_detail".into(), detail.into());
        }
        // Only with `[review.front.canary]`: the daily check cases, kept apart from every count above.
        if let (Some(checks), Some(map)) = (self.checks_health(manager, t), out.as_object_mut()) {
            map.insert("check_cases".into(), checks);
        }
        // Only with `[ai_layers] enable_hybrid_line1_guard`.
        if let (Some(guard), Some(map)) = (&self.guard, out.as_object_mut()) {
            map.insert("line1_guard".into(), guard.health());
        }
        out
    }
}

/// `spudd receipt-drain`: the receipt-aware drain of a stopped manager's state directory, for a
/// full legacy restore ([`receipt::drain`]; docs/OPERATIONS.md, "Case receipts: rollback").
/// Refused while another process holds the queue (`state_in_use`).
pub fn drain_receipts(state: &std::path::Path, drop_triggers: bool, now: f64) -> Result<serde_json::Value> {
    crate::agent_decide::check_state_path(state)?;
    let opts = spud_store::OpenOptions {
        journal_mode: spud_store::JournalMode::Preserve,
        busy_timeout: std::time::Duration::ZERO,
        create: spud_store::Create::Never,
        ..spud_store::OpenOptions::python_shared()
    };
    let mut db = spud_store::open_rw(&spud_store::DbPath::new(state.join("shadow-queue.sqlite"))?, &opts)?;
    let report = receipt::drain(db.conn_mut(), &state.join(receipt::ARCHIVE_NAME), now, drop_triggers)?;
    db.close()?;
    Ok(report)
}

/// What the case route's health reads of line 1 ([`FrontLine::route_facts`]).
#[derive(Clone, Debug, Default)]
pub(crate) struct RouteFacts {
    /// The receipt tables are in use.
    pub receipts: bool,
    /// Receipts held, `None` when they could not be read (never taken as zero).
    pub forward: Option<i64>,
    pub unscreened: Option<i64>,
    /// Receipts removed and waiting to be written to the archive file (`None`: unknown).
    pub staged: Option<i64>,
    /// 0 without `not_screened_min_severity`.
    pub unscreened_cap: i64,
    /// Cases waiting for line 1 (`None` without its tables).
    pub cases_waiting: Option<i64>,
    /// Hours line 1 has not been asked while cases wait (`None` when none wait).
    pub asked_zero_hours: Option<f64>,
    pub archive_fault: Option<&'static str>,
}

/// Not-screened projections built for one drop, before its write transaction
/// ([`FrontLine::gather_unscreened`]).
#[derive(Default)]
struct Gathered {
    /// Case id: (offered, drop reason, projection).
    kept: BTreeMap<String, (f64, &'static str, serde_json::Value)>,
    /// Cases at or above the setting past [`UNSCREENED_PER_PASS`] (case id: offered, reason):
    /// dropped without a receipt.
    deferred: BTreeMap<String, (f64, &'static str)>,
    /// Cases at or above the setting met while no receipt could be admitted.
    closed: BTreeMap<String, (f64, &'static str)>,
    /// Of those, how many the transaction dropped as gathered (same offer, same reason).
    dropped_deferred: std::cell::Cell<u64>,
    dropped_closed: std::cell::Cell<u64>,
}

impl Gathered {
    fn is_empty(&self) -> bool {
        self.kept.is_empty() && self.deferred.is_empty() && self.closed.is_empty()
    }

    /// Under the lock, for each case the transaction drops: a case noted as deferred or refused
    /// admission counts only when this drop is of that same offer for that same reason.
    fn dropping(&self, case_id: &str, offered: f64, reason: &str) {
        let same = |noted: Option<&(f64, &'static str)>| noted.is_some_and(|(at, why)| *at == offered && *why == reason);
        if same(self.deferred.get(case_id)) {
            self.dropped_deferred.set(self.dropped_deferred.get() + 1);
        } else if same(self.closed.get(case_id)) {
            self.dropped_closed.set(self.dropped_closed.get() + 1);
        }
    }

    /// Count the cases dropped without a receipt, in the drop's transaction: `unscreened_deferred`
    /// in line 1's day counts, closed admission as `front_unscreened_admission` evictions. Only
    /// the drops [`Self::dropping`] saw.
    fn count(&self, tx: &spud_store::rusqlite::Connection, day: i64) -> Result<()> {
        front_store::bump(tx, day, "unscreened_deferred", self.dropped_deferred.get())?;
        if self.dropped_closed.get() > 0 {
            crate::queue_budget::count_evicted(tx, "front_unscreened_admission", self.dropped_closed.get())?;
        }
        Ok(())
    }
}

/// What building a document for a not-screened receipt needs of the manager, taken before the
/// queue's transaction.
struct DropContext {
    names: spud_ai::registry::SiteEnrollment,
    state: PathBuf,
    closing: crate::closing::Slot,
}

impl DropContext {
    fn of(manager: &Manager) -> Self {
        Self { names: manager.names.clone(), state: manager.state_dir().to_owned(), closing: manager.closing_slot().clone() }
    }
}

fn screen_call(
    mut gate: Gate,
    doc: &spud_ai::evidence_v2::EvidenceV2,
    thresholds: &Thresholds,
    attested: bool,
    deadline_ms: u64,
) -> Outcome {
    let began = std::time::Instant::now();
    let answer = if attested {
        gate.decide_front_attested(doc).map(|(answer, claim)| (answer, Some(claim)))
    } else {
        gate.decide_front_line(doc).map(|answer| (answer, None))
    };
    let outcome = answer.and_then(|(answer, claim)| {
        spud_ai::front_line::clear_case(doc, &answer, thresholds).map(|c| (answer, c, claim))
    });
    let millis = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
    let outcome = if attested && millis >= deadline_ms {
        Err(spud_ai::error::AiError::rejected("inference_deadline"))
    } else {
        outcome
    };
    (gate, outcome, millis)
}

/// The refused code for a failed call: the gate's name for its refusal, or `answer_invalid`
/// for an answer refused on our side. A transport failure that took the whole time limit is a
/// deadline.
fn refused_code(code: &str, took_all: bool) -> &'static str {
    match code {
        "front_line_context_budget" | "inference_context_budget" => "context_budget",
        "front_screen_identity_unavailable" => "loaded_identity_unavailable",
        "front_screen_evidence_helper_unavailable" => "evidence_helper_unavailable",
        "front_line_request_schema" => "request_schema",
        "front_line_response_invalid" => "decision_response",
        "front_line_deadline" | "inference_deadline" => "inference_deadline",
        "inference_transport_failed" if took_all => "inference_deadline",
        "front_line_admission_limit" => "admission_limit",
        "front_line_busy" | "inference_busy" => "busy",
        "front_line_rate_limited" | "inference_rate_limited" => "rate_limited",
        "front_screen_provenance_mismatch" | "front_line_answer_invalid" | "front_line_unavailable" | "inference_response_budget" | "invalid_evidence_item" => {
            "answer_invalid"
        }
        _ => "backend_unavailable",
    }
}

/// The not-asked code for a document whose state the library refused: its own
/// `state_over_limit` (never cut), or `evidence_refused` for anything else.
fn state_refusal(code: &str) -> &'static str {
    if code == spud_ai::front_line::STATE_OVER_LIMIT { spud_ai::front_line::STATE_OVER_LIMIT } else { front_store::EVIDENCE_REFUSED }
}

/// The thresholds in force: the file's when named (a fault code when it is missing, cannot be
/// read or is not valid), else the library's start thresholds.
fn read_thresholds(section: &FrontSection) -> std::result::Result<Thresholds, &'static str> {
    let Some(path) = &section.thresholds_file else { return Ok(Thresholds::default()) };
    // Read as the models file is: owned by root or this account, writable by no one else.
    let bytes = match spud_store::fs::read_trusted_config(path, spud_ai::front_line::MAX_THRESHOLDS_BYTES as u64) {
        Ok((bytes, _)) => bytes,
        Err(spud_store::StoreError::Missing) => return Err("thresholds_missing"),
        Err(_) => return Err("thresholds_invalid"),
    };
    Thresholds::from_json(&bytes).map_err(|_| "thresholds_invalid")
}

/// The one `screen` profile of a models file.
pub(crate) fn screen_profile(config: &spud_ai::profiles::Config) -> Result<spud_ai::profiles::Profile> {
    use spud_ai::profiles::{PromptFormat, Role};
    let ids = config.fallback.get(&Role::Screen).map(Vec::as_slice).unwrap_or_default();
    let [one] = ids else { return Err(Error::new("front_line_needs_one_screen_profile")) };
    let profile = config.profile(one).ok_or(Error::new("front_line_needs_one_screen_profile"))?;
    if !profile.roles.contains(&Role::Screen) || profile.prompt_format != PromptFormat::GateDecision {
        return Err(Error::new("invalid_model_prompt_format"));
    }
    profile.validate()?;
    Ok(profile.clone())
}

/// The gate for the configured screen profile and its pinned transport files.
/// On failure, also return the profile name when known.
fn client(
    config: &crate::live_review::ReviewConfig,
    selection: &Selection,
) -> std::result::Result<(Gate, GateFiles), (Option<String>, Error)> {
    let models = model_control::models_with(config, spud_ai::profiles::Role::Screen, selection).map_err(|e| (None, e))?;
    let profile = screen_profile(&models).map_err(|e| (None, e))?;
    let name = profile.id.clone();
    let fail = |e: Error| (Some(name.clone()), e);
    let path = config.ssh_gate.as_deref().ok_or_else(|| fail(Error::new("front_line_needs_ssh_gate")))?;
    let connection = spud_ai::inference::ssh_process::GateConnection::load(path).map_err(|e| fail(e.into()))?;
    let files = GateFiles::of(&connection);
    let transport = spud_ai::inference::ssh_process::ProcessSsh::new(connection, &profile).map_err(|e| fail(e.into()))?;
    let gate = spud_ai::inference::ssh::ProfileGate::new(Dyn(Box::new(transport)), profile).map_err(|e| fail(e.into()))?;
    Ok((gate, files))
}

/// The transport of a model named by its address, as the gate's `screen` profile.
fn custom_gate(custom: &spud_console::model_control::CustomModel, choice: Choice<'_>) -> Result<Gate> {
    let mut profile = screen_profile(&spud_ai::profiles::Config::parse(spud_ai::profiles::DEFAULTS)?)?;
    profile.id = "custom-front".to_owned();
    profile.revision = None;
    let target = choice.target(spud_console::model_control::Slot::Front, custom)?;
    let http = spud_ai::inference::http::BlockingHttp::from_custom(target, &profile.id, profile.timeout_seconds)?;
    let chat = spud_ai::inference::http::custom::FrontChat::new(http, &profile.id);
    Ok(spud_ai::inference::ssh::ProfileGate::new(Dyn(Box::new(chat)), profile)?)
}

/// The transport of a model reached through a signed-in OAuth provider, as the gate's `screen`
/// profile. Trial / advice only (`mode = "trial"`).
fn oauth_gate(oauth: &spud_console::model_control::OAuthModel, choice: Choice<'_>) -> Result<Gate> {
    let mut profile = screen_profile(&spud_ai::profiles::Config::parse(spud_ai::profiles::DEFAULTS)?)?;
    profile.id = "oauth-front".to_owned();
    profile.revision = None;
    let (target, roots) = choice.oauth_target(oauth)?;
    let http = spud_ai::inference::http::BlockingHttp::from_oauth(target, roots, &profile.id, profile.timeout_seconds)?;
    let chat = spud_ai::inference::http::custom::FrontChat::new(http, &profile.id);
    Ok(spud_ai::inference::ssh::ProfileGate::new(Dyn(Box::new(chat)), profile)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_front_section_is_checked() {
        let parse = |text: &str| toml::from_str::<FrontSection>(text).map_err(|_| "parse".to_owned()).and_then(|s| s.validate().map(|()| s));
        // A site file that says nothing gets the careful values: quiet only, 20 calls an hour.
        let on = parse("mode = \"trial\"").unwrap();
        assert!(!on.attest_serving);
        assert!(parse("mode='trial'\nattest_serving=true").is_err());
        assert!(parse("mode='trial'\ncapture_case_receipts=true\nattest_serving=true").unwrap().attest_serving);
        assert_eq!((on.max_per_hour, on.thresholds_file.as_deref(), on.quiet_only), (20, None, true));
        assert!(!parse("mode = \"trial\"\nquiet_only = false").unwrap().quiet_only);
        assert_eq!(parse("mode = \"trial\"\nmax_per_hour = 600\nquiet_only = false").unwrap().max_per_hour, 600);
        assert_eq!(parse("mode = \"clear\"").unwrap_err(), "review.front.mode: clear_needs_a_line_1_receipt_and_is_not_built");
        for bad in ["", "mode = \"other\"", "mode = \"trial\"\nmax_per_hour = 0", "mode = \"trial\"\nmax_per_hour = 3601",
            "mode = \"trial\"\nthresholds_file = \"relative.json\"", "mode = \"trial\"\nunknown = 1"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(parse("mode = \"trial\"\nmax_per_hour = 3600\nthresholds_file = \"/etc/example/line1.json\"").is_ok());
    }

    #[test]
    fn refusals_map_to_the_gate_s_names() {
        for (code, gate) in [
            ("front_line_context_budget", "context_budget"),
            ("front_line_request_schema", "request_schema"),
            ("front_line_response_invalid", "decision_response"),
            ("front_line_backend_unavailable", "backend_unavailable"),
            ("front_line_deadline", "inference_deadline"),
            ("front_line_admission_limit", "admission_limit"),
            ("front_line_busy", "busy"),
            ("front_line_rate_limited", "rate_limited"),
            ("front_line_answer_invalid", "answer_invalid"),
            ("front_line_unavailable", "answer_invalid"),
            ("inference_transport_failed", "backend_unavailable"),
        ] {
            assert_eq!(refused_code(code, false), gate, "{code}");
            assert!(front_store::REFUSED.contains(&gate));
        }
        assert_eq!(refused_code("inference_transport_failed", true), "inference_deadline");
    }

    /// L5: a deferred or refused case counts only when the drop under the lock is of the offer
    /// gathered, for the reason gathered: an offer that changed during gathering, or a drop for
    /// another reason (the permit flipped), is not counted; a case dropped twice is not either.
    #[test]
    fn only_the_drops_made_as_gathered_are_counted() {
        let mut g = Gathered::default();
        g.deferred.insert("a".into(), (1.0, "budget"));
        g.deferred.insert("c".into(), (3.0, "budget"));
        g.closed.insert("b".into(), (2.0, "budget"));
        g.closed.insert("d".into(), (4.0, "budget"));
        g.dropping("a", 1.0, "budget"); // as gathered
        g.dropping("c", 3.5, "budget"); // offered again during gathering
        g.dropping("b", 2.0, "permit"); // dropped for another reason
        g.dropping("d", 4.0, "budget"); // as gathered
        g.dropping("e", 5.0, "budget"); // not gathered
        assert_eq!((g.dropped_deferred.get(), g.dropped_closed.get()), (1, 1));
        let db = spud_store::rusqlite::Connection::open_in_memory().unwrap();
        front_store::prepare(&db).unwrap();
        g.count(&db, 7).unwrap();
        let day: i64 = db
            .query_row("SELECT value FROM manager_front_days WHERE day=7 AND name='unscreened_deferred'", [], |r| r.get(0))
            .unwrap();
        assert_eq!((day, crate::queue_budget::evicted(&db).unwrap().get("front_unscreened_admission").copied()), (1, Some(1)));
        assert!(!g.is_empty() && Gathered::default().is_empty());
    }

    #[test]
    fn a_state_over_the_limit_is_its_own_not_asked_code() {
        // The library refuses such a state before any call (`spud_ai::front_line::state`, tested
        // there with a document one character over); real sensor documents stay well under it,
        // because the gatherer cuts every free-text field.
        assert_eq!(state_refusal(spud_ai::front_line::STATE_OVER_LIMIT), "state_over_limit");
        assert!(front_store::NOT_ASKED.contains(&state_refusal(spud_ai::front_line::STATE_OVER_LIMIT)));
        assert_eq!(state_refusal("invalid_evidence_item"), front_store::EVIDENCE_REFUSED);
    }
}
