//! Model review inside a small budget, and only while the shared model host is quiet.
//!
//! **Off unless set.** With no `[review] max_per_hour` in the site file (or 0) there is no
//! reviewer: every case ends unreviewed exactly as before, no table is created and no model is
//! called, even when the command line names a model service. With a budget but no
//! `[review] permit_file`, or no model service on the command line, or a model service that
//! cannot be loaded, the reviewer refuses to work and says why in health (`review.fault`): a
//! budget without a permit is a configuration fault on a shared host, not a licence to call.
//! Reading alerts goes on either way.
//!
//! **When a call starts.** At most one call at a time, each with the model service's own time
//! limit (at most the site's `[review] call_seconds`, 30 when absent,
//! `spud_ai::inference::router::HttpReview::single_with_gate_within`). A call starts only when
//! all of these hold, checked in upkeep just before it starts:
//! - no call is running and the host is not under pressure;
//! - the reviewer is not standing back (after [`FAILURES_BEFORE_STANDING_BACK`] failures in a
//!   row it stands back for [`STAND_BACK_SECONDS`]);
//! - fewer than `max_per_hour` calls started in the last hour (counted from
//!   `live_review_calls`, so a restart grants no fresh budget; a call that fails or times out
//!   keeps its place);
//! - the permit ([`crate::model_permit`]) is read fresh and grants it;
//! - the spacing after the previous call has passed;
//! - there is a case to ask about ([`crate::review_store::candidates`]).
//!
//! Every pass that starts no call counts one skip by its reason.
//!
//! **Evidence first.** The request is built and checked in the transaction that would start the
//! call, before the call's place in the budget and the case's review row are written. A case
//! whose evidence is refused (`evidence_refused:<code>`, the projector's or the evidence
//! check's code) or whose request does not fit the model's budget by the crate's own estimate
//! (`evidence_over_budget`) is not asked: it ends as a case ends without a model, with that
//! reason, takes no place in the budget, is no invalid answer and no failure in a row, and the
//! next case in line is tried in the same pass. The request that was checked is the one sent.
//!
//! **Reading never waits.** The call runs on a thread of its own; upkeep only starts it and
//! later collects its answer. While no call is possible every case ends at once, as without a
//! model. While one is possible, at most [`HOLD_MAX`] cases (no more than the budget left this
//! hour) are kept waiting in the hot queue, the ones that would be asked about first; every
//! other case ends as before. A kept case ends unreviewed after `--review-max-wait-seconds`.
//!
//! The call's place in the budget is checked again, and written, in the transaction that starts
//! it: `spudd qualify-model` ([`crate::qualify`]) counts and writes the same rows, so the two
//! together never exceed the budget and never overlap.
//!
//! **Which verdict contract.** `[review] verdict_version` (absent: 1). Version 1 is exactly the
//! request of the build before, byte for byte. With 2 the reviewer asks for version 2
//! (`spud_ai::verdict_v2`), with review evidence that says what the site says about the machine
//! ([`MachineFacts`]). A service that does not know version 2 refuses it
//! (`inference_contract_unsupported`): the call is counted as `contract_unsupported` and keeps
//! its place in the budget; after [`UNSUPPORTED_BEFORE_FALLBACK`] such refusals in a row the
//! reviewer asks in version 1 for the rest of the UTC day, and says so in health and in the
//! brief. A case is asked at most once, in one version: never again in the other.
//!
//! **What a verdict feeds.** A case from the queue ends with the verdict: the closing decision
//! (`crate::closing::finish`, with the derived "disagreed with the rule" fact of
//! [`crate::closing::verdict_from_result_read`]) and the action step's review at its end. A would-be
//! case is decided again with it ([`crate::closing::decide_reviewed`]). Every outcome is kept in
//! `manager_reviews` (disposition and confidence band only, no text from the model; for a
//! version 2 verdict also its two answers as codes) for the decision export and the daily brief.
//! A verdict never acts and never closes a case: every closing and action class stays in shadow.
//!
//! **The two version 2 answers are recorded only.** Neither changes a decision: "disagreed with
//! the rule" is derived from the citations as before, and a proposal is not given to the action
//! step. Each reading has its own setting for later (`[review] use_rule_assessment`,
//! `[review] use_proposals`); this build refuses both as `true`
//! (`not_available_in_this_build`). Line 3 (`[review.action]`) does not read a proposal either
//! unless the owner sets `[review.action] use_line2_proposals = true` (off by default; review
//! 2026-11-27, decisions F3): only then does a proposal start a line-3 round or count in its
//! agreement.
//!
//! **Advice mode** (`[review] mode = "advice"`; absent or `"qualified"`: everything above,
//! exactly as before). A model that has **not** passed the qualification is asked, and its
//! answers are recorded and shown as advice with no power at all; the qualification stays the
//! only door to any power.
//! - The models file's one `investigate` profile is loaded without the receipt check
//!   ([`Reviewer::advice_client`]). A profile that has a receipt of its own is refused at start
//!   ([`ADVICE_PROFILE_QUALIFIED`], a fault in health and a plain line in the log): a
//!   qualified profile belongs in `"qualified"`. A shipped profile without a receipt is not
//!   qualified, and is accepted. Health says `mode = "advice"` and
//!   `qualified = false`.
//! - **Nothing it says reaches the closing or the action step.** No case is kept waiting for
//!   it: every case ends exactly as with no reviewer ([`Manager::finish_unreviewed`], in the same
//!   pass, with the same result), so the closing step decides it with no verdict, the action step
//!   is told nothing, "unreviewed after a day" waits as without a model, and no would-be case is
//!   decided again. The closing step keeps each ended case for advice
//!   ([`review_store::put_advice`], after its decision, in a savepoint of its own), and the call
//!   is about that kept copy. Its answer goes to `manager_reviews` marked `advice = 1`, the
//!   document as sent to `manager_review_sent`, and nowhere else: the decision export and the
//!   evidence's "the model's answers on this kind" leave advice rows out.
//! - Every guard above holds unchanged: the hour's budget (shared with `spudd qualify-model`),
//!   the quiet-host permit, the spacing, the call limit, one call at a time and never beside
//!   line 1's, standing back after failures, the gate's pinned files. The one exception is
//!   `[review] quiet_only = false` (accepted in advice mode only), for a line 2 on a model server
//!   of its own: the permit is then neither needed nor consulted (health: `quiet_only = false`,
//!   `permit.state = "not_used"`); every other guard stays.
//! - **Behind line 1** (`[review.front]` set): line 2's cases are the ones line 1 passed on, a
//!   check sample of line 1's would-clears (one in [`CHECK_ONE_IN`], at most a tenth of the hour's
//!   budget, rounded up), and the cases line 1 gave no answer for (none within
//!   [`FRONT_WAIT_SECONDS`], line 1 in fault or standing back, or not asked for its own reasons),
//!   each counted once under `from_front` ([`review_store::classify`]). Without `[review.front]`
//!   every kept case is a candidate. Either way in line 2's order: agent cases first, highest
//!   level, newest. The qualified mode asks before a case ends, line 1 after, so it is not
//!   behind line 1: its candidates stay exactly as before.
use crate::{
    Error, Result,
    console_changes::model_control::{self, Choice},
    model_permit::{Look, PermitSettings},
    object,
    review_store::{self, Candidate, Source},
    runtime::Manager,
};
use serde::Deserialize;
use spud_ai::{
    evidence_v2::EvidenceVersion,
    inference::transport::InferenceTransport,
    profiles::{Qualifications, Registry, Role},
};
use spud_console::model_control::Selection;
use spud_proto::{Map, Value, types::ContractVersion, types::Timestamp};
use spud_store::rusqlite::{OptionalExtension, params};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

mod checks;
mod playbook;

/// Highest `[review] max_per_hour`, and the highest the console may set (owner, Wave 34B: the
/// hourly number is a guardrail against runaway bills or an overloaded GPU, not a ceiling the
/// site file fixes). Matches [`crate::live_front::MAX_PER_HOUR`].
pub const MAX_PER_HOUR: u32 = 3_600;
/// Cases kept waiting for a call at most.
pub const HOLD_MAX: u32 = 16;
/// Failures in a row before the reviewer stands back.
pub const FAILURES_BEFORE_STANDING_BACK: u32 = 5;
/// How long it stands back.
pub const STAND_BACK_SECONDS: f64 = 900.0;
const FINISH_PER_UPKEEP: u32 = 500;
/// Version 2 requests refused as unknown in a row before the reviewer asks in version 1 for the
/// rest of the day.
pub const UNSUPPORTED_BEFORE_FALLBACK: u32 = 3;
/// Reasons a pass started no call, in a fixed order (with every permit refusal).
pub const SKIPS: [&str; 6] = ["host_pressure", "standing_back", "budget_used", "spacing", "nothing_to_review", "call_running"];
/// Advice mode behind line 1: one in this many of line 1's would-clear cases is asked of line 2
/// as the check sample.
pub const CHECK_ONE_IN: u64 = 10;
/// Advice mode behind line 1: how long a case waits for line 1's answer before line 2 takes it
/// anyway (`front_not_answered`), seconds.
pub const FRONT_WAIT_SECONDS: f64 = 600.0;

/// `[review]` of the site file: the manager's share of the shared model host.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewSection {
    /// Ask the pinned second model for a separate local case-review-v1 observation.
    #[serde(default)]
    pub case_playbook: bool,
    /// Calls in any hour (sliding). Absent or 0: no review at all. Otherwise 1 to [`MAX_PER_HOUR`].
    #[serde(default)]
    pub max_per_hour: u32,
    /// The permit file ([`crate::model_permit`]). Required with a budget.
    #[serde(default)]
    pub permit_file: Option<PathBuf>,
    /// Oldest permit accepted, seconds (30 to 900).
    #[serde(default = "default_max_age")]
    pub permit_max_age_seconds: u64,
    /// How long the host must have been quiet, seconds (0 to 3600).
    #[serde(default = "default_quiet")]
    pub quiet_seconds: u64,
    /// The verdict contract version asked: 1 (absent; exactly the request before) or 2.
    #[serde(default = "default_version")]
    pub verdict_version: u8,
    /// The evidence version shown: 1 (absent; exactly the evidence before) or 2 (the document
    /// of `spud_ai::evidence_v2`, real facts for the cases of our own sensors). Version 2
    /// needs `verdict_version = 2`.
    #[serde(default = "default_version")]
    pub evidence_version: u8,
    /// The second line's instruction version (2026-11-29, request change): 1 (absent; exactly the
    /// request before, byte for byte) or 2 (`spud_ai::evidence_v2::InstructionVersion::V2`, the
    /// text measured as `r1s`). Version 2 needs `evidence_version = 2`. It selects the text of the
    /// second line's review request and of its daily check cases; line 1 and line 3 are not
    /// touched. An older manager refuses the key (this one refuses unknown keys).
    #[serde(default = "default_version")]
    pub instruction_version: u8,
    /// Let a version 2 rule assessment feed "disagreed with the rule". Refused as `true` by
    /// this build: the answer is recorded only.
    #[serde(default)]
    pub use_rule_assessment: bool,
    /// Give a version 2 proposal to the action step. Refused as `true` by this build: the
    /// answer is recorded only.
    #[serde(default)]
    pub use_proposals: bool,
    /// The longest one model call may take, in seconds: a profile is used for review only when
    /// its `timeout_seconds` is at most this. Absent: 30
    /// (`spud_ai::inference::router::SINGLE_CALL_SECONDS`). Allowed 5 to 300
    /// (`spud_ai::inference::router::MAX_CALL_SECONDS`, where the bounds sized from it still
    /// hold). The spacing a call reserves before the next follows it too.
    #[serde(default = "default_call_seconds")]
    pub call_seconds: u64,
    /// `[review.front]`: line 1, the front line ([`crate::live_front`]). Absent: no line 1, and
    /// everything here works exactly as before. An older manager refuses the table (this one
    /// refuses unknown keys).
    #[serde(default)]
    pub front: Option<crate::live_front::FrontSection>,
    /// `"qualified"` (absent: exactly the reviewer before) or `"advice"`: a model that has not
    /// passed the qualification is asked and its answers are recorded as advice with no power
    /// at all (see the module text).
    #[serde(default)]
    pub mode: ReviewMode,
    /// `[review.action]`: line 3, the big model ([`crate::live_action`]). Absent: no line 3, no
    /// agreement of two models is possible, and everything here works exactly as before. An
    /// older manager refuses the table.
    #[serde(default)]
    pub action: Option<crate::live_action::ActionSection>,
    /// Obey the quiet-host permit (`permit_file`) for line 2's calls. Absent: true, exactly the
    /// reviewer before (a budget needs a permit file, and the permit is obeyed). `false` is
    /// accepted only with `mode = "advice"`, for a powerless line on a model server of its own:
    /// no permit file is needed, a named one is not consulted for line 2's calls, and every other
    /// limit stays as it is. A line with power keeps the quiet-host rule.
    #[serde(default = "default_quiet_only")]
    pub quiet_only: bool,
    /// `[review.canary]`: the second line's daily check cases ([`crate::model_checks`]). Absent:
    /// none, and everything here works exactly as before. Needs a budget, a permit file and
    /// evidence version 2. An older manager refuses the table.
    #[serde(default)]
    pub canary: Option<crate::model_checks::CheckSection>,
}

/// `[review] mode`: what line 2's answers are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewMode {
    /// Only a profile that passed the qualification is asked, and its verdict reaches the
    /// closing and action steps (in shadow). The mode before this key existed.
    #[default]
    Qualified,
    /// A profile without a receipt is asked; its answers are recorded and shown as advice and
    /// reach nothing that decides. A profile that has a receipt is refused in this mode.
    Advice,
}

impl ReviewMode {
    /// The word health and the settings page use.
    pub fn code(self) -> &'static str {
        match self {
            Self::Qualified => "qualified",
            Self::Advice => "advice",
        }
    }
}
fn default_quiet_only() -> bool {
    true
}
fn default_call_seconds() -> u64 {
    spud_ai::inference::router::SINGLE_CALL_SECONDS
}
fn default_version() -> u8 {
    1
}
fn default_max_age() -> u64 {
    crate::model_permit::DEFAULT_MAX_AGE_SECONDS
}
fn default_quiet() -> u64 {
    crate::model_permit::DEFAULT_QUIET_SECONDS
}
impl Default for ReviewSection {
    fn default() -> Self {
        Self {
            case_playbook: false,
            max_per_hour: 0,
            permit_file: None,
            permit_max_age_seconds: default_max_age(),
            quiet_seconds: default_quiet(),
            verdict_version: default_version(),
            evidence_version: default_version(),
            instruction_version: default_version(),
            use_rule_assessment: false,
            use_proposals: false,
            call_seconds: default_call_seconds(),
            front: None,
            mode: ReviewMode::Qualified,
            action: None,
            quiet_only: default_quiet_only(),
            canary: None,
        }
    }
}
impl ReviewSection {
    /// Check the bounds. A budget without a permit file is accepted here and refused by the
    /// reviewer (so the manager still starts and reads alerts).
    pub fn validate(&self) -> std::result::Result<(), String> {
        use crate::model_permit::{MAX_MAX_AGE_SECONDS, MAX_QUIET_SECONDS, MIN_MAX_AGE_SECONDS};
        if self.case_playbook && (self.mode != ReviewMode::Advice || !self.front.as_ref().is_some_and(|f| f.capture_case_receipts)) {
            return Err("review.case_playbook needs advice mode and front.capture_case_receipts".into());
        }
        if self.max_per_hour > MAX_PER_HOUR {
            return Err("review.max_per_hour: out_of_range".into());
        }
        if !(MIN_MAX_AGE_SECONDS..=MAX_MAX_AGE_SECONDS).contains(&self.permit_max_age_seconds) {
            return Err("review.permit_max_age_seconds: out_of_range".into());
        }
        if self.quiet_seconds > MAX_QUIET_SECONDS {
            return Err("review.quiet_seconds: out_of_range".into());
        }
        if let Some(path) = &self.permit_file
            && (!path.is_absolute() || path.to_str().is_none_or(|t| t.len() > 512 || t.chars().any(char::is_control)))
        {
            return Err("review.permit_file: not_absolute".into());
        }
        if !(1..=2).contains(&self.verdict_version) {
            return Err("review.verdict_version: out_of_range".into());
        }
        if !(1..=2).contains(&self.evidence_version) {
            return Err("review.evidence_version: out_of_range".into());
        }
        // Evidence version 2 is asked in verdict version 2 only: no other pair is ever sent.
        if self.evidence_version == 2 && self.verdict_version != 2 {
            return Err("review.evidence_version: needs_verdict_version_2".into());
        }
        if !(1..=2).contains(&self.instruction_version) {
            return Err("review.instruction_version: out_of_range".into());
        }
        // Version 2 is an instruction of the evidence version 2 review only.
        if self.instruction_version == 2 && self.evidence_version != 2 {
            return Err("review.instruction_version: needs_evidence_version_2".into());
        }
        if self.use_rule_assessment {
            return Err("review.use_rule_assessment: not_available_in_this_build".into());
        }
        if self.use_proposals {
            return Err("review.use_proposals: not_available_in_this_build".into());
        }
        if !spud_ai::inference::router::call_seconds_allowed(self.call_seconds) {
            return Err("review.call_seconds: out_of_range".into());
        }
        // Only a powerless advice line may skip the quiet-host permit.
        if !self.quiet_only && self.mode != ReviewMode::Advice {
            return Err("review.quiet_only: only_in_advice".into());
        }
        if let Some(front) = &self.front {
            front.validate()?;
        }
        if let Some(action) = &self.action {
            action.validate()?;
        }
        // The daily check cases ask only while the permit grants it, whatever `quiet_only` says,
        // and the second line's are shown as a real case is (evidence version 2).
        if let Some(canary) = &self.canary {
            canary.validate("review.canary")?;
            if self.max_per_hour == 0 {
                return Err("review.canary: needs_max_per_hour".into());
            }
            if self.permit_file.is_none() {
                return Err("review.canary: needs_permit_file".into());
            }
            if self.evidence_version != 2 {
                return Err("review.canary: needs_evidence_version_2".into());
            }
        }
        if self.front.as_ref().is_some_and(|f| f.canary.is_some()) && self.permit_file.is_none() {
            return Err("review.front.canary: needs_permit_file".into());
        }
        Ok(())
    }
    /// The verdict contract version asked.
    pub fn contract_version(&self) -> ContractVersion {
        if self.verdict_version == 2 { ContractVersion::V2 } else { ContractVersion::V1 }
    }
    /// The evidence version shown.
    pub fn evidence_version(&self) -> EvidenceVersion {
        if self.evidence_version == 2 { EvidenceVersion::V2 } else { EvidenceVersion::V1 }
    }
    /// The second line's instruction version (`instruction_version`): version 1 unless the site
    /// names 2.
    pub fn instruction_version(&self) -> spud_ai::evidence_v2::InstructionVersion {
        spud_ai::evidence_v2::InstructionVersion::from_number(i64::from(self.instruction_version))
            .unwrap_or(spud_ai::evidence_v2::InstructionVersion::DEFAULT)
    }
    /// The permit settings, when a permit file is named.
    pub fn permit(&self) -> Option<PermitSettings> {
        self.permit_file.as_ref().map(|path| PermitSettings {
            path: path.clone(),
            max_age_seconds: self.permit_max_age_seconds,
            quiet_seconds: self.quiet_seconds,
        })
    }
}

/// The model service, from the command line (`--models`, `--ssh-gate`, `--qualifications`,
/// `--fixture-set`), and the pacing of calls.
#[derive(Clone, Debug)]
pub struct ReviewConfig {
    pub models: PathBuf,
    pub ssh_gate: Option<PathBuf>,
    pub qualifications: Option<PathBuf>,
    pub fixture_set: String,
    pub budget: Budget,
}
/// Pacing. `max_per_hour` comes from the site file's `[review]`.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub spacing_seconds: u32,
    pub max_per_hour: u32,
    pub max_wait_seconds: u32,
}
impl Default for Budget {
    fn default() -> Self {
        Self { spacing_seconds: 30, max_per_hour: 20, max_wait_seconds: 900 }
    }
}
impl Budget {
    pub fn validate(self) -> Result<Self> {
        if self.spacing_seconds == 0
            || self.max_per_hour == 0
            || self.max_per_hour > MAX_PER_HOUR
            || self.max_wait_seconds == 0
            || self.max_wait_seconds > 86400
        {
            return Err(Error::new("live_review_budget"));
        }
        Ok(self)
    }

    /// The spacing a call reserves before the next: `spacing_seconds`, shortened when the hourly
    /// number asks for more calls than that spacing lets through (`3600 / max_per_hour`, at
    /// least 1). At 120 an hour and below with the default 30 seconds nothing changes; 600 an
    /// hour paces at 6 seconds and 3,600 at 1.
    pub(crate) fn effective_spacing_seconds(self) -> u32 {
        (3600 / self.max_per_hour.max(1)).clamp(1, self.spacing_seconds.max(1))
    }
}
/// What the review evidence of a version 2 request says about the machine of a case, from the
/// site: `protected` from the device table (`[feeds.agents.devices]`, `protected`), and
/// "eligible for containment" when `[actions.eligible]` lets restricting or isolating a guest
/// name it and it is not protected. A machine the site does not name, or a case whose machine
/// is not known (not from agent records and not an enrolled host), stays protected and not
/// eligible.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct MachineFacts {
    protected: BTreeMap<String, bool>,
    containment: std::collections::BTreeSet<String>,
    /// The site's name and role of each machine it names, by agent id (evidence version 2).
    named: BTreeMap<String, (String, Option<String>)>,
    /// The site's own networks (`[actions] own_networks`), when given.
    own_networks: Option<Vec<(std::net::Ipv4Addr, u8)>>,
    /// The site's routine bindings and collector, for evidence version 2's "why not"
    /// (`baseline_context.near_binding`).
    routine: spud_ingest::routine::RoutineSite,
    collector: String,
    /// The site has the flow collector's input (`[feeds.flow]`), for `network_context`.
    flow: bool,
    pub(crate) box_context: bool,
    /// The site's own address of each machine that has one (`[feeds.agents.devices] address`), by
    /// agent id, for `network_context`.
    addresses: BTreeMap<String, std::net::IpAddr>,
    /// The DNS server's summary snapshot (`[feeds.dns]`), for `dns_context`; `None` without it.
    dns: Option<std::sync::Arc<crate::dns_context::DnsSource>>,
    /// The detection the owner turned on (`[detection]`), for `rules_context.signals`.
    detection: crate::opt_in::DetectionSection,
    /// What the site says no action may touch (`[actions]`), for the scenario playbooks.
    actions: crate::actions::ActionSite,
    /// The offline IP knowledge (`[geoip]`, built-in tables without it), for the defender
    /// lines' network peers (Wave 39D).
    geoip: std::sync::Arc<crate::site::GeoIp>,
    /// Optional `spud-flowd` conversation summary path (`[feeds.flow_summary]`).
    flow_summary: Option<PathBuf>,
    /// Optional delay (seconds) before Line 2 reviews medium/low gateway or flow alerts so
    /// `spud-flowd` can flush its covering slot first.
    gateway_settle_seconds: u32,
}

impl MachineFacts {
    pub(crate) fn from_site(site: &crate::site::SiteConfig) -> Self {
        use spud_response::auto::ActionClass;
        let protected = site
            .feeds()
            .agents
            .as_ref()
            .map(|a| a.devices.values().map(|d| (d.agent_id.clone(), d.protected)).collect())
            .unwrap_or_default();
        let containment = [ActionClass::RestrictGuest, ActionClass::IsolateGuest]
            .into_iter()
            .filter_map(|c| site.actions().eligible_ids(c))
            .flatten()
            .cloned()
            .collect();
        let named = site
            .feeds()
            .agents
            .as_ref()
            .map(|a| a.devices.values().map(|d| (d.agent_id.clone(), (d.name.clone(), d.role.clone()))).collect())
            .unwrap_or_default();
        let addresses = site
            .feeds()
            .agents
            .as_ref()
            .map(|a| {
                a.devices
                    .values()
                    .filter_map(|d| Some((d.agent_id.clone(), d.address.as_deref()?.parse::<std::net::IpAddr>().ok()?)))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            protected,
            containment,
            named,
            own_networks: site.actions().own_networks(),
            routine: site.routine().clone(),
            collector: site.collector_id().to_owned(),
            flow: site.feeds().flow.is_some(),
            box_context: site.feeds().agents.as_ref().and_then(|input| input.auto_pull.as_ref()).is_some_and(|cfg| cfg.enabled),
            addresses,
            dns: site.feeds().dns.as_ref().map(|input| std::sync::Arc::new(crate::dns_context::DnsSource::new(input))),
            detection: site.detection(),
            actions: site.actions().clone(),
            geoip: site.geoip(),
            flow_summary: site.feeds().flow_summary.as_ref().map(|f| f.path.clone()),
            gateway_settle_seconds: site.feeds().flow_summary.as_ref().map_or(0, |f| f.settle_seconds),
        }
    }
    /// Optional `spud-flowd` conversation summary path (`[feeds.flow_summary]`).
    pub(crate) fn flow_summary(&self) -> Option<&Path> {
        self.flow_summary.as_deref()
    }
    /// Settle delay (seconds) before Line 2 reviews medium/low gateway or flow alerts.
    pub(crate) fn gateway_settle_seconds(&self) -> u32 {
        self.gateway_settle_seconds
    }
    /// The offline IP knowledge (Wave 39D).
    pub(crate) fn geoip(&self) -> &crate::site::GeoIp {
        &self.geoip
    }
    /// The detection the owner turned on.
    pub(crate) fn detection(&self) -> crate::opt_in::DetectionSection {
        self.detection
    }
    /// These facts with the DNS summary input `input` (tests).
    #[cfg(test)]
    pub(crate) fn with_dns(mut self, input: &crate::dns_context::DnsInput) -> Self {
        self.dns = Some(std::sync::Arc::new(crate::dns_context::DnsSource::new(input)));
        self
    }
    /// The DNS server's summary snapshot, when the site has `[feeds.dns]`.
    pub(crate) fn dns(&self) -> Option<&crate::dns_context::DnsSource> {
        self.dns.as_deref()
    }
    /// These facts with the flow input on, and the site's address of machine `agent` (tests).
    #[cfg(test)]
    pub(crate) fn with_flow(mut self, agent: &str, address: Option<std::net::IpAddr>) -> Self {
        self.flow = true;
        if let Some(address) = address {
            self.addresses.insert(agent.to_owned(), address);
        }
        self
    }
    /// Whether the site has the flow collector's input.
    pub(crate) fn flow_input(&self) -> bool {
        self.flow
    }
    /// The site's own address of the machine with agent id `agent`, when it gives one.
    pub(crate) fn address(&self, agent: &str) -> Option<std::net::IpAddr> {
        self.addresses.get(agent).copied()
    }
    /// The site's routine bindings and the collector they apply to.
    pub(crate) fn routine(&self) -> (&spud_ingest::routine::RoutineSite, &str) {
        (&self.routine, &self.collector)
    }
    /// The site's name and role word for the machine with agent id `agent`, when it names it.
    pub(crate) fn named(&self, agent: &str) -> Option<(&str, Option<&str>)> {
        self.named.get(agent).map(|(name, role)| (name.as_str(), role.as_deref()))
    }
    /// Find a configured monitored host matching `ip` by `[feeds.agents.devices] address`,
    /// returning `(agent_id, optional_display_name)`.
    pub(crate) fn machine_for_address(&self, ip: std::net::IpAddr) -> Option<(&str, Option<&str>)> {
        let agent = self.addresses.iter().find_map(|(id, addr)| (*addr == ip).then_some(id.as_str()))?;
        let name = self.named.get(agent).map(|(name, _)| name.as_str());
        Some((agent, name))
    }
    /// Whether the site configures `own_networks` for inside/outside IP classification.
    pub(crate) fn has_own_networks(&self) -> bool {
        self.own_networks.is_some()
    }
    /// Whether `addr` is outside the site's own networks: `None` when the site lists none, and
    /// for an IPv6 address (the list holds IPv4 networks only).
    pub(crate) fn outside(&self, addr: std::net::IpAddr) -> Option<bool> {
        let nets = self.own_networks.as_ref()?;
        let std::net::IpAddr::V4(v4) = addr else { return None };
        let inside = nets.iter().any(|(net, prefix)| {
            let mask = u32::MAX.checked_shl(32 - u32::from(*prefix).min(32)).unwrap_or(0);
            u32::from(v4) & mask == u32::from(*net) & mask
        });
        Some(!inside)
    }
    /// What the evidence says about the machine of `event`.
    pub(crate) fn of(&self, event: &Map, names: &dyn spud_ai::registry::AssetNames) -> crate::runtime::MachineSays {
        let known = crate::agent_decide::is_agent_case(event) || names.enrolled_name(event).is_some();
        let machine = event
            .get("source_metadata")
            .and_then(|m| m.get("agent_id_claim"))
            .and_then(Value::as_str)
            .filter(|_| known);
        match machine.and_then(|m| self.protected.get(m).map(|p| (m, *p))) {
            Some((m, protected)) => crate::runtime::MachineSays {
                protected,
                containment_eligible: !protected && self.containment.contains(m),
            },
            None => crate::runtime::MachineSays::UNNAMED,
        }
    }
}

/// What the site says about review besides the budget: the version asked, the two readings
/// (always off in this build) and the machine facts.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    asked: ContractVersion,
    /// The evidence version shown (`[review] evidence_version`).
    evidence: EvidenceVersion,
    /// The instruction version of the second line's requests (`[review] instruction_version`).
    instruction: spud_ai::evidence_v2::InstructionVersion,
    use_rule_assessment: bool,
    machines: MachineFacts,
    /// The longest one call may take (`[review] call_seconds`).
    call_seconds: u64,
    /// `[review] mode = "advice"`: answers are advice with no power ([`ReviewMode::Advice`]).
    advice: bool,
    /// The check sample's share of line 1's would-clear cases, as one in this many (advice mode
    /// behind line 1 only).
    check_one_in: u64,
    /// `[review.front]` is set: in advice mode line 2 asks behind line 1.
    behind_front: bool,
    /// `[review.action]` is set with `use_line2_proposals = true`: a verdict of `suspicious` with
    /// a class is offered to line 3 ([`crate::action_store::offer`]), whatever the mode (in advice
    /// mode line 3's answer is then recorded only). Off by default: a proposal is recorded only
    /// (review 2026-11-27, decisions F3).
    offer_line3: bool,
    /// `[review] quiet_only`: line 2's calls obey the quiet-host permit (always, except in
    /// advice mode with `quiet_only = false`).
    quiet_only: bool,
    /// `[ai_layers] enable_scenario_playbooks_shadow`: the scenario playbooks look at each case
    /// line 2 answered about, for the record only ([`crate::opt_in_playbooks`]). Off by default.
    scenario_playbooks: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            asked: ContractVersion::V1,
            evidence: EvidenceVersion::V1,
            instruction: spud_ai::evidence_v2::InstructionVersion::DEFAULT,
            use_rule_assessment: false,
            machines: MachineFacts::default(),
            call_seconds: default_call_seconds(),
            advice: false,
            check_one_in: CHECK_ONE_IN,
            behind_front: false,
            offer_line3: false,
            quiet_only: true,
            scenario_playbooks: false,
        }
    }
}

impl Settings {
    pub(crate) fn from_site(site: &crate::site::SiteConfig) -> Self {
        Self {
            asked: site.review().contract_version(),
            evidence: site.review().evidence_version(),
            instruction: site.review().instruction_version(),
            use_rule_assessment: site.review().use_rule_assessment,
            machines: MachineFacts::from_site(site),
            call_seconds: site.review().call_seconds,
            advice: site.review().mode == ReviewMode::Advice,
            check_one_in: CHECK_ONE_IN,
            behind_front: site.review().front.is_some(),
            offer_line3: site.review().action.as_ref().is_some_and(|a| a.use_line2_proposals),
            quiet_only: site.review().quiet_only,
            scenario_playbooks: site.ai_layers().enable_scenario_playbooks_shadow,
        }
    }

    /// A model chosen from the console that did not pass the check: advice, and no say in what
    /// line 3 is asked.
    fn only_advice(&mut self) {
        self.advice = true;
        self.offer_line3 = false;
        self.use_rule_assessment = false;
    }

    /// Whether the answers are advice only.
    pub(crate) fn advice(&self) -> bool {
        self.advice
    }
}

/// Since-start counts, kept under their old names.
#[derive(Clone, Default, serde::Serialize)]
pub struct Counters {
    pub reviewed: u64,
    pub incomplete: u64,
    pub busy: u64,
    pub rate_limited: u64,
    pub budget_closed: u64,
    /// Cases not asked because their evidence was refused (also counted in `incomplete`).
    pub evidence_refused: u64,
    /// Cases not asked because their request did not fit the model's budget (also counted in
    /// `incomplete`).
    pub evidence_over_budget: u64,
    /// Of `evidence_refused`: cases of a kind evidence version 2 does not show yet.
    pub evidence_kind_not_built: u64,
}

/// Why a case was not asked although a call was possible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NotAsked {
    /// The evidence was refused with this code.
    Refused(&'static str),
    /// The request does not fit the model's budget.
    OverBudget,
}

impl NotAsked {
    /// The case's end reason.
    fn reason(self) -> String {
        match self {
            Self::Refused(code) => format!("evidence_refused:{code}"),
            Self::OverBudget => "evidence_over_budget".to_owned(),
        }
    }
    /// The day count it is kept under (a bounded name).
    fn count_name(self) -> String {
        match self {
            Self::Refused(code) => format!("evidence_refused.{}", review_store::refusal_bucket(code)),
            Self::OverBudget => "evidence_over_budget".to_owned(),
        }
    }
}

/// What starting a call came to.
enum Begun {
    /// The call runs.
    Call,
    /// No call started, for this reason.
    Skip(&'static str),
    /// The case was not asked and ended as without a model (cases ended: 1 for a queue case);
    /// the next case may be tried.
    NotAsked(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// No budget: no reviewer, exactly as before.
    Off,
    /// A budget, but the reviewer cannot work; the reason.
    Fault(&'static str),
    Active,
}

/// The fault of advice mode with a profile that has a receipt.
pub const ADVICE_PROFILE_QUALIFIED: &str = "advice_profile_is_qualified";

/// Advice mode's client: one profile asked once per request, with no receipt check
/// ([`Reviewer::advice_client`]). The answer is read and checked by the request itself
/// (`crate::runtime::ReviewRequest::ask`), as for the qualified client.
struct AdviceModel {
    model: spud_ai::inference::router::OneModel,
    lease: u32,
    adapter: &'static str,
}

impl InferenceTransport for AdviceModel {
    fn exchange(&mut self, _: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        Err(spud_ai::error::AiError::rejected("inference_scope_required"))
    }
    fn review(&mut self, request: &[u8], scope: &spud_ai::verdict::VerdictScope) -> spud_ai::error::AiResult<Vec<u8>> {
        self.model.review(request, scope)
    }
    fn lease_seconds(&self) -> u32 {
        self.lease
    }
    fn adapter_name(&self) -> &'static str {
        self.adapter
    }
    fn served_model(&self) -> Option<String> {
        self.model.served_model()
    }
}

/// The detection annotation, read on the manager's thread before the call starts.
struct Fixed(Value);
impl crate::runtime::DetectionReview for Fixed {
    fn annotation(&mut self, _: &Map) -> Result<Value> {
        Ok(self.0.clone())
    }
}

type Model = Box<dyn InferenceTransport + Send>;
type Outcome = (Model, Result<Map>, Map, u64);

enum Asked {
    Queue(spud_core::queue::Claim),
    WouldBe { event: Map, facts: crate::closing::RecordFacts, opened_at: f64 },
    /// Advice mode: a case that has ended; its answer reaches nothing that decides.
    Advice,
}

struct Job {
    case_id: String,
    asked: Asked,
    asked_at: f64,
    version: ContractVersion,
    handle: std::thread::JoinHandle<Outcome>,
    /// With line 3 on: the case's event, record facts, the record that names it and when it was
    /// made, for an offer to line 3 when the answer puts an action on the table.
    line3: Option<Line3Offer>,
    /// With the scenario playbooks in shadow on: what they are shown of the case.
    shadow: Option<crate::opt_in_playbooks::ShadowCase>,
}

/// What line 3 is offered about a case line 2 answered `suspicious` with a class.
struct Line3Offer {
    event: Map,
    facts: crate::closing::RecordFacts,
    named: Option<i64>,
    opened: f64,
}

pub(crate) struct Reviewer {
    playbook: Option<playbook::Client>,
    prefer_advice: bool,
    playbook_fault: Option<&'static str>,
    playbook_job: Option<playbook::Job>,
    mode: Mode,
    /// The code behind `Fault("model_settings_invalid")`.
    fault_detail: Option<&'static str>,
    models_given: bool,
    model: Option<Model>,
    adapter: &'static str,
    /// The model service's own time limit, when known: a transport failure that took all of it
    /// is counted as a timeout (the client reports its HTTP timeout as a transport failure).
    time_limit_ms: Option<u64>,
    budget: Budget,
    permit: Option<PermitSettings>,
    job: Option<Job>,
    look: Option<(f64, Look)>,
    skips: BTreeMap<&'static str, u64>,
    held: u32,
    failures_in_a_row: u32,
    standing_back_until: f64,
    last_call_at: Option<f64>,
    last_error: Option<&'static str>,
    pruned_day: i64,
    settings: Settings,
    /// Version 2 requests refused as unknown in a row.
    unsupported_in_a_row: u32,
    /// The SSH gate's pinned `known_hosts` file and identity file, checked before every call
    /// ([`crate::model_permit::GateFiles::check`]).
    gate_files: Option<crate::model_permit::GateFiles>,
    /// The UTC day on which the reviewer asks in version 1 after such refusals.
    fallback_day: Option<i64>,
    /// The model's prompt budget a request is checked against before a call
    /// ([`crate::runtime::ReviewRequest::fits`]): the one profile's own, or the gate's default.
    guard: spud_ai::budget::PromptGuard<'static>,
    /// The digest of the one `investigate` profile the model service was loaded with
    /// (health's `review.profile_sha256`), when it was loaded.
    profile_sha256: Option<String>,
    /// The mode seen at the last upkeep, and the manager clock when it was first seen.
    mode_seen: Option<(Mode, f64)>,
    /// Advice mode: failed offers of the closing step already counted in the day counts.
    advice_offer_errors_counted: u64,
    /// The model the server named for the newest answer that named one, since start (health's
    /// `review.last_served_model`; each answer's own is in `manager_reviews.served_model`).
    last_served_model: Option<String>,
    /// `[review.canary]`: the daily check cases ([`crate::model_checks`]); `None` without it.
    checks: Option<crate::model_checks::Checks>,
    /// A check call under way (never beside a real call).
    check_job: Option<checks::CheckJob>,
    /// `[ai_layers] enable_scenario_playbooks_shadow` ([`crate::opt_in_playbooks`]); `None`
    /// without it and while no model is asked.
    shadow: Option<crate::opt_in_playbooks::ScenarioShadow>,
    /// The owner paused the models from the console ([`crate::console_changes::model_control`]): no call starts.
    paused: bool,
    /// Another model is about to take this one's place: no call starts until then.
    switching: bool,
    pub counters: Counters,
}

/// The gate's default budget (4,096-token context, 640 answer, 128 reserve), for a model
/// service whose profile is not known here.
pub(crate) fn default_guard() -> spud_ai::budget::PromptGuard<'static> {
    spud_ai::budget::PromptGuard::new(&spud_ai::budget::CHAR_ESTIMATE, spud_ai::budget::TokenBudget::default())
}

impl Reviewer {
    /// The reviewer the site and the command line ask for. Never fails: a reviewer that cannot
    /// work is a fault shown in health, and cases end as without a model.
    pub(crate) fn open(site: &crate::site::SiteConfig, config: Option<&ReviewConfig>, manager: &mut Manager) -> Self {
        Self::open_with(site, config, manager, Choice::SITE)
    }

    /// [`Reviewer::open`] with the model chosen from the console ([`crate::console_changes::model_control`]). A
    /// model named by its address is only ever asked for advice, and so is a profile that did
    /// not pass this site's check; neither puts a case on line 3's table.
    pub(crate) fn open_with(site: &crate::site::SiteConfig, config: Option<&ReviewConfig>, manager: &mut Manager, choice: Choice<'_>) -> Self {
        let section = site.review();
        let mut reviewer = Self::off(config.is_some(), Settings::from_site(site));
        if section.max_per_hour == 0 {
            // Line 1 (`[review.front]`) may use the model service without the reviewer.
            if config.is_some() && section.front.is_none() {
                eprintln!("spudd: a model service is named but [review] sets no budget: no model calls");
            }
            return reviewer;
        }
        // Advice with `quiet_only = false` (validated: advice only) needs no permit.
        let permit = section.permit();
        if reviewer.settings.quiet_only && permit.is_none() {
            reviewer.mode = Mode::Fault("budget_without_permit_file");
            return reviewer;
        }
        if let Selection::Custom(custom) = choice.selection {
            reviewer.settings.only_advice();
            let pacing = config.map_or_else(Budget::default, |c| c.budget);
            let budget = Budget { max_per_hour: section.max_per_hour, ..pacing };
            match Self::custom_client(custom, choice, reviewer.settings.call_seconds) {
                Ok((model, limit, guard)) => {
                    reviewer.profile_sha256 = Some(choice.digest());
                    reviewer.guard = guard;
                    reviewer.time_limit_ms = Some(limit.saturating_mul(1000));
                    reviewer.activate(manager, model, budget, permit);
                }
                Err(error) => {
                    reviewer.mode = Mode::Fault("model_settings_invalid");
                    reviewer.fault_detail = Some(error.code());
                }
            }
            return reviewer;
        }
        if let Selection::OAuth(oauth) = choice.selection {
            reviewer.settings.only_advice();
            let pacing = config.map_or_else(Budget::default, |c| c.budget);
            let budget = Budget { max_per_hour: section.max_per_hour, ..pacing };
            match Self::oauth_client(oauth, choice, reviewer.settings.call_seconds) {
                Ok((model, limit, guard)) => {
                    reviewer.profile_sha256 = Some(choice.digest());
                    reviewer.guard = guard;
                    reviewer.time_limit_ms = Some(limit.saturating_mul(1000));
                    reviewer.activate(manager, model, budget, permit);
                }
                Err(error) => {
                    reviewer.mode = Mode::Fault("model_settings_invalid");
                    reviewer.fault_detail = Some(error.code());
                }
            }
            return reviewer;
        }
        let Some(config) = config else {
            reviewer.mode = Mode::Fault("no_model_service");
            return reviewer;
        };
        let budget = Budget { max_per_hour: section.max_per_hour, ..config.budget };
        let from_site = *choice.selection == Selection::Default;
        if !from_site && !(Self::holds(site, config, manager, choice.selection).unwrap_or(false)) {
            reviewer.settings.only_advice();
        }
        let selection = model_control::resolved(site, config, spud_console::model_control::Slot::Second, choice.selection);
        if reviewer.settings.advice {
            match Self::advice_client(config, reviewer.settings.call_seconds, &selection) {
                Ok((model, limit, profile_sha256, gate_files, guard)) => {
                    reviewer.profile_sha256 = Some(profile_sha256);
                    reviewer.gate_files = gate_files;
                    reviewer.guard = guard;
                    reviewer.time_limit_ms = Some(limit.saturating_mul(1000));
                    if section.case_playbook && from_site {
                        match playbook::Client::open(config, reviewer.profile_sha256.as_deref(), reviewer.settings.call_seconds) {
                            Ok(client) => reviewer.playbook = Some(client),
                            Err(error) => reviewer.playbook_fault = Some(error.code()),
                        }
                    }
                    reviewer.activate(manager, model, budget, permit);
                }
                Err(error) if error.code() == ADVICE_PROFILE_QUALIFIED => {
                    eprintln!(
                        "spudd: [review] mode = \"advice\" is for a model that has not passed the qualification, and this \
                         profile has a receipt: set mode = \"qualified\" (or leave it out) to use it. No model calls."
                    );
                    reviewer.mode = Mode::Fault(ADVICE_PROFILE_QUALIFIED);
                }
                Err(error) => {
                    reviewer.mode = Mode::Fault("model_settings_invalid");
                    reviewer.fault_detail = Some(error.code());
                }
            }
            return reviewer;
        }
        if let Some(fault) = Self::wrong_set(config, &reviewer.settings) {
            reviewer.mode = Mode::Fault(fault);
            return reviewer;
        }
        let model = match Self::client(config, reviewer.settings.call_seconds, &selection) {
            Ok((model, limit, profile_sha256, gate_files, guard)) => {
                reviewer.profile_sha256.clone_from(&profile_sha256);
                reviewer.gate_files = gate_files;
                reviewer.guard = guard;
                reviewer.time_limit_ms = Some(limit.saturating_mul(1000));
                // A receipt this state's own qualification run made for version 1 only does not
                // let the reviewer ask in version 2.
                let recorded = profile_sha256
                    .as_deref()
                    .map(|hash| crate::qualify::recorded_versions(manager.queue.0.db(), hash, &config.fixture_set))
                    .transpose();
                match recorded {
                    Ok(Some(Some(versions))) if !versions.contains(&reviewer.settings.asked.number()) => {
                        reviewer.mode = Mode::Fault("qualification_without_this_version");
                        return reviewer;
                    }
                    Err(error) => {
                        reviewer.mode = Mode::Fault("review_store");
                        reviewer.fault_detail = Some(error.code());
                        return reviewer;
                    }
                    _ => {}
                }
                model
            }
            Err(error) => {
                reviewer.mode = Mode::Fault("model_settings_invalid");
                reviewer.fault_detail = Some(error.code());
                return reviewer;
            }
        };
        reviewer.activate(manager, model, budget, permit);
        reviewer
    }

    /// Why the fixture set named cannot qualify a model for these settings. A receipt is for one
    /// evidence version: a manager set to version 2 needs a version 2 set, and one set to
    /// version 1 is not qualified by a version 2 set.
    fn wrong_set(config: &ReviewConfig, settings: &Settings) -> Option<&'static str> {
        let wrong = match settings.evidence {
            EvidenceVersion::V2 => spud_ai::qualify::require_evidence_version(&config.fixture_set, EvidenceVersion::V2).is_err(),
            EvidenceVersion::V1 => spud_ai::qualify::set_evidence_version(&config.fixture_set) == Some(EvidenceVersion::V2),
        };
        if wrong {
            return Some("qualification_without_this_evidence_version");
        }
        (settings.evidence == EvidenceVersion::V2
            && spud_ai::qualify::set_instruction(&config.fixture_set) != Some(settings.instruction))
        .then_some("qualification_without_this_instruction")
    }

    /// Whether the profile a selection names is qualified here, as [`Reviewer::open`] wants the
    /// site's own to be: the site asks for qualified models, the profile is active, and its own
    /// receipt holds for this set, these versions and this state's own qualification runs.
    pub(crate) fn holds(site: &crate::site::SiteConfig, config: &ReviewConfig, manager: &Manager, selection: &Selection) -> Result<bool> {
        if matches!(selection, Selection::Custom(_) | Selection::OAuth(_)) {
            return Ok(false);
        }
        let settings = Settings::from_site(site);
        if settings.advice || Self::wrong_set(config, &settings).is_some() {
            return Ok(false);
        }
        let receipts = config.qualifications.as_deref().map(Qualifications::load).transpose()?.unwrap_or_default();
        let models = model_control::models_with(config, Role::Investigate, selection)?;
        let Some([one]) = models.fallback.get(&Role::Investigate).map(Vec::as_slice) else { return Ok(false) };
        let Some(profile) = models.profile(one) else { return Ok(false) };
        if profile.mode != spud_ai::profiles::Mode::Active || !receipts.holds(profile, &config.fixture_set)? {
            return Ok(false);
        }
        let recorded = crate::qualify::recorded_versions(manager.queue.0.db(), &profile.hash()?, &config.fixture_set)?;
        Ok(recorded.is_none_or(|versions| versions.contains(&settings.asked.number())))
    }

    /// The client of a model named by its address: asked for advice only, with no receipt, no
    /// gate and no other model behind it.
    fn custom_client(
        custom: &spud_console::model_control::CustomModel,
        choice: Choice<'_>,
        call_seconds: u64,
    ) -> Result<(Model, u64, spud_ai::budget::PromptGuard<'static>)> {
        let id = "custom-second";
        let profile = spud_ai::inference::http::custom::custom_profile(id, call_seconds)?;
        let target = choice.target(spud_console::model_control::Slot::Second, custom)?;
        let model = spud_ai::inference::router::OneModel::custom(target, id, call_seconds)?;
        let lease = u32::try_from(profile.timeout_seconds).unwrap_or(u32::MAX).saturating_add(120);
        let client = AdviceModel { model, lease, adapter: "configured_http" };
        Ok((Box::new(client), profile.timeout_seconds, profile.guard()))
    }

    /// The client of a model reached through a signed-in OAuth provider: asked for advice only,
    /// with no receipt, no gate and no other model behind it.
    fn oauth_client(
        oauth: &spud_console::model_control::OAuthModel,
        choice: Choice<'_>,
        call_seconds: u64,
    ) -> Result<(Model, u64, spud_ai::budget::PromptGuard<'static>)> {
        let id = "oauth-second";
        let profile = spud_ai::inference::http::oauth_profile(id, call_seconds)?;
        let (target, roots) = choice.oauth_target(oauth)?;
        let model = spud_ai::inference::router::OneModel::oauth(target, roots, id, call_seconds)?;
        let lease = u32::try_from(profile.timeout_seconds).unwrap_or(u32::MAX).saturating_add(120);
        let client = AdviceModel { model, lease, adapter: "configured_http" };
        Ok((Box::new(client), profile.timeout_seconds, profile.guard()))
    }

    fn off(models_given: bool, settings: Settings) -> Self {
        Self {
            mode: Mode::Off,
            fault_detail: None,
            playbook: None,
            prefer_advice: false,
            playbook_fault: None,
            playbook_job: None,
            models_given,
            model: None,
            adapter: "none",
            time_limit_ms: None,
            budget: Budget::default(),
            permit: None,
            job: None,
            look: None,
            skips: BTreeMap::new(),
            held: 0,
            failures_in_a_row: 0,
            standing_back_until: 0.0,
            last_call_at: None,
            last_error: None,
            pruned_day: i64::MIN,
            settings,
            unsupported_in_a_row: 0,
            gate_files: None,
            fallback_day: None,
            guard: default_guard(),
            profile_sha256: None,
            mode_seen: None,
            advice_offer_errors_counted: 0,
            last_served_model: None,
            checks: None,
            check_job: None,
            shadow: None,
            paused: false,
            switching: false,
            counters: Counters::default(),
        }
    }

    /// The model client, its time limit in seconds, the hash of its one profile, the SSH gate's
    /// `known_hosts` and identity files when there is a gate, and the profile's prompt budget.
    #[allow(clippy::type_complexity)]
    fn client(
        config: &ReviewConfig,
        call_seconds: u64,
        selection: &Selection,
    ) -> Result<(Model, u64, Option<String>, Option<crate::model_permit::GateFiles>, spud_ai::budget::PromptGuard<'static>)> {
        let receipts = config.qualifications.as_deref().map(Qualifications::load).transpose()?.unwrap_or_default();
        let models = model_control::models_with(config, Role::Investigate, selection)?;
        let limit = models
            .profiles
            .iter()
            .filter(|p| p.roles.contains(&Role::Investigate))
            .map(|p| p.timeout_seconds)
            .max()
            .unwrap_or(30);
        let profile_sha256 = match models.fallback.get(&Role::Investigate).map(Vec::as_slice) {
            Some([one]) => models.profile(one).map(spud_ai::profiles::Profile::hash).transpose()?,
            _ => None,
        };
        // The budget the client itself checks the messages against (`Profile::guard`).
        let guard = match models.fallback.get(&Role::Investigate).map(Vec::as_slice) {
            Some([one]) => models.profile(one).map(spud_ai::profiles::Profile::guard),
            _ => None,
        }
        .unwrap_or_else(default_guard);
        let registry = Registry::new(models, &receipts, &config.fixture_set)?;
        let gate = config.ssh_gate.as_deref().map(spud_ai::inference::ssh_process::GateConnection::load).transpose()?;
        let gate_files = gate.as_ref().map(crate::model_permit::GateFiles::of);
        let model = spud_ai::inference::router::HttpReview::single_with_gate_within(
            registry,
            Role::Investigate,
            rustls::RootCertStore::empty(),
            gate,
            call_seconds,
        )?;
        for warning in model.health_warnings() {
            eprintln!("spudd: {warning}");
        }
        Ok((Box::new(model), limit, profile_sha256, gate_files, guard))
    }

    /// Advice mode's model client: the models file's one `investigate` profile, loaded **without**
    /// the receipt check, as `spudd qualify-model` loads a profile it is about to qualify
    /// (`OneModel::single_within`: one call, no fallback, the site's limit for one call, every
    /// limit of the transport). Refused with [`ADVICE_PROFILE_QUALIFIED`] when the profile has a
    /// receipt for the fixture set named: a qualified profile belongs in `"qualified"`. A shipped
    /// profile without a receipt is not qualified and is accepted, and so is any profile chosen
    /// from the console while the site asks for advice. Returns as [`Reviewer::client`] does, with the
    /// profile's digest always known.
    #[allow(clippy::type_complexity)]
    fn advice_client(
        config: &ReviewConfig,
        call_seconds: u64,
        selection: &Selection,
    ) -> Result<(Model, u64, String, Option<crate::model_permit::GateFiles>, spud_ai::budget::PromptGuard<'static>)> {
        let receipts = config.qualifications.as_deref().map(Qualifications::load).transpose()?.unwrap_or_default();
        let models = model_control::models_with(config, Role::Investigate, selection)?;
        let ids = models.fallback.get(&Role::Investigate).map(Vec::as_slice).unwrap_or_default();
        let [one] = ids else { return Err(Error::new("advice_needs_one_investigate_profile")) };
        let profile = models.profile(one).ok_or(Error::new("advice_needs_one_investigate_profile"))?.clone();
        profile.validate()?;
        let hash = profile.hash()?;
        // Only a receipt of its own qualifies a profile: a shipped profile without one is not
        // qualified (spud-ai since review 2026-11-27, F3) and may give advice.
        if *selection == Selection::Default && receipts.holds(&profile, &config.fixture_set)? {
            return Err(Error::new(ADVICE_PROFILE_QUALIFIED));
        }
        let gate = config.ssh_gate.as_deref().map(spud_ai::inference::ssh_process::GateConnection::load).transpose()?;
        let gate_files = gate.as_ref().map(crate::model_permit::GateFiles::of);
        let adapter = if gate.is_some() { "configured_models" } else { "configured_http" };
        let model = spud_ai::inference::router::OneModel::single_within(&profile, gate, call_seconds)?;
        let lease = u32::try_from(profile.timeout_seconds).unwrap_or(u32::MAX).saturating_add(120);
        let client = AdviceModel { model, lease, adapter };
        Ok((Box::new(client), profile.timeout_seconds, hash, gate_files, profile.guard()))
    }

    /// An injected model service (tests and embedding): active with these settings.
    pub(crate) fn injected(manager: &mut Manager, model: Model, budget: Budget, permit: PermitSettings, settings: Settings) -> Result<Self> {
        let mut reviewer = Self::off(true, settings);
        reviewer.activate(manager, model, budget.validate()?, Some(permit));
        match reviewer.mode {
            Mode::Fault(code) => Err(Error::new(code)),
            _ => Ok(reviewer),
        }
    }

    fn activate(&mut self, manager: &mut Manager, model: Model, budget: Budget, permit: Option<PermitSettings>) {
        let budget = match budget.validate() {
            Ok(b) => b,
            Err(error) => {
                self.mode = Mode::Fault("model_settings_invalid");
                self.fault_detail = Some(error.code());
                return;
            }
        };
        type Kept = ((u32, f64, Option<f64>), (u32, Option<i64>));
        let prepared = (|| -> Result<Kept> {
            let conn = manager.queue.0.db();
            review_store::prepare(conn)?;
            if self.settings.advice {
                review_store::prepare_advice(conn)?;
            }
            Ok((review_store::state(conn)?, review_store::contract_state(conn)?))
        })();
        match prepared {
            Ok(((failures, until, last), (unsupported, fallback_day))) => {
                self.failures_in_a_row = failures;
                self.standing_back_until = until;
                self.last_call_at = last;
                self.unsupported_in_a_row = unsupported;
                self.fallback_day = fallback_day;
            }
            Err(error) => {
                self.mode = Mode::Fault("review_store");
                self.fault_detail = Some(error.code());
                return;
            }
        }
        self.adapter = model.adapter_name();
        self.model = Some(model);
        self.budget = budget;
        // Not consulted for line 2's calls without `quiet_only` (advice only).
        self.permit = permit.filter(|_| self.settings.quiet_only);
        self.mode = Mode::Active;
        if self.settings.scenario_playbooks {
            self.shadow = Some(crate::opt_in_playbooks::ScenarioShadow::open(manager.state_dir()));
        }
        if self.settings.advice {
            // Advice mode asks about cases after their end: none is kept waiting for it.
            crate::closing::set_advice_candidates(manager.closing_slot(), true);
        } else {
            crate::closing::set_review_candidates(manager.closing_slot(), true);
        }
    }

    /// One upkeep pass: collect a finished call, end cases nobody will ask about, and start the
    /// next call if everything allows it. Returns the cases ended.
    /// `front_running`: line 1's call is running ([`crate::live_front`]); both use the one gate,
    /// so no call starts meanwhile (always false without line 1). `front_answering`: line 1 is
    /// on and neither in fault nor standing back (read in advice mode behind line 1 only).
    /// `action_running`: line 3's round is running ([`crate::live_action`]); no call starts
    /// meanwhile (always false without line 3), counted as `action_round_running`.
    pub(crate) fn pass(
        &mut self,
        manager: &mut Manager,
        now: Timestamp,
        pressure: bool,
        front_running: bool,
        front_answering: bool,
        action_running: bool,
    ) -> Result<u32> {
        self.note_mode(now.as_f64());
        let ended = if self.settings.advice && self.mode == Mode::Active {
            self.pass_advice(manager, now, pressure, front_running, front_answering, action_running)
        } else {
            self.pass_once(manager, now, pressure, front_running, action_running)
        };
        // A fault met during the pass begins now.
        self.note_mode(now.as_f64());
        ended
    }

    /// Remember when the mode began, the first time it is seen.
    fn note_mode(&mut self, t: f64) {
        if self.mode_seen.map(|(mode, _)| mode) != Some(self.mode) {
            self.mode_seen = Some((self.mode, t));
        }
    }

    /// When the state health reports at `t` began (health's `review.state_since`): the mode's
    /// start, or for an active reviewer the start of its standing back, or its end. `None`
    /// before the first upkeep has seen the mode.
    fn state_since(&self, t: f64) -> Option<f64> {
        let (mode, since) = self.mode_seen.filter(|(mode, _)| *mode == self.mode)?;
        if mode != Mode::Active {
            return Some(since);
        }
        let until = self.standing_back_until;
        Some(if t < until {
            (until - STAND_BACK_SECONDS).max(since)
        } else if until > since {
            until
        } else {
            since
        })
    }

    fn pass_once(&mut self, manager: &mut Manager, now: Timestamp, pressure: bool, front_running: bool, action_running: bool) -> Result<u32> {
        if self.mode != Mode::Active {
            let finished = manager.finish_unreviewed(now, FINISH_PER_UPKEEP)?;
            self.counters.incomplete += u64::from(finished);
            let noted = self.checks_note(manager, now.as_f64(), "line_fault");
            self.keep_going(noted);
            return Ok(finished);
        }
        let t = now.as_f64();
        self.standing_back_until = crate::front_store::stand_back_until(self.standing_back_until, t, STAND_BACK_SECONDS);
        let mut finished = 0u32;
        if self.job.as_ref().is_some_and(|j| j.handle.is_finished()) {
            finished += self.collect(manager, now)?;
        }
        self.collect_check_if_done(manager, now);
        // Kept cases that waited too long end unreviewed, each decided by the closing step.
        let closed = object([
            ("status", "incomplete".into()),
            ("reason", "live_review_wait_budget".into()),
            ("execution", "none".into()),
            ("source_alert_retained", true.into()),
        ]);
        let expired = crate::closing::expire_waiting(manager, &closed, t - f64::from(self.budget.max_wait_seconds), 500, now)?;
        self.counters.budget_closed += expired as u64;
        self.counters.incomplete += expired as u64;
        finished += u32::try_from(expired).unwrap_or(u32::MAX);
        let today = review_store::day_of(t);
        {
            let tx = manager.queue.0.db_mut().immediate()?;
            review_store::prune(&tx, t, self.pruned_day != today)?;
            tx.commit()?;
            self.pruned_day = today;
        }
        let look = self.permit.as_ref().map(|p| crate::model_permit::check(p, t));
        let (calls, next_at) = review_store::calls(manager.queue.0.db(), t)?;
        let left = if self.paused { 0 } else { self.budget.max_per_hour.saturating_sub(calls) };
        let granted = !self.settings.quiet_only || look.as_ref().is_some_and(Look::granted);
        let refusal = look.as_ref().and_then(|l| l.refused).unwrap_or("permit_missing");
        let gate: std::result::Result<(), &'static str> = if self.job.is_some() || self.check_job.is_some() {
            Err("call_running")
        } else if self.paused {
            Err(model_control::PAUSED)
        } else if self.switching {
            Err(model_control::SWITCHING)
        } else if front_running {
            Err("front_call_running")
        } else if action_running {
            Err("action_round_running")
        } else if pressure {
            Err("host_pressure")
        } else if t < self.standing_back_until {
            Err("standing_back")
        } else if left == 0 {
            Err("budget_used")
        } else if !granted {
            Err(refusal)
        } else if t < next_at {
            Err("spacing")
        } else if let Some(Err(code)) = self.gate_files.as_ref().map(crate::model_permit::GateFiles::check) {
            Err(code)
        } else {
            Ok(())
        };
        if let Some(look) = look {
            self.look = Some((t, look));
        }
        // Cases kept for a call within the hour: only while one is possible at all.
        let possible = granted && !pressure && left > 0 && t >= self.standing_back_until;
        // A running call already holds its place in `left`, and its case is no longer waiting.
        let keep = if possible { left.min(HOLD_MAX) } else { 0 };
        let ranked = if keep > 0 || gate.is_ok() {
            review_store::candidates(manager.queue.0.db(), t, HOLD_MAX as usize + 1)?
        } else {
            Vec::new()
        };
        let held: std::collections::BTreeSet<String> = ranked
            .iter()
            .take(keep as usize)
            .filter(|c| c.source == Source::Queue)
            .map(|c| c.case_id.clone())
            .collect();
        self.held = u32::try_from(held.len()).unwrap_or(u32::MAX);
        let ended = if held.is_empty() {
            manager.finish_unreviewed(now, FINISH_PER_UPKEEP)?
        } else {
            finish_unreviewed_except(manager, &held, now, FINISH_PER_UPKEEP)?
        };
        self.counters.incomplete += u64::from(ended);
        finished += ended;
        match gate {
            Ok(()) => {
                // A daily check case goes first only from its hour on, taking turns with real
                // cases (`[review.canary]` only).
                let checked = self.check_ahead(manager, now);
                // A case not asked (its evidence refused or over budget) has ended; the next in
                // line is tried in the same pass.
                let mut skip = if checked { None } else { Some("nothing_to_review") };
                for candidate in ranked.iter().filter(|_| !checked) {
                    match self.start(manager, candidate, now)? {
                        Begun::Call => skip = None,
                        Begun::Skip(reason) => skip = Some(reason),
                        Begun::NotAsked(ended) => {
                            finished += ended;
                            continue;
                        }
                    }
                    break;
                }
                skip = self.check_after(manager, now, checked, skip);
                if let Some(reason) = skip {
                    *self.skips.entry(reason).or_default() += 1;
                }
            }
            Err("call_running") => {}
            Err(reason) => {
                *self.skips.entry(reason).or_default() += 1;
                let noted = self.checks_note(manager, t, reason);
                self.keep_going(noted);
            }
        }
        Ok(finished)
    }

    /// One upkeep pass in advice mode. Cases end exactly as with no reviewer at all
    /// ([`Manager::finish_unreviewed`], at once, with the same result): none is kept waiting for
    /// a call, so the closing and action steps see exactly what they see without line 2. The
    /// closing step keeps each ended case for advice; a call about one of them starts under
    /// exactly the conditions of [`Reviewer::pass_once`] (budget, permit, spacing, pressure,
    /// standing back, the gate's files, one call at a time, never beside line 1's), and its
    /// answer is recorded only ([`Reviewer::collect`]). Behind line 1 the cases are first
    /// sorted by line 1's answers ([`review_store::classify`]).
    fn pass_advice(
        &mut self,
        manager: &mut Manager,
        now: Timestamp,
        pressure: bool,
        front_running: bool,
        front_answering: bool,
        action_running: bool,
    ) -> Result<u32> {
        let finished = manager.finish_unreviewed(now, FINISH_PER_UPKEEP)?;
        self.counters.incomplete += u64::from(finished);
        let t = now.as_f64();
        self.standing_back_until = crate::front_store::stand_back_until(self.standing_back_until, t, STAND_BACK_SECONDS);
        if self.job.as_ref().is_some_and(|j| j.handle.is_finished()) {
            self.collect(manager, now)?;
        }
        if self.playbook_job.as_ref().is_some_and(playbook::Job::finished) {
            self.collect_playbook(manager, t);
        }
        self.collect_check_if_done(manager, now);
        let today = review_store::day_of(t);
        {
            let errors = crate::closing::advice_offer_errors(manager.closing_slot());
            let tx = manager.queue.0.db_mut().immediate()?;
            review_store::prune(&tx, t, self.pruned_day != today)?;
            review_store::prune_advice(&tx, t)?;
            review_store::bump(&tx, today, "advice_offer_errors", errors.saturating_sub(self.advice_offer_errors_counted))?;
            self.advice_offer_errors_counted = errors;
            if self.settings.behind_front {
                review_store::classify(&tx, t, front_answering, self.budget.max_per_hour, self.settings.check_one_in, FINISH_PER_UPKEEP)?;
            }
            tx.commit()?;
            self.pruned_day = today;
        }
        let look = self.permit.as_ref().map(|p| crate::model_permit::check(p, t));
        let (calls, next_at) = review_store::calls(manager.queue.0.db(), t)?;
        let left = if self.paused { 0 } else { self.budget.max_per_hour.saturating_sub(calls) };
        let granted = !self.settings.quiet_only || look.as_ref().is_some_and(Look::granted);
        let refusal = look.as_ref().and_then(|l| l.refused).unwrap_or("permit_missing");
        let gate: std::result::Result<(), &'static str> = if self.job.is_some() || self.playbook_job.as_ref().is_some_and(|j| !j.finished()) || self.check_job.is_some() {
            Err("call_running")
        } else if self.paused {
            Err(model_control::PAUSED)
        } else if self.switching {
            Err(model_control::SWITCHING)
        } else if front_running {
            Err("front_call_running")
        } else if action_running {
            Err("action_round_running")
        } else if pressure {
            Err("host_pressure")
        } else if t < self.standing_back_until {
            Err("standing_back")
        } else if left == 0 {
            Err("budget_used")
        } else if !granted {
            Err(refusal)
        } else if t < next_at {
            Err("spacing")
        } else if let Some(Err(code)) = self.gate_files.as_ref().map(crate::model_permit::GateFiles::check) {
            Err(code)
        } else {
            Ok(())
        };
        if let Some(look) = look {
            self.look = Some((t, look));
        }
        self.held = 0;
        match gate {
            Ok(()) => {
                let checked = self.check_ahead(manager, now);
                let ranked = if checked {
                    Vec::new()
                } else {
                    review_store::advice_candidates_with_settle(
                        manager.queue.0.db(),
                        t,
                        HOLD_MAX as usize + 1,
                        self.settings.behind_front,
                        self.settings.machines.gateway_settle_seconds(),
                    )?
                };
                let mut skip = if checked { None } else { Some("nothing_to_review") };
                if !checked && self.playbook_job.is_none() && (!self.prefer_advice || ranked.is_empty()) && let Some(client) = &self.playbook {
                    match client.start(manager, t, self.budget) {
                        Ok(Some(job)) => {
                            self.playbook_job = Some(job);
                            self.prefer_advice = true;
                            return Ok(finished);
                        }
                        Ok(None) => {}
                        Err(e) => self.playbook_fault = Some(e.code()),
                    }
                }
                for candidate in &ranked {
                    self.prefer_advice = false;
                    match self.start(manager, candidate, now)? {
                        Begun::Call => skip = None,
                        Begun::Skip(reason) => skip = Some(reason),
                        Begun::NotAsked(_) => continue,
                    }
                    break;
                }
                skip = self.check_after(manager, now, checked, skip);
                if let Some(reason) = skip {
                    *self.skips.entry(reason).or_default() += 1;
                }
            }
            Err("call_running") => {}
            Err(reason) => {
                *self.skips.entry(reason).or_default() += 1;
                let noted = self.checks_note(manager, t, reason);
                self.keep_going(noted);
            }
        }
        Ok(finished)
    }

    fn can_fall_back(&self) -> bool {
        // An evidence-v2 qualification examined only verdict v2. Advice and injected
        // transports have no qualification binding; an evidence-v1 run examined both.
        self.settings.evidence == EvidenceVersion::V1 || self.settings.advice || self.profile_sha256.is_none()
    }

    /// Honor today's fallback only if the current request contract covers it.
    fn version_now(&self, t: f64) -> ContractVersion {
        match self.settings.asked {
            ContractVersion::V2 if !self.can_fall_back() || self.fallback_day != Some(review_store::day_of(t)) => ContractVersion::V2,
            _ => ContractVersion::V1,
        }
    }

    /// The evidence version the next call shows at `t`: the version set, and version 1 whenever
    /// the call asks in verdict version 1 (the day's fallback): version 2 evidence is never sent
    /// in verdict version 1.
    fn evidence_now(&self, t: f64) -> EvidenceVersion {
        match self.version_now(t) {
            ContractVersion::V2 => self.settings.evidence,
            ContractVersion::V1 => EvidenceVersion::V1,
        }
    }

    /// Start a call about `candidate`. [`Begun::Skip`] when no call started: the case is no
    /// longer there, or the budget or the spacing no longer allows a call (a qualification run
    /// took the place). [`Begun::NotAsked`] when its request was refused or over budget: then
    /// nothing of the budget was written and the case has ended as without a model.
    fn start(&mut self, manager: &mut Manager, candidate: &Candidate, now: Timestamp) -> Result<Begun> {
        let t = now.as_f64();
        let Some(model) = self.model.take() else { return Ok(Begun::Skip("nothing_to_review")) };
        let lease = model.lease_seconds().clamp(120, 1200);
        // The longest the call may take, then the spacing: the next call never starts before.
        let next_at = t + self.settings.call_seconds as f64 + f64::from(self.effective_spacing_seconds());
        let version = self.version_now(t);
        let evidence = self.evidence_now(t);
        let max_per_hour = self.budget.max_per_hour;
        let names = manager.names.clone();
        let (machines, guard) = (&self.settings.machines, &self.guard);
        let state = manager.state_dir().to_owned();
        let closing = manager.closing_slot().clone();
        let profile = self.profile_sha256.clone();
        type Started = std::result::Result<(Asked, Map, std::result::Result<crate::runtime::ReviewRequest, NotAsked>), &'static str>;
        // Advice mode behind line 1: why line 2 took the case.
        let mut via: Option<String> = None;
        // With line 3 on: the case's record facts, the record that names it and when it was made.
        let mut line3_kept: Option<(crate::closing::RecordFacts, Option<i64>, f64)> = None;
        let offer_line3 = self.settings.offer_line3;
        // With the scenario playbooks in shadow on: what they are shown of the case.
        let shadowing = self.shadow.is_some();
        let mut shadow_case = None;
        let started = (|| -> Result<Started> {
            let tx = manager.queue.0.db_mut().immediate()?;
            // Checked again where the call's place is written: `spudd qualify-model` shares them.
            let (calls, earliest) = review_store::calls(&tx, t)?;
            if calls >= max_per_hour {
                return Ok(Err("budget_used"));
            }
            if t < earliest {
                return Ok(Err("spacing"));
            }
            let (asked, event, record, digest, kept, opened) = match candidate.source {
                Source::Queue => {
                    let Some(claim) = claim_in(&tx, &candidate.case_id, t, lease)? else { return Ok(Err("nothing_to_review")) };
                    let digest = crate::agent_decide::is_agent_case(&claim.event)
                        .then(|| claim.event.get("source_digest").and_then(Value::as_str).map(str::to_owned))
                        .flatten();
                    let event = claim.event.clone();
                    let kept = match crate::closing::kept_with_case(&tx, &candidate.case_id)? {
                        Some((facts, named)) => crate::review_gather::Kept { named, facts },
                        None => crate::review_gather::Kept::NONE,
                    };
                    (Asked::Queue(claim), event, None, digest, kept, candidate.at)
                }
                Source::WouldBe => {
                    let Some(row) = review_store::take_would_be(&tx, &candidate.case_id)? else {
                        return Ok(Err("nothing_to_review"));
                    };
                    let facts = crate::closing::RecordFacts::from_text(&row.facts);
                    let event = row.event.clone();
                    let kept = crate::review_gather::Kept { named: would_be_named(&row), facts };
                    (Asked::WouldBe { event: row.event, facts, opened_at: row.at }, event, row.record, None, kept, row.at)
                }
                Source::Advice { would_be } => {
                    let Some(row) = review_store::take_advice(&tx, &candidate.case_id)? else {
                        return Ok(Err("nothing_to_review"));
                    };
                    // The same digest a queue case of agent records is kept under today.
                    let digest = (!would_be && crate::agent_decide::is_agent_case(&row.event))
                        .then(|| row.event.get("source_digest").and_then(Value::as_str).map(str::to_owned))
                        .flatten();
                    let facts = crate::closing::RecordFacts::from_text(&row.facts);
                    let kept = crate::review_gather::Kept { named: row.named, facts };
                    via = row.via;
                    (Asked::Advice, row.event, row.record, digest, kept, row.at)
                }
            };
            if offer_line3 {
                line3_kept = Some((kept.facts, kept.named, opened));
            }
            // The request is built and checked before anything of the call is written: one
            // that cannot be sent takes no place in the budget and leaves no review row.
            let mut stores = crate::review_gather::LiveStores {
                conn: &tx,
                state: &state,
                closing: &closing,
                opened_at: Timestamp::from_secs_f64(opened).unwrap_or(now),
                now,
            };
            let gathering = (evidence == EvidenceVersion::V2).then_some(crate::runtime::Gathering {
                machines,
                kept,
                stores: &mut stores,
                guard,
                instruction: self.settings.instruction,
            });
            let built = crate::runtime::ReviewRequest::build(&event, &names, version, machines.of(&event, &names), gathering);
            if shadowing && let Ok(request) = &built {
                let more = kept.named.and_then(|n| crate::review_gather::Stores::second_opinions(&mut stores, n).ok());
                let says = machines.of(&event, &names);
                // The addresses the action step itself would hold a block against now.
                let addresses = crate::actions::addresses_now(&tx, &machines.actions, now).ok();
                shadow_case = Some(crate::opt_in_playbooks::ShadowCase::of(
                    &candidate.case_id,
                    &event,
                    request.document(),
                    &more.unwrap_or_default(),
                    machines,
                    says,
                    addresses.as_ref(),
                ));
            }
            let request = match built {
                Ok(request) if request.fits(guard) => Ok(request),
                Ok(_) => Err(NotAsked::OverBudget),
                Err(error) if error.code() == "evidence_over_budget" => Err(NotAsked::OverBudget),
                Err(error) => Err(NotAsked::Refused(error.code())),
            };
            // What the case is counted under: its machine, rule and shape (the model's answers by
            // kind of case, evidence version 2's `history_context`).
            let shape = match kept.named {
                Some(named) => crate::review_gather::Stores::shape(&mut stores, named)?,
                None => None,
            };
            let text = |k: &str| event.get(k).and_then(Value::as_str);
            let machine = event.get("source_metadata").and_then(|m| m.get("agent_id_claim")).and_then(Value::as_str);
            let case = match (machine, text("signature_id"), shape) {
                (Some(m), Some(r), Some(s)) => Some((m, r, s)),
                _ => None,
            };
            match &request {
                Ok(request) => {
                    review_store::begin(
                        &tx,
                        candidate,
                        record,
                        digest.as_deref(),
                        t,
                        next_at,
                        version.number(),
                        request.evidence_version(),
                        case,
                    )?;
                    if let Source::Advice { .. } = candidate.source {
                        review_store::mark_advice(&tx, &candidate.case_id, via.as_deref(), t)?;
                    }
                    // What the call is shown, for the console's case page; nothing else reads it.
                    review_store::keep_sent(
                        &tx,
                        &candidate.case_id,
                        t,
                        request.evidence_version(),
                        request.fingerprint(),
                        profile.as_deref(),
                        request.document().as_deref().map(|text| review_store::KeptDocument {
                            text,
                            instruction_version: request.instruction_version(),
                        }),
                    )?;
                }
                Err(why) => review_store::bump(&tx, review_store::day_of(t), &why.count_name(), 1)?,
            }
            tx.commit()?;
            Ok(Ok((asked, event, request)))
        })();
        let (asked, event, request) = match started {
            Ok(Ok(started)) => started,
            Ok(Err(reason)) => {
                self.model = Some(model);
                return Ok(Begun::Skip(reason));
            }
            Err(error) => {
                self.model = Some(model);
                return Err(error);
            }
        };
        let request = match request {
            Ok(request) => request,
            Err(why) => {
                self.model = Some(model);
                return self.not_asked(manager, asked, why, now);
            }
        };
        self.last_call_at = Some(t);
        let line3 = line3_kept.map(|(facts, named, opened)| Line3Offer { event: event.clone(), facts, named, opened });
        let annotation = match manager.detection_review().and_then(|mut d| crate::runtime::DetectionReview::annotation(&mut d, &event)) {
            Ok(value) => value,
            Err(error) => Value::Object(object([("status", "unavailable".into()), ("reason", error.code().into())])),
        };
        let spawned = std::thread::Builder::new().name("spudd-review".into()).spawn(move || {
            let mut model = model;
            let mut provenance = Map::new();
            let mut detector = Fixed(annotation);
            let began = std::time::Instant::now();
            // Exactly the request checked above.
            let outcome = crate::runtime::review_prepared(&event, &request, model.as_mut(), &mut detector, &mut provenance);
            let millis = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
            (model, outcome, provenance, millis)
        });
        match spawned {
            Ok(handle) => {
                self.job = Some(Job {
                    case_id: candidate.case_id.clone(),
                    asked,
                    asked_at: t,
                    version,
                    handle,
                    line3,
                    shadow: shadow_case,
                });
                Ok(Begun::Call)
            }
            Err(_) => {
                // The model went with the closure that never ran: the reviewer cannot work.
                self.mode = Mode::Fault("review_thread");
                Err(Error::new("review_thread"))
            }
        }
    }

    /// End a case that was not asked, as a case ends without a model ([`Manager::finish_unreviewed`]),
    /// with the reason why. A would-be case's row is already gone (as when it grows too old);
    /// nothing is decided again for it.
    fn not_asked(&mut self, manager: &mut Manager, asked: Asked, why: NotAsked, now: Timestamp) -> Result<Begun> {
        match why {
            NotAsked::Refused(code) => {
                self.counters.evidence_refused += 1;
                if code == crate::review_gather::KIND_NOT_BUILT {
                    self.counters.evidence_kind_not_built += 1;
                }
            }
            NotAsked::OverBudget => self.counters.evidence_over_budget += 1,
        }
        let Asked::Queue(claim) = asked else { return Ok(Begun::NotAsked(0)) };
        let result = object([
            ("status", "incomplete".into()),
            ("reason", why.reason().into()),
            ("source_alert_retained", true.into()),
            ("execution", "none".into()),
        ]);
        crate::closing::finish(manager, &claim, &result, &[], now)?;
        self.counters.incomplete += 1;
        Ok(Begun::NotAsked(1))
    }

    /// Collect the running call's answer and let it reach the case. Returns cases ended.
    fn collect(&mut self, manager: &mut Manager, now: Timestamp) -> Result<u32> {
        let Some(job) = self.job.take() else { return Ok(0) };
        let t = now.as_f64();
        let (outcome, provenance, millis, served) = match job.handle.join() {
            Ok((model, outcome, provenance, millis)) => {
                // The model the server named for this answer, kept with it (a record only).
                let served = model.served_model().filter(|m| review_store::served_name_ok(m));
                self.model = Some(model);
                (outcome, provenance, millis, served)
            }
            Err(_) => {
                self.mode = Mode::Fault("review_worker_lost");
                (Err(Error::new("live_review_worker")), Map::new(), 0, None)
            }
        };
        if served.is_some() {
            self.last_served_model.clone_from(&served);
        }
        let mut result =
            outcome.unwrap_or_else(|e| object([("status", "incomplete".into()), ("reason", e.code().into())]));
        let reason = result.get("reason").and_then(Value::as_str).map(str::to_owned);
        let reviewed = result.get("status").and_then(Value::as_str) == Some("investigated");
        let took_all = self.time_limit_ms.is_some_and(|limit| millis.saturating_add(100) >= limit);
        let kind = if reviewed {
            "verdict"
        } else {
            match reason.as_deref() {
                Some("inference_contract_unsupported") => "contract_unsupported",
                Some("inference_deadline") => "timeout",
                Some("inference_transport_failed") if took_all => "timeout",
                Some(
                    "inference_transport_failed" | "inference_unavailable" | "inference_busy" | "inference_rate_limited"
                    | "live_review_worker" | "offline_model_not_supplied",
                ) => "transport_error",
                _ => "invalid_answer",
            }
        };
        if reviewed {
            result.insert("reason".into(), "live_validated_verdict".into());
        }
        result.insert("execution".into(), "none".into());
        result.insert("source_alert_retained".into(), true.into());
        result.insert("review_attempt".into(), Value::Object(provenance));
        result.insert("model_adapter".into(), self.adapter.into());
        result.insert("real_inference_verified".into(), false.into());
        let busy = matches!(reason.as_deref(), Some("inference_busy" | "inference_rate_limited"));
        let verdict = result.get("verdict");
        let text = |key: &str| verdict.and_then(|v| v.get(key)).and_then(Value::as_str).map(str::to_owned);
        let (disposition, confidence) = (text("disposition"), text("confidence"));
        let abstained = verdict.and_then(|v| v.get("abstain")).and_then(Value::as_bool);
        // A version 2 verdict's two answers, as codes (recorded only).
        let (rule_assessment, proposed_action) = if job.version == ContractVersion::V2 && reviewed {
            (text("rule_assessment"), text("proposed_action"))
        } else {
            (None, None)
        };
        // Version 2 refused as unknown, in a row: after enough, version 1 for the rest of the day.
        let mut fell_back = false;
        if job.version == ContractVersion::V2 {
            if kind == "contract_unsupported" {
                self.unsupported_in_a_row = self.unsupported_in_a_row.saturating_add(1);
                if self.unsupported_in_a_row >= UNSUPPORTED_BEFORE_FALLBACK && self.can_fall_back() {
                    self.fallback_day = Some(review_store::day_of(t));
                    self.unsupported_in_a_row = 0;
                    fell_back = true;
                }
            } else {
                self.unsupported_in_a_row = 0;
            }
        }
        // Failures in a row, and standing back after too many.
        if reviewed {
            self.failures_in_a_row = 0;
        } else {
            self.failures_in_a_row = self.failures_in_a_row.saturating_add(1);
            if self.failures_in_a_row >= FAILURES_BEFORE_STANDING_BACK {
                self.standing_back_until = t + STAND_BACK_SECONDS;
            }
        }
        let spacing = if busy { self.budget.effective_spacing_seconds().max(60) } else { self.budget.effective_spacing_seconds() };
        let next_at = t + f64::from(spacing);
        {
            let tx = manager.queue.0.db_mut().immediate()?;
            let answer = review_store::Answer {
                outcome: kind,
                disposition: disposition.as_deref(),
                confidence: confidence.as_deref(),
                abstained,
                rule_assessment: rule_assessment.as_deref(),
                proposed_action: proposed_action.as_deref(),
                model: self.adapter,
                served_model: served.as_deref(),
                millis,
            };
            review_store::finish(&tx, &job.case_id, job.asked_at, &answer, next_at, t)?;
            review_store::set_failures(&tx, self.failures_in_a_row, self.standing_back_until)?;
            if job.version == ContractVersion::V2 {
                review_store::set_contract_state(&tx, self.unsupported_in_a_row, self.fallback_day)?;
            }
            if fell_back {
                review_store::bump(&tx, review_store::day_of(t), "v2_fallback", 1)?;
            }
            // An action on the table (`suspicious` with a class): offered to line 3, in a
            // savepoint of its own so a failure never undoes the answer (counted by line 3).
            let proposes = proposed_action.as_deref().is_some_and(|p| p != "none" && review_store::PROPOSALS.contains(&p));
            if let Some(offer) = &job.line3
                && reviewed
                && disposition.as_deref() == Some("suspicious")
                && abstained == Some(false)
                && proposes
            {
                offer_to_line3(&tx, offer, t);
            }
            tx.commit()?;
        }
        self.counters.busy += u64::from(reason.as_deref() == Some("inference_busy"));
        self.counters.rate_limited += u64::from(reason.as_deref() == Some("inference_rate_limited"));
        self.counters.reviewed += u64::from(reviewed);
        // After the answer is recorded, and apart from everything that follows: a record only.
        if let (Some(shadow), Some(case)) = (&mut self.shadow, &job.shadow) {
            shadow.consider(case, kind, disposition.as_deref(), t);
        }
        let verdicts: Vec<_> =
            crate::closing::verdict_from_result_read(&result, &job.case_id, self.settings.use_rule_assessment).into_iter().collect();
        match job.asked {
            Asked::Queue(claim) => {
                self.counters.incomplete += u64::from(!reviewed);
                if let Err(error) = crate::closing::finish(manager, &claim, &result, &verdicts, now) {
                    // The lease ran out (the case is ended by the wait budget instead).
                    self.last_error = Some(error.code());
                    return Ok(0);
                }
                Ok(1)
            }
            Asked::WouldBe { event, facts, opened_at } => {
                let opened = Timestamp::from_secs_f64(opened_at).unwrap_or(now);
                crate::closing::decide_reviewed(manager, &event, facts, opened, &verdicts, &result, now);
                Ok(0)
            }
            // Advice: recorded above and nowhere else. The case ended already, as without line
            // 2; nothing is decided again and the action step is not told.
            Asked::Advice => Ok(0),
        }
    }

    fn collect_playbook(&mut self, manager: &mut Manager, now: f64) {
        if let Some(job) = &mut self.playbook_job {
            let saved = job.collect(
                manager.queue.0.db_mut(), now, self.budget.effective_spacing_seconds(), self.failures_in_a_row, self.standing_back_until,
            );
            match saved {
                Ok((fault, failures, until)) => {
                    self.playbook_fault = fault;
                    self.failures_in_a_row = failures;
                    self.standing_back_until = until;
                    self.playbook_job = None;
                }
                Err(e) => self.playbook_fault = Some(e.code()),
            }
        }
    }

    /// Wait for a running call and collect it (close, and tests).
    pub(crate) fn finish(&mut self, manager: &mut Manager, now: Timestamp) -> Result<u32> {
        self.collect_playbook(manager, now.as_f64());
        let ended = if self.job.is_some() { self.collect(manager, now)? } else { 0 };
        if self.check_job.is_some() {
            let kept = self.collect_check(manager, now);
            self.keep_going(kept);
        }
        Ok(ended)
    }

    /// A call is running now, a real one or a daily check (line 1 waits for it: both use the one
    /// gate).
    pub(crate) fn call_running(&self) -> bool {
        self.playbook_job.as_ref().is_some_and(|j| !j.finished()) || self.job.as_ref().is_some_and(|j| !j.handle.is_finished()) || self.check_job.as_ref().is_some_and(checks::CheckJob::running)
    }

    /// The SSH gate's `known_hosts` file to check before every call.
    pub(crate) fn set_known_hosts(&mut self, path: std::path::PathBuf) {
        self.gate_files.get_or_insert_with(Default::default).known_hosts = Some(path);
    }

    /// The SSH gate's identity file to check before every call.
    pub(crate) fn set_gate_identity(&mut self, path: std::path::PathBuf) {
        self.gate_files.get_or_insert_with(Default::default).identity = Some(path);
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
        match self.mode {
            Mode::Active => self.job.is_none() && self.playbook_job.is_none() && self.check_job.is_none(),
            _ => !self.call_running(),
        }
    }

    /// Models are asked.
    pub(crate) fn active(&self) -> bool {
        self.mode == Mode::Active
    }

    /// The fault, and the code behind it.
    pub(crate) fn fault(&self) -> Option<(&'static str, Option<&'static str>)> {
        match self.mode {
            Mode::Fault(code) => Some((code, self.fault_detail)),
            _ => None,
        }
    }

    /// Turn the scenario playbooks in shadow on or off (a change from the console). What they
    /// recorded stays.
    pub(crate) fn set_scenario_playbooks(&mut self, on: bool, state: &std::path::Path) {
        self.settings.scenario_playbooks = on;
        if !on {
            self.shadow = None;
        } else if self.shadow.is_none() && self.mode == Mode::Active {
            self.shadow = Some(crate::opt_in_playbooks::ScenarioShadow::open(state));
        }
    }

    /// Take over the counts and the check cases of the reviewer this one replaces.
    pub(crate) fn follow(&mut self, old: &mut Self, manager: &mut Manager) -> Result<()> {
        self.counters = std::mem::take(&mut old.counters);
        self.skips = std::mem::take(&mut old.skips);
        self.pruned_day = old.pruned_day;
        self.advice_offer_errors_counted = old.advice_offer_errors_counted;
        self.paused = old.paused;
        // The failures were the other model's.
        self.failures_in_a_row = 0;
        self.standing_back_until = 0.0;
        if self.mode == Mode::Active {
            review_store::set_failures(manager.queue.0.db(), 0, 0.0)?;
        }
        match old.take_checks() {
            Some(checks) => self.set_checks(checks, manager),
            None => Ok(()),
        }
    }

    /// The spacing the next call waits for: [`Budget::effective_spacing_seconds`] of the
    /// budget now (the console may have raised the hourly number).
    pub(crate) fn effective_spacing_seconds(&self) -> u32 {
        self.budget.effective_spacing_seconds()
    }

    /// Change the hourly budget while running (a change from the console, checked by
    /// [`crate::console_changes`]: 1 up to [`MAX_PER_HOUR`]). Nothing for a reviewer that is
    /// off. The spacing follows it ([`Self::effective_spacing_seconds`]).
    pub(crate) fn set_budget_per_hour(&mut self, max_per_hour: u32) {
        if self.mode != Mode::Off && (1..=MAX_PER_HOUR).contains(&max_per_hour) {
            self.budget.max_per_hour = max_per_hour;
        }
    }

    /// Put the scenario playbooks in shadow to these models; `false` when they are off (tests and
    /// embedding).
    pub(crate) fn set_playbook_models(
        &mut self,
        models: Box<dyn crate::opt_in_playbooks::PlaybookModels + Send>,
    ) -> bool {
        self.shadow.as_mut().map(|s| s.set_models(models)).is_some()
    }

    /// The site's review settings this reviewer was opened with.
    pub(crate) fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The adapter name for health's `model` member.
    pub(crate) fn model_label(&self) -> &'static str {
        if self.mode == Mode::Active { "configured_models" } else { "none" }
    }

    /// The `review` object of the health record.
    pub(crate) fn health(&self, manager: &Manager, now: Timestamp) -> serde_json::Value {
        let t = now.as_f64();
        let state = match self.mode {
            Mode::Off => "off",
            Mode::Fault(_) => "fault",
            Mode::Active if t < self.standing_back_until => "standing_back",
            Mode::Active => "active",
        };
        let mut out = serde_json::json!({
            "state": state,
            "call_seconds": self.settings.call_seconds,
            "fault": match self.mode { Mode::Fault(code) => Some(code), _ => None },
            "fault_detail": self.fault_detail,
            "model_service_named": self.models_given,
            "budget_per_hour": if self.mode == Mode::Off { 0 } else { self.budget.max_per_hour },
            "counter_scope": "since_start",
            "counts": self.counters,
            "profile_sha256": self.profile_sha256,
            "state_since": self.state_since(t),
        });
        if (self.playbook.is_some() || self.playbook_fault.is_some())
            && let serde_json::Value::Object(map) = &mut out
        {
            map.insert(
                "case_playbook".into(),
                serde_json::json!({
                    "form": spud_ai::case_review::BOOK, "fault": self.playbook_fault,
                    "running": self.playbook_job.as_ref().is_some_and(|j| !j.finished()), "qualification": "pending",
                    "states": playbook::counts(manager.queue.0.db()).ok()
                }),
            );
        }
        // Advice mode says so whatever the state; the qualified mode keeps health exactly as before.
        if self.settings.advice
            && let serde_json::Value::Object(map) = &mut out
        {
            map.insert("mode".into(), ReviewMode::Advice.code().into());
            map.insert("qualified".into(), false.into());
            map.insert("quiet_only".into(), self.settings.quiet_only.into());
        }
        // Only once a server has named a model: the record is otherwise exactly as before.
        if let (Some(served), serde_json::Value::Object(map)) = (&self.last_served_model, &mut out) {
            map.insert("last_served_model".into(), served.clone().into());
        }
        // Only with `[review.canary]`: the daily check cases, kept apart from every count above.
        if let (Some(checks), serde_json::Value::Object(map)) = (self.checks_health(manager, t), &mut out) {
            map.insert("check_cases".into(), checks);
        }
        // Only with `[ai_layers] enable_scenario_playbooks_shadow`.
        if let (Some(shadow), serde_json::Value::Object(map)) = (&self.shadow, &mut out) {
            map.insert("scenario_playbooks".into(), shadow.health());
        }
        if self.mode != Mode::Active {
            return out;
        }
        let read = || -> Result<serde_json::Value> {
            let conn = manager.queue.0.db();
            let calls_last_hour: i64 =
                conn.query_row("SELECT count(*) FROM live_review_calls WHERE at>?1", [t - 3600.0], |r| r.get(0))?;
            let counts = review_store::day_counts(conn, review_store::day_of(t))?;
            let get = |name: &str| counts.get(name).copied().unwrap_or(0);
            let mut outcomes = serde_json::Map::new();
            for o in review_store::OUTCOMES {
                outcomes.insert(o.to_owned(), get(&format!("outcome.{o}")).into());
            }
            let mut dispositions = serde_json::Map::new();
            for d in review_store::DISPOSITIONS {
                dispositions.insert(d.to_owned(), get(&format!("verdict.{d}")).into());
            }
            let answers = get("answers");
            let mut today = serde_json::json!({"by_outcome": outcomes, "verdicts_by_disposition": dispositions,
                          "answer_ms_mean": get("answer_ms_sum").checked_div(answers),
                          "answer_ms_longest": counts.get("answer_ms_max"),
                          "not_asked": review_store::not_asked_counts(&counts)});
            if let (serde_json::Value::Object(map), serde_json::Value::Object(more)) = (&mut today, review_store::answer_counts(&counts)) {
                map.extend(more);
            }
            // Counted by the closing step; not known while it is off.
            if let serde_json::Value::Object(map) = &mut today {
                let could = crate::closing::is_on(manager.closing_slot()).then(|| get(crate::closing::RULES_COULD_CLOSE));
                map.insert("rules_could_close".into(), serde_json::json!(could));
            }
            let mut found = serde_json::json!({
                "calls_last_hour": calls_last_hour,
                "calls_today": get("calls"),
                "today": today,
                "would_be_waiting": review_store::waiting(conn)?,
            });
            if self.settings.advice
                && let serde_json::Value::Object(map) = &mut found
            {
                // Ended cases waiting to be asked about, and the day's advice counts.
                let mut advice = review_store::advice_counts(&counts);
                if let serde_json::Value::Object(a) = &mut advice {
                    a.insert("waiting".into(), review_store::advice_waiting(conn)?.into());
                    a.insert("offer_errors".into(), get("advice_offer_errors").into());
                }
                map.insert("advice".into(), advice);
                if self.settings.behind_front {
                    map.insert("from_front".into(), review_store::from_front_counts(&counts));
                }
            }
            Ok(found)
        };
        if let serde_json::Value::Object(map) = &mut out {
            match read() {
                Ok(serde_json::Value::Object(more)) => map.extend(more),
                Ok(_) => {}
                Err(error) => {
                    map.insert("health_error".into(), error.code().into());
                }
            }
            map.insert("skips_since_start".into(), serde_json::json!(self.skips));
            map.insert(
                "permit".into(),
                match &self.look {
                    _ if !self.settings.quiet_only => serde_json::json!({"state": "not_used"}),
                    Some((at, look)) => serde_json::json!({
                        "state": look.refused.unwrap_or("granted"),
                        "age_seconds": look.age_seconds.map(f64::floor),
                        "quiet_for_seconds": look.quiet_for_seconds.map(f64::floor),
                        "checked_at": at,
                    }),
                    None => serde_json::json!({"state": "not_checked_yet"}),
                },
            );
            map.insert("last_call_at".into(), serde_json::json!(self.last_call_at));
            map.insert("call_running".into(), self.job.is_some().into());
            map.insert("cases_kept_waiting".into(), self.held.into());
            map.insert("failures_in_a_row".into(), self.failures_in_a_row.into());
            map.insert(
                "standing_back_until".into(),
                serde_json::json!((t < self.standing_back_until).then_some(self.standing_back_until)),
            );
            map.insert("last_error".into(), serde_json::json!(self.last_error));
            map.insert(
                "evidence_version".into(),
                serde_json::json!({
                    "asked": self.settings.evidence.number(),
                    "now": self.evidence_now(t).number(),
                }),
            );
            map.insert(
                "verdict_version".into(),
                serde_json::json!({
                    "asked": self.settings.asked.number(),
                    "now": self.version_now(t).number(),
                    "fallback_today": self.settings.asked == ContractVersion::V2 && self.version_now(t) == ContractVersion::V1,
                    "unsupported_in_a_row": self.unsupported_in_a_row,
                }),
            );
        }
        out
    }
}

/// Offer a case to line 3 in a savepoint of its own: a failure rolls back only the offer and is
/// counted in line 3's day counts (`offer_errors`).
fn offer_to_line3(tx: &spud_store::rusqlite::Connection, offer: &Line3Offer, t: f64) {
    let work = || -> Result<()> {
        // As the action step knew it when it decided the case (agent records are kept in another
        // store); not noted: not authenticated.
        let case_id = offer.event.get("event_id").and_then(Value::as_str).unwrap_or_default();
        let authenticated = crate::action_store::case_authenticated(tx, case_id)?;
        let o = crate::action_store::Offer {
            event: &offer.event,
            facts: offer.facts,
            named: offer.named,
            authenticated,
            opened: offer.opened,
            trigger: crate::action_store::Trigger::Line2,
        };
        crate::action_store::offer(tx, &o, t)
    };
    if tx.execute_batch("SAVEPOINT review_line3_offer").is_err() {
        return;
    }
    if work().is_ok() && tx.execute_batch("RELEASE review_line3_offer").is_ok() {
        return;
    }
    let _ = tx.execute_batch("ROLLBACK TO review_line3_offer; RELEASE review_line3_offer");
    let _ = crate::action_store::bump(tx, crate::action_store::day_of(t), "offer_errors", 1);
}

/// The number of the stored record that names a would-be case: kept on the row by this build;
/// for a row an older build wrote, its record when the case is not folded (then the record is
/// the one that names it), otherwise none.
fn would_be_named(row: &review_store::WouldBeRow) -> Option<i64> {
    row.named.or_else(|| row.record.filter(|_| !row.event.contains_key(crate::fold::FOLD_MEMBER)))
}

/// Claim one case by id inside the caller's transaction, as the work queue claims (its body is
/// checked against its digest first). `None` when it can no longer be claimed.
fn claim_in(
    tx: &spud_store::rusqlite::Connection,
    id: &str,
    now: f64,
    lease: u32,
) -> Result<Option<spud_core::queue::Claim>> {
    let row: Option<(String, String)> = tx
        .query_row(
            "SELECT body,body_digest FROM events WHERE id=?1 AND attempts<3 \
             AND (state='pending' OR (state='processing' AND lease_until<=?2))",
            params![id, now],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((text, digest)) = row else { return Ok(None) };
    let value = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT)
        .map_err(|e| Error::new(e.code()))?;
    if spud_proto::digest::digest_value(&value).as_str() != digest || value.get("event_id").and_then(Value::as_str) != Some(id) {
        return Err(Error::new("queue_evidence_integrity"));
    }
    let Value::Object(event) = value else { return Err(Error::new("invalid_queue_event")) };
    let token = spud_core::fsutil::uuid4_hex();
    let until = now + f64::from(lease);
    tx.execute(
        "UPDATE events SET state='processing',attempts=attempts+1,lease_token=?1,lease_until=?2,updated=?3 WHERE id=?4",
        params![token, until, now, id],
    )?;
    tx.execute("INSERT INTO counters VALUES('claims',1) ON CONFLICT(name) DO UPDATE SET value=value+1", [])?;
    Ok(Some(spud_core::queue::Claim { event, token, lease_until: until }))
}

/// End up to `max` cases nobody will ask about, as [`Manager::finish_unreviewed`] does, except
/// the cases in `keep`: oldest first, each decided by the closing step as it ends.
fn finish_unreviewed_except(
    manager: &mut Manager,
    keep: &std::collections::BTreeSet<String>,
    now: Timestamp,
    max: u32,
) -> Result<u32> {
    let t = now.as_f64();
    let result = object([
        ("status", "incomplete".into()),
        ("reason", "shadow_no_model".into()),
        ("source_alert_retained", true.into()),
        ("execution", "none".into()),
    ]);
    let ids: Vec<String> = {
        let limit = i64::from(max) + i64::try_from(keep.len()).unwrap_or(0);
        let mut statement = manager.queue.0.db().prepare(
            "SELECT id FROM events WHERE (state='pending' OR (state='processing' AND lease_until<=?1)) AND attempts<3 \
             ORDER BY created,id LIMIT ?2",
        )?;
        let rows = statement.query_map(params![t, limit], |r| r.get(0))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    let mut done = 0;
    for id in ids.iter().filter(|id| !keep.contains(*id)) {
        if done >= max {
            break;
        }
        let claim = {
            let tx = manager.queue.0.db_mut().immediate()?;
            let claim = claim_in(&tx, id, t, 120)?;
            tx.commit()?;
            claim
        };
        let Some(claim) = claim else { continue };
        crate::closing::finish(manager, &claim, &result, &[], now)?;
        done += 1;
    }
    Ok(done)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn budgets_and_legacy_multi_profile_configuration_fail_closed() -> Result<()> {
        assert!(Budget { spacing_seconds: 0, ..Default::default() }.validate().is_err());
        assert!(Budget { max_per_hour: 0, ..Default::default() }.validate().is_err());
        assert!(Budget { max_per_hour: MAX_PER_HOUR + 1, ..Default::default() }.validate().is_err());
        assert!(Budget { max_per_hour: MAX_PER_HOUR, ..Default::default() }.validate().is_ok());
        assert_eq!(MAX_PER_HOUR, 3_600);
        assert!(Budget { max_wait_seconds: 0, ..Default::default() }.validate().is_err());
        let config = spud_ai::profiles::Config::parse(spud_ai::profiles::DEFAULTS)?;
        let registry = Registry::new(config, &Qualifications::default(), "legacy")?;
        let result = spud_ai::inference::router::HttpReview::single_with_gate(
            registry,
            Role::Investigate,
            rustls::RootCertStore::empty(),
            None,
        );
        assert_eq!(result.err().map(|e| e.code()), Some("live_model_single_call_budget"));
        Ok(())
    }

    /// A stand-back stored by a clock since set back holds no call up, in either mode.
    #[test]
    fn a_stand_back_far_ahead_of_now_is_over() {
        let state = tempfile::Builder::new()
            .prefix("shadow-manager-review-")
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()
            .unwrap();
        let mut manager = Manager::open_shadow_live(state.path(), Default::default()).unwrap();
        for advice in [false, true] {
            review_store::prepare(manager.queue.0.db()).unwrap();
            review_store::prepare_advice(manager.queue.0.db()).unwrap();
            for (until, kept) in [(1_000.0 + STAND_BACK_SECONDS, 1_000.0 + STAND_BACK_SECONDS), (90_000.0, 1_000.0)] {
                let mut reviewer = Reviewer::off(true, Settings { advice, ..Settings::default() });
                reviewer.mode = Mode::Active;
                reviewer.standing_back_until = until;
                reviewer.pass(&mut manager, Timestamp::from_secs(1_000).unwrap(), false, false, false, false).unwrap();
                assert_eq!(reviewer.standing_back_until, kept, "{advice}");
            }
        }
    }

    #[test]
    fn the_spacing_follows_the_hourly_number_and_is_unchanged_at_120_and_below() {
        let at = |max_per_hour| Budget { max_per_hour, ..Default::default() }.effective_spacing_seconds();
        assert_eq!(Budget::default().spacing_seconds, 30);
        assert_eq!(at(20), 30, "at 20 an hour the site's 30 seconds hold");
        assert_eq!(at(120), 30, "3600 / 120 = 30: exactly as before");
        assert_eq!(at(600), 6);
        assert_eq!(at(3_600), 1);
        assert_eq!(at(0), 30, "never divides by zero, never above the site's spacing");
        assert_eq!(Budget { spacing_seconds: 10, max_per_hour: 20, ..Default::default() }.effective_spacing_seconds(), 10);
    }

    #[test]
    fn the_review_section_is_checked_and_off_by_default() {
        let parse = |text: &str| toml::from_str::<ReviewSection>(text).map_err(|_| "parse".to_owned()).and_then(|s| s.validate().map(|()| s));
        let off = parse("").unwrap();
        assert_eq!(off, ReviewSection::default());
        assert_eq!((off.max_per_hour, off.permit_max_age_seconds, off.quiet_seconds), (0, 180, 180));
        assert!(off.permit().is_none());
        let on = parse("max_per_hour = 20\npermit_file = \"/run/example/model-permit.json\"").unwrap();
        assert_eq!(parse("max_per_hour = 3600\npermit_file = \"/run/example/model-permit.json\"").unwrap().max_per_hour, MAX_PER_HOUR);
        assert_eq!(on.permit().unwrap().max_age_seconds, 180);
        for bad in [
            "max_per_hour = 3601",
            "permit_max_age_seconds = 29",
            "permit_max_age_seconds = 901",
            "quiet_seconds = 3601",
            "permit_file = \"relative/permit.json\"",
            "unknown = 1",
            "evidence_version = 0",
            "evidence_version = 3",
            "evidence_version = 2",
            "verdict_version = 1\nevidence_version = 2",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert_eq!(off.evidence_version(), EvidenceVersion::V1, "absent: version 1");
        let v2 = parse("verdict_version = 2\nevidence_version = 2").unwrap();
        assert_eq!((v2.contract_version(), v2.evidence_version()), (ContractVersion::V2, EvidenceVersion::V2));
        assert_eq!(
            toml::from_str::<ReviewSection>("evidence_version = 2").unwrap().validate().unwrap_err(),
            "review.evidence_version: needs_verdict_version_2"
        );
    }

    #[test]
    fn the_review_mode_is_qualified_when_absent_and_advice_only_when_named() {
        let parse = |text: &str| toml::from_str::<ReviewSection>(text).ok().filter(|s| s.validate().is_ok());
        assert_eq!(parse("").unwrap().mode, ReviewMode::Qualified);
        assert_eq!(parse("mode = \"qualified\"").unwrap(), ReviewSection::default(), "the same as absent");
        assert_eq!(parse("mode = \"advice\"").unwrap().mode, ReviewMode::Advice);
        for bad in ["mode = \"other\"", "mode = \"Advice\"", "mode = 1", "mode = \"\""] {
            assert!(parse(bad).is_none(), "{bad}");
        }
        assert_eq!((ReviewMode::Qualified.code(), ReviewMode::Advice.code()), ("qualified", "advice"));
    }

    #[test]
    fn quiet_only_is_true_when_absent_and_false_only_in_advice() {
        let parse = |text: &str| toml::from_str::<ReviewSection>(text).map_err(|_| "parse".to_owned()).and_then(|s| s.validate().map(|()| s));
        assert!(parse("").unwrap().quiet_only, "absent: true");
        assert_eq!(parse("quiet_only = true").unwrap(), ReviewSection::default(), "the same as absent");
        let advice = parse("mode = \"advice\"\nquiet_only = false\nmax_per_hour = 20").unwrap();
        assert_eq!((advice.mode, advice.quiet_only, advice.permit()), (ReviewMode::Advice, false, None));
        for bad in ["quiet_only = false", "mode = \"qualified\"\nquiet_only = false", "quiet_only = \"no\""] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert_eq!(parse("mode = \"qualified\"\nquiet_only = false").unwrap_err(), "review.quiet_only: only_in_advice");
        assert_eq!(parse("quiet_only = false").unwrap_err(), "review.quiet_only: only_in_advice");
    }
}
