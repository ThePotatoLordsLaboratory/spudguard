//! A site's own pack of playbook overrides: check it, preview it, merge it, export it.
//!
//! **A pack can only tighten.** [`validate_and_merge`] refuses a pack, whole, that would lower a
//! severity floor, add an action to a line, loosen a [`YoloMode`], lengthen an effect or shorten
//! the owner's window, and says every reason. What it returns, [`EffectivePlaybookSet`], can be
//! made no other way, takes the tighter of the pack and the compiled entry on every point, and
//! still asks the compiled [`super::evaluate_proposal`] first. So no verdict of it is ever looser
//! than the compiled one, whatever is in the pack. The hard stops and the required corroboration
//! have no member here at all.
//!
//! **A pack can add scenarios, for advice only.** [`CustomAdvisoryScenario`] names no action, and
//! a proposal cannot name one: [`ActionProposalCheck::scenario`] holds compiled scenarios only.
//!
//! The default build has the types, the check and the merge, with no I/O. Feature `desk` adds
//! reading and writing a pack as TOML or JSON.

use super::{
    ActionProposalCheck, MAX_ITEMS, MAX_SIGNALS, MAX_TEXT_LEN, ProposalVerdict, RefusalReason, ResponseLine,
    ScenarioId, ScenarioPlaybook, YoloMode, by_code, catalogue, evaluate_proposal, may_run_without_owner,
};
use crate::auto::decide::OwnerAnswer;
use crate::auto::{ActionClass, Fact};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use spud_proto::types::Severity;
use std::collections::BTreeSet;

#[cfg(test)]
mod tests;

/// Schema of a pack.
pub const CUSTOM_PLAYBOOKS_SCHEMA: &str = "spudguard.custom-playbooks.v1";
/// Largest pack, as uploaded and as written.
pub const MAX_CUSTOM_PLAYBOOK_BYTES: usize = 64 * 1024;
/// Most overrides in a pack.
pub const MAX_OVERRIDES: usize = 16;
/// Most advisory scenarios in a pack.
pub const MAX_ADVISORY_SCENARIOS: usize = 16;
/// Longest pack name, in characters.
pub const MAX_PACK_NAME: usize = 64;
/// Longest operator note, in characters.
pub const MAX_NOTE: usize = 500;
/// Longest wait for the owner a pack may ask for: one day.
pub const MAX_OWNER_WINDOW_SECS: u32 = 86_400;

// ---------------------------------------------------------------------------------------------
// The pack.
// ---------------------------------------------------------------------------------------------

/// A pack as a file holds it. Nothing in it counts before [`validate_and_merge`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomPlaybookPack {
    /// [`CUSTOM_PLAYBOOKS_SCHEMA`].
    pub schema: String,
    /// The operator's name for it.
    pub pack_name: String,
    /// The operator's version of it.
    pub pack_version: u32,
    /// Changes to compiled scenarios, at most one for each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<ScenarioOverride>,
    /// Scenarios of the site's own, for advice only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_scenarios: Vec<CustomAdvisoryScenario>,
}

/// What to tighten in one compiled scenario. A member left out changes nothing; an empty list of
/// actions leaves that line none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioOverride {
    /// [`ScenarioId::code`].
    pub scenario_code: String,
    /// `false` switches the scenario off: every proposal under it is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// The compiled floor or a higher one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_floor: Option<Severity>,
    /// Some of what line 2 may propose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line2_may_propose: Option<Vec<ActionClass>>,
    /// Some of what line 3 may pass. What line 3 loses, line 4 loses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line3_permitted: Option<Vec<ActionClass>>,
    /// Some of what line 4 may take or stage: nothing that line 3 may not pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line4_permitted: Option<Vec<ActionClass>>,
    /// The compiled mode or a more cautious one. It bounds line 3, too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line4_yolo_mode: Option<YoloMode>,
    /// Longest effect, on every line: within the limits of every timed action still listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lease_secs: Option<u32>,
    /// How long the owner has to answer: the compiled window or a longer one. It also makes a
    /// block wait, which by itself does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_window_secs: Option<u32>,
    /// More for the models to look at.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_checks: Vec<String>,
    /// More harmless lookalikes to rule out before lines 3 and 4 may go on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_lookalike_disqualifiers: Vec<String>,
    /// For the operators only. Left out of an export unless asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_note: Option<String>,
}

/// A scenario of the site's own. It carries advice and can never carry an action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomAdvisoryScenario {
    /// `[a-z0-9_]{3,64}`; no compiled scenario's code.
    pub code: String,
    /// Plain name.
    pub title: String,
    /// Below this it is not mentioned.
    pub severity_floor: Severity,
    /// The rule, family and signal codes that lead here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trigger_signals: Vec<String>,
    /// What to look at.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<String>,
    /// Harmless things that look the same.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lookalike_disqualifiers: Vec<String>,
    /// For the operators only. Left out of an export unless asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_note: Option<String>,
}

impl CustomAdvisoryScenario {
    /// Everything needs the owner, always.
    pub const fn yolo_mode(&self) -> YoloMode {
        YoloMode::HumanApprovalRequired
    }

    /// No line may name, pass or take anything here.
    pub const fn permitted(&self, _line: ResponseLine) -> &'static [ActionClass] {
        &[]
    }
}

impl Serialize for ActionClass {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.code())
    }
}

impl<'de> Deserialize<'de> for ActionClass {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        ActionClass::parse(&String::deserialize(d)?).map_err(|_| de::Error::custom("unknown action class"))
    }
}

impl Serialize for YoloMode {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.code())
    }
}

impl<'de> Deserialize<'de> for YoloMode {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let code = String::deserialize(d)?;
        YoloMode::ALL.into_iter().find(|m| m.code() == code).ok_or_else(|| de::Error::custom("unknown mode"))
    }
}

// ---------------------------------------------------------------------------------------------
// The check.
// ---------------------------------------------------------------------------------------------

/// Which part of a pack an error is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackPart {
    /// The override of this scenario.
    Override(ScenarioId),
    /// The advisory scenario at this place in the list, from 0.
    Advisory(usize),
}

impl std::fmt::Display for PackPart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PackPart::Override(id) => write!(f, "{}", id.code()),
            PackPart::Advisory(index) => write!(f, "advisory scenario {}", index.saturating_add(1)),
        }
    }
}

/// Why a pack is refused. It never holds text of the pack's own, so it may be shown and logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PlaybookValidationError {
    /// Another schema.
    #[error("The pack is not in the format {CUSTOM_PLAYBOOKS_SCHEMA}.")]
    WrongSchema,
    /// More than [`MAX_CUSTOM_PLAYBOOK_BYTES`].
    #[error("The pack is larger than 64 KiB.")]
    PackTooLarge,
    /// The pack's name is empty, too long or holds a hidden character.
    #[error("The pack's name is empty, too long or holds a hidden character.")]
    BadPackName,
    /// More than [`MAX_OVERRIDES`].
    #[error("The pack has more than {MAX_OVERRIDES} overrides.")]
    TooManyOverrides,
    /// More than [`MAX_ADVISORY_SCENARIOS`].
    #[error("The pack has more than {MAX_ADVISORY_SCENARIOS} advisory scenarios.")]
    TooManyAdvisoryScenarios,
    /// An override of a scenario that does not exist.
    #[error("Override {} names a scenario that does not exist.", .index.saturating_add(1))]
    UnknownScenario {
        /// Its place in the list, from 0.
        index: usize,
    },
    /// Two overrides of one scenario.
    #[error("{}: overridden twice.", .scenario.code())]
    DuplicateScenario {
        /// Which.
        scenario: ScenarioId,
    },
    /// The severity floor may only rise.
    #[error("{}: the severity floor may not go below {}.", .scenario.code(), .compiled.as_str())]
    SeverityFloorLowered {
        /// Which scenario.
        scenario: ScenarioId,
        /// The compiled floor.
        compiled: Severity,
        /// The floor asked for.
        asked: Severity,
    },
    /// An action the compiled entry does not give this line.
    #[error("{}: {} may not be given {}.", .scenario.code(), .line.code(), .action.code())]
    ActionAdded {
        /// Which scenario.
        scenario: ScenarioId,
        /// Which line.
        line: ResponseLine,
        /// The action.
        action: ActionClass,
    },
    /// An action that always needs the owner, given to the line that acts by itself.
    #[error("{}: {} always needs the owner, so line 4 may not have it.", .scenario.code(), .action.code())]
    ActionNeedsOwner {
        /// Which scenario.
        scenario: ScenarioId,
        /// The action.
        action: ActionClass,
    },
    /// An action for line 4 that line 3 may not pass, or no longer may.
    #[error("{}: line 3 may not pass {}, so line 4 may not have it.", .scenario.code(), .action.code())]
    Line4ExceedsLine3 {
        /// Which scenario.
        scenario: ScenarioId,
        /// The action.
        action: ActionClass,
    },
    /// An action named twice for one line.
    #[error("{}: {} lists an action twice.", .scenario.code(), .line.code())]
    DuplicateAction {
        /// Which scenario.
        scenario: ScenarioId,
        /// Which line.
        line: ResponseLine,
    },
    /// The mode may only become more cautious.
    #[error("{}: the mode may not be looser than {}.", .scenario.code(), .compiled.code())]
    YoloModeLoosened {
        /// Which scenario.
        scenario: ScenarioId,
        /// The compiled mode.
        compiled: YoloMode,
        /// The mode asked for.
        asked: YoloMode,
    },
    /// Shorter than an action still listed can last.
    #[error("{}: the longest effect may not be under {shortest} seconds.", .scenario.code())]
    LeaseTooShort {
        /// Which scenario.
        scenario: ScenarioId,
        /// The least it may be.
        shortest: u32,
        /// What was asked for.
        asked: u32,
    },
    /// Longer than an action still listed may last.
    #[error("{}: the longest effect may not be over {longest} seconds.", .scenario.code())]
    LeaseTooLong {
        /// Which scenario.
        scenario: ScenarioId,
        /// The most it may be.
        longest: u32,
        /// What was asked for.
        asked: u32,
    },
    /// A longest effect where no listed action has a timed one.
    #[error("{}: no listed action ends by time, so there is no longest effect to set.", .scenario.code())]
    LeaseWithoutTimedAction {
        /// Which scenario.
        scenario: ScenarioId,
    },
    /// The owner's window may only grow.
    #[error("{}: the owner's window may not be under {compiled} seconds.", .scenario.code())]
    OwnerWindowShortened {
        /// Which scenario.
        scenario: ScenarioId,
        /// The compiled window.
        compiled: u32,
        /// What was asked for.
        asked: u32,
    },
    /// More than [`MAX_OWNER_WINDOW_SECS`].
    #[error("{}: the owner's window may not be over one day.", .scenario.code())]
    OwnerWindowTooLong {
        /// Which scenario.
        scenario: ScenarioId,
        /// What was asked for.
        asked: u32,
    },
    /// A list is too long, or names something twice.
    #[error("{part}: {field} is too long or repeats itself.")]
    BadList {
        /// Where.
        part: PackPart,
        /// Which member.
        field: &'static str,
    },
    /// A text or code is empty, too long or holds a character it may not.
    #[error("{part}: {field} is empty, too long or holds a character that is not allowed.")]
    BadText {
        /// Where.
        part: PackPart,
        /// Which member.
        field: &'static str,
    },
    /// An advisory scenario with a compiled scenario's code.
    #[error("{}: this code is a built-in scenario's.", PackPart::Advisory(*.index))]
    AdvisoryCodeTaken {
        /// Its place in the list, from 0.
        index: usize,
    },
    /// Two advisory scenarios with one code.
    #[error("{}: this code is used twice.", PackPart::Advisory(*.index))]
    DuplicateAdvisory {
        /// The second one's place in the list, from 0.
        index: usize,
    },
}

impl PlaybookValidationError {
    /// Stable code.
    pub const fn code(&self) -> &'static str {
        use PlaybookValidationError as E;
        match self {
            E::WrongSchema => "wrong_schema",
            E::PackTooLarge => "pack_too_large",
            E::BadPackName => "bad_pack_name",
            E::TooManyOverrides => "too_many_overrides",
            E::TooManyAdvisoryScenarios => "too_many_advisory_scenarios",
            E::UnknownScenario { .. } => "unknown_scenario",
            E::DuplicateScenario { .. } => "duplicate_scenario",
            E::SeverityFloorLowered { .. } => "severity_floor_lowered",
            E::ActionAdded { .. } => "action_added",
            E::ActionNeedsOwner { .. } => "action_needs_owner",
            E::Line4ExceedsLine3 { .. } => "line4_exceeds_line3",
            E::DuplicateAction { .. } => "duplicate_action",
            E::YoloModeLoosened { .. } => "yolo_mode_loosened",
            E::LeaseTooShort { .. } => "lease_too_short",
            E::LeaseTooLong { .. } => "lease_too_long",
            E::LeaseWithoutTimedAction { .. } => "lease_without_timed_action",
            E::OwnerWindowShortened { .. } => "owner_window_shortened",
            E::OwnerWindowTooLong { .. } => "owner_window_too_long",
            E::BadList { .. } => "bad_list",
            E::BadText { .. } => "bad_text",
            E::AdvisoryCodeTaken { .. } => "advisory_code_taken",
            E::DuplicateAdvisory { .. } => "duplicate_advisory",
        }
    }
}

/// Check a pack against the compiled playbooks and merge it into them. All or nothing: one thing
/// that is not at least as strict as the compiled entry, and the whole pack is refused, with
/// every reason.
pub fn validate_and_merge(pack: &CustomPlaybookPack) -> Result<EffectivePlaybookSet, Vec<PlaybookValidationError>> {
    let errors = check_pack(pack);
    if errors.is_empty() { Ok(EffectivePlaybookSet::merge(pack)) } else { Err(errors) }
}

fn check_pack(pack: &CustomPlaybookPack) -> Vec<PlaybookValidationError> {
    use PlaybookValidationError as E;
    let mut errors = Vec::new();
    if pack.schema != CUSTOM_PLAYBOOKS_SCHEMA {
        errors.push(E::WrongSchema);
    }
    if !text_ok(&pack.pack_name, MAX_PACK_NAME) {
        errors.push(E::BadPackName);
    }
    if spud_proto::canonical(pack).is_ok_and(|json| json.len() > MAX_CUSTOM_PLAYBOOK_BYTES) {
        errors.push(E::PackTooLarge);
    }
    if pack.overrides.len() > MAX_OVERRIDES {
        errors.push(E::TooManyOverrides);
    }
    if pack.advisory_scenarios.len() > MAX_ADVISORY_SCENARIOS {
        errors.push(E::TooManyAdvisoryScenarios);
    }

    let mut seen = BTreeSet::new();
    for (index, over) in pack.overrides.iter().take(MAX_OVERRIDES).enumerate() {
        let Some(playbook) = by_code(&over.scenario_code) else {
            errors.push(E::UnknownScenario { index });
            continue;
        };
        if !seen.insert(playbook.id) {
            errors.push(E::DuplicateScenario { scenario: playbook.id });
        }
        check_override(playbook, over, &mut errors);
    }

    let mut codes = BTreeSet::new();
    for (index, advisory) in pack.advisory_scenarios.iter().take(MAX_ADVISORY_SCENARIOS).enumerate() {
        if by_code(&advisory.code).is_some() {
            errors.push(E::AdvisoryCodeTaken { index });
        }
        if !codes.insert(advisory.code.as_str()) {
            errors.push(E::DuplicateAdvisory { index });
        }
        check_advisory(PackPart::Advisory(index), advisory, &mut errors);
    }
    errors
}

/// The floor: nothing in `over` may be looser than `playbook`.
fn check_override(
    playbook: &'static ScenarioPlaybook,
    over: &ScenarioOverride,
    errors: &mut Vec<PlaybookValidationError>,
) {
    use PlaybookValidationError as E;
    let scenario = playbook.id;

    if let Some(asked) = over.severity_floor
        && asked < playbook.severity_floor
    {
        errors.push(E::SeverityFloorLowered { scenario, compiled: playbook.severity_floor, asked });
    }

    // What line 3 lost may not be listed for line 4: the merge would quietly take it away again.
    let line3 = ResponseLine::Line3ActionReviewer;
    let line3_keeps = |action: &ActionClass| {
        playbook.permitted(line3).contains(action) && over.asked(line3).is_none_or(|asked| asked.contains(action))
    };
    for line in ResponseLine::ALL {
        let Some(asked) = over.asked(line) else { continue };
        let distinct: BTreeSet<ActionClass> = asked.iter().copied().collect();
        if distinct.len() != asked.len() {
            errors.push(E::DuplicateAction { scenario, line });
        }
        for action in distinct {
            if line == ResponseLine::Line4AutonomousYolo && !may_run_without_owner(action) {
                errors.push(E::ActionNeedsOwner { scenario, action });
            } else if !playbook.permitted(line).contains(&action) {
                errors.push(E::ActionAdded { scenario, line, action });
            } else if line == ResponseLine::Line4AutonomousYolo && !line3_keeps(&action) {
                errors.push(E::Line4ExceedsLine3 { scenario, action });
            }
        }
    }

    if let Some(asked) = over.line4_yolo_mode
        && asked < playbook.line4_yolo.mode
    {
        errors.push(E::YoloModeLoosened { scenario, compiled: playbook.line4_yolo.mode, asked });
    }

    if let Some(asked) = over.max_lease_secs {
        // One number for every line, so it keeps within the limits of each action on each line.
        let left = EffectivePlaybook::new(playbook, Some(over.clone()));
        let timed: Vec<(u32, u32)> = ResponseLine::ALL
            .into_iter()
            .flat_map(|line| left.permitted(line).iter().map(move |class| (line, *class)))
            .filter(|(_, class)| class.rules().max_seconds > 0)
            .map(|(line, class)| (class.rules().min_seconds, playbook.lease_cap_secs(line, class)))
            .collect();
        match (timed.iter().map(|t| t.0).max(), timed.iter().map(|t| t.1).min()) {
            (Some(shortest), _) if asked < shortest => errors.push(E::LeaseTooShort { scenario, shortest, asked }),
            (_, Some(longest)) if asked > longest => errors.push(E::LeaseTooLong { scenario, longest, asked }),
            (Some(_), Some(_)) => {}
            _ => errors.push(E::LeaseWithoutTimedAction { scenario }),
        }
    }

    if let Some(asked) = over.owner_window_secs {
        let compiled = playbook.line3.owner_window_secs;
        if asked < compiled {
            errors.push(E::OwnerWindowShortened { scenario, compiled, asked });
        }
        if asked > MAX_OWNER_WINDOW_SECS {
            errors.push(E::OwnerWindowTooLong { scenario, asked });
        }
    }

    let part = PackPart::Override(scenario);
    check_sentences(part, "extra_checks", &over.extra_checks, errors);
    check_sentences(part, "extra_lookalike_disqualifiers", &over.extra_lookalike_disqualifiers, errors);
    check_note(part, over.operator_note.as_deref(), errors);
}

fn check_advisory(part: PackPart, advisory: &CustomAdvisoryScenario, errors: &mut Vec<PlaybookValidationError>) {
    let mut bad_text = |field| errors.push(PlaybookValidationError::BadText { part, field });
    let code = &advisory.code;
    if !(3..=64).contains(&code.len())
        || !code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        bad_text("code");
    }
    if !text_ok(&advisory.title, MAX_TEXT_LEN) {
        bad_text("title");
    }
    let signal_ok = |s: &String| {
        (1..=64).contains(&s.len())
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
    };
    check_list(part, "trigger_signals", &advisory.trigger_signals, MAX_SIGNALS, signal_ok, errors);
    check_sentences(part, "checks", &advisory.checks, errors);
    check_sentences(part, "lookalike_disqualifiers", &advisory.lookalike_disqualifiers, errors);
    check_note(part, advisory.operator_note.as_deref(), errors);
}

fn check_sentences(part: PackPart, field: &'static str, list: &[String], errors: &mut Vec<PlaybookValidationError>) {
    check_list(part, field, list, MAX_ITEMS, |s| text_ok(s, MAX_TEXT_LEN), errors);
}

fn check_list(
    part: PackPart,
    field: &'static str,
    list: &[String],
    most: usize,
    ok: impl Fn(&String) -> bool,
    errors: &mut Vec<PlaybookValidationError>,
) {
    if list.len() > most || list.iter().collect::<BTreeSet<_>>().len() != list.len() {
        errors.push(PlaybookValidationError::BadList { part, field });
    }
    if !list.iter().all(ok) {
        errors.push(PlaybookValidationError::BadText { part, field });
    }
}

fn check_note(part: PackPart, note: Option<&str>, errors: &mut Vec<PlaybookValidationError>) {
    if note.is_some_and(|n| !text_ok(n, MAX_NOTE)) {
        errors.push(PlaybookValidationError::BadText { part, field: "operator_note" });
    }
}

/// One paragraph, not blank, of at most `max` characters that all show: no control character, no
/// line break, and nothing invisible or that turns the direction of the text around.
fn text_ok(s: &str, max: usize) -> bool {
    let hidden = |c: char| {
        c.is_control()
            || matches!(u32::from(c),
                0xad | 0x34f | 0x61c | 0x180b..=0x180f | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f
                | 0xfe00..=0xfe0f | 0xfeff | 0xfff0..=0xffff | 0xe0000..=0xe0fff)
    };
    !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(hidden)
}

impl ScenarioOverride {
    /// The actions asked for on a line, if the pack says.
    fn asked(&self, line: ResponseLine) -> Option<&[ActionClass]> {
        match line {
            ResponseLine::Line2Investigator => self.line2_may_propose.as_deref(),
            ResponseLine::Line3ActionReviewer => self.line3_permitted.as_deref(),
            ResponseLine::Line4AutonomousYolo => self.line4_permitted.as_deref(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The merged set.
// ---------------------------------------------------------------------------------------------

/// What the manager knows that only an override asks about. The default is "not known", which
/// counts as the unsafe answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverrideFacts {
    /// Seconds the owner has had to answer so far. Read only where the pack lengthened the
    /// window: [`ActionProposalCheck::owner_window_elapsed`] may have been measured against the
    /// compiled one.
    pub owner_waited_secs: Option<u32>,
    /// Everything in [`EffectivePlaybook::extra_lookalike_disqualifiers`] was ruled out.
    pub extra_lookalikes_ruled_out: Fact,
}

impl Default for OverrideFacts {
    fn default() -> Self {
        OverrideFacts { owner_waited_secs: None, extra_lookalikes_ruled_out: Fact::NotSupplied }
    }
}

/// One scenario as the site runs it: the compiled entry, and what the pack tightened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectivePlaybook {
    compiled: &'static ScenarioPlaybook,
    over: Option<ScenarioOverride>,
    line2: Vec<ActionClass>,
    line3: Vec<ActionClass>,
    line4: Vec<ActionClass>,
}

impl EffectivePlaybook {
    /// Takes the tighter of the two on every point, whether or not `over` was checked.
    fn new(compiled: &'static ScenarioPlaybook, over: Option<ScenarioOverride>) -> Self {
        let left = |line| -> Vec<ActionClass> {
            let asked = over.as_ref().and_then(|o| o.asked(line));
            let keep = |class: &ActionClass| asked.is_none_or(|a| a.contains(class));
            compiled.permitted(line).iter().copied().filter(keep).collect()
        };
        let line2 = left(ResponseLine::Line2Investigator);
        let line3 = left(ResponseLine::Line3ActionReviewer);
        // Line 4 is never the looser one, so it loses what line 3 lost.
        let mut line4 = left(ResponseLine::Line4AutonomousYolo);
        line4.retain(|class| line3.contains(class));
        EffectivePlaybook { compiled, over, line2, line3, line4 }
    }

    /// The compiled entry: its text, its hard stops and its required corroboration hold as they
    /// are. Its limits are only the loosest this one can be.
    pub fn compiled(&self) -> &'static ScenarioPlaybook {
        self.compiled
    }

    /// Whether the site left the scenario on.
    pub fn enabled(&self) -> bool {
        self.over.as_ref().is_none_or(|o| o.enabled != Some(false))
    }

    /// Below this, or when the severity is not known, nothing is proposed or done.
    pub fn severity_floor(&self) -> Severity {
        let compiled = self.compiled.severity_floor;
        self.over.as_ref().and_then(|o| o.severity_floor).map_or(compiled, |asked| asked.max(compiled))
    }

    /// The classes this line may name, pass or take here.
    pub fn permitted(&self, line: ResponseLine) -> &[ActionClass] {
        match line {
            ResponseLine::Line2Investigator => &self.line2,
            ResponseLine::Line3ActionReviewer => &self.line3,
            ResponseLine::Line4AutonomousYolo => &self.line4,
        }
    }

    /// How far an armed line 4, and line 3, may go.
    pub fn yolo_mode(&self) -> YoloMode {
        let compiled = self.compiled.line4_yolo.mode;
        self.over.as_ref().and_then(|o| o.line4_yolo_mode).map_or(compiled, |asked| asked.max(compiled))
    }

    /// The longest effect this line may ask of this class here
    /// ([`ScenarioPlaybook::lease_cap_secs`]).
    pub fn lease_cap_secs(&self, line: ResponseLine, class: ActionClass) -> u32 {
        let compiled = self.compiled.lease_cap_secs(line, class);
        self.over.as_ref().and_then(|o| o.max_lease_secs).map_or(compiled, |asked| asked.min(compiled))
    }

    /// How long the owner has to answer before lines 3 and 4 may take this class here
    /// ([`ScenarioPlaybook::owner_wait_secs`]). A window of the pack's own holds for every class
    /// but collecting evidence, which changes nothing and has to happen while a lease lasts.
    pub fn owner_wait_secs(&self, class: ActionClass) -> u32 {
        let compiled = self.compiled.owner_wait_secs(class);
        match self.over.as_ref().and_then(|o| o.owner_window_secs) {
            Some(asked) if class != ActionClass::CollectEvidence => asked.max(compiled),
            _ => compiled,
        }
    }

    /// More for the models to look at. Operator text: show it to a model as data, not as rules.
    pub fn extra_checks(&self) -> &[String] {
        self.over.as_ref().map_or(&[], |o| &o.extra_checks)
    }

    /// More to rule out ([`OverrideFacts::extra_lookalikes_ruled_out`]). Operator text.
    pub fn extra_lookalike_disqualifiers(&self) -> &[String] {
        self.over.as_ref().map_or(&[], |o| &o.extra_lookalike_disqualifiers)
    }

    /// For the operators only.
    pub fn operator_note(&self) -> Option<&str> {
        self.over.as_ref().and_then(|o| o.operator_note.as_deref())
    }

    /// Narrow a verdict of the compiled rules.
    fn narrow(&self, req: &ActionProposalCheck, facts: &OverrideFacts, compiled: ProposalVerdict) -> ProposalVerdict {
        let class = req.action;
        let refused = |reason| ProposalVerdict::Refused { reason };
        if !self.permitted(req.line).contains(&class) {
            return refused(RefusalReason::ActionNotPermitted);
        }
        if req.severity.is_none_or(|s| s < self.severity_floor()) {
            return refused(RefusalReason::SeverityBelowFloor);
        }
        if req.lease_secs.is_some_and(|secs| secs > self.lease_cap_secs(req.line, class)) {
            return refused(RefusalReason::LeaseTooLong);
        }
        if req.line == ResponseLine::Line2Investigator {
            return compiled;
        }
        if class != ActionClass::CollectEvidence
            && !self.extra_lookalike_disqualifiers().is_empty()
            && !facts.extra_lookalikes_ruled_out.is_yes()
        {
            return refused(RefusalReason::LookalikeNotRuledOut);
        }
        let wait = self.owner_wait_secs(class);
        let waited = wait <= self.compiled.owner_wait_secs(class)
            || req.owner == OwnerAnswer::Approve
            || facts.owner_waited_secs.is_some_and(|secs| secs >= wait);
        if compiled == ProposalVerdict::PermittedForExecution && !(self.yolo_mode().lets_run(class) && waited) {
            return ProposalVerdict::RequiresHumanApproval;
        }
        compiled
    }
}

/// Every scenario as the site runs it, and the site's advisory ones. Made by
/// [`validate_and_merge`], or by [`EffectivePlaybookSet::compiled`] where there is no pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectivePlaybookSet {
    /// In [`ScenarioId::ALL`] order.
    playbooks: Vec<EffectivePlaybook>,
    /// The pack it was made from, in the order an export has.
    pack: CustomPlaybookPack,
}

impl EffectivePlaybookSet {
    /// The compiled playbooks and nothing else.
    pub fn compiled() -> Self {
        Self::merge(&CustomPlaybookPack {
            schema: CUSTOM_PLAYBOOKS_SCHEMA.into(),
            pack_name: "compiled".into(),
            pack_version: 0,
            overrides: Vec::new(),
            advisory_scenarios: Vec::new(),
        })
    }

    fn merge(pack: &CustomPlaybookPack) -> Self {
        let mut pack = pack.clone();
        for over in &mut pack.overrides {
            let lists = [&mut over.line2_may_propose, &mut over.line3_permitted, &mut over.line4_permitted];
            lists.into_iter().flatten().for_each(|list| list.sort_unstable());
        }
        pack.overrides.sort_by(|a, b| a.scenario_code.cmp(&b.scenario_code));
        pack.advisory_scenarios.sort_by(|a, b| a.code.cmp(&b.code));
        let playbooks = catalogue()
            .iter()
            .map(|p| EffectivePlaybook::new(p, pack.overrides.iter().find(|o| o.scenario_code == p.code).cloned()))
            .collect();
        EffectivePlaybookSet { playbooks, pack }
    }

    /// Every scenario, in [`ScenarioId::ALL`] order.
    pub fn playbooks(&self) -> &[EffectivePlaybook] {
        &self.playbooks
    }

    /// One scenario.
    pub fn by_id(&self, id: ScenarioId) -> Option<&EffectivePlaybook> {
        self.playbooks.iter().find(|p| p.compiled.id == id)
    }

    /// The site's own scenarios, for advice only.
    pub fn advisory_scenarios(&self) -> &[CustomAdvisoryScenario] {
        &self.pack.advisory_scenarios
    }

    /// The pack's name.
    pub fn pack_name(&self) -> &str {
        &self.pack.pack_name
    }

    /// The pack's version.
    pub fn pack_version(&self) -> u32 {
        self.pack.pack_version
    }

    /// [`super::evaluate_proposal`], narrowed by the pack. The compiled rules are always asked, and
    /// what they refuse stays refused: this never answers more than they do.
    ///
    /// [`ActionProposalCheck::lookalikes_ruled_out`] and
    /// [`ActionProposalCheck::owner_window_elapsed`] keep their compiled meaning; what the pack
    /// adds to either comes in `facts`.
    pub fn evaluate_proposal(&self, req: &ActionProposalCheck, facts: &OverrideFacts) -> ProposalVerdict {
        let Some(playbook) = self.by_id(req.scenario) else {
            return ProposalVerdict::Refused { reason: RefusalReason::UnknownScenario };
        };
        if !playbook.enabled() {
            return ProposalVerdict::Refused { reason: RefusalReason::ScenarioDisabledByOverride };
        }
        match evaluate_proposal(req) {
            refused @ ProposalVerdict::Refused { .. } => refused,
            compiled => playbook.narrow(req, facts, compiled),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The preview.
// ---------------------------------------------------------------------------------------------

/// One member a pack changes, in words for a screen. The operator's own text is not repeated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldChange {
    /// The member of [`ScenarioOverride`].
    pub field: &'static str,
    /// What is compiled.
    pub from: String,
    /// What would hold.
    pub to: String,
}

/// What a pack does to one scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScenarioChange {
    /// Nothing.
    Unchanged,
    /// Switched off.
    Disabled,
    /// Tightened, or given more to check.
    Tightened(Vec<FieldChange>),
    /// A scenario of the site's own, for advice only.
    AdvisoryAdded,
}

/// One scenario of a preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioDiff {
    /// Its code.
    pub code: String,
    /// Its plain name.
    pub title: String,
    /// What changes.
    pub change: ScenarioChange,
}

/// What saving a pack would do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaybookDiffReport {
    /// Why it would be refused. Empty means it would be taken.
    pub errors: Vec<PlaybookValidationError>,
    /// Every scenario, in catalogue order, then the advisory ones. Empty for a pack that would be
    /// refused: it would change nothing.
    pub scenarios: Vec<ScenarioDiff>,
}

impl PlaybookDiffReport {
    /// Whether the pack would be taken.
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// What saving this pack would do, without saving it.
pub fn dry_run_diff(pack: &CustomPlaybookPack) -> PlaybookDiffReport {
    let set = match validate_and_merge(pack) {
        Ok(set) => set,
        Err(errors) => return PlaybookDiffReport { errors, scenarios: Vec::new() },
    };
    let compiled = set.playbooks.iter().map(|p| ScenarioDiff {
        code: p.compiled.code.into(),
        title: p.compiled.title.into(),
        change: p.change(),
    });
    let advisory = set.pack.advisory_scenarios.iter().map(|a| ScenarioDiff {
        code: a.code.clone(),
        title: a.title.clone(),
        change: ScenarioChange::AdvisoryAdded,
    });
    let scenarios = compiled.chain(advisory).collect();
    PlaybookDiffReport { errors: Vec::new(), scenarios }
}

impl EffectivePlaybook {
    fn change(&self) -> ScenarioChange {
        if !self.enabled() {
            return ScenarioChange::Disabled;
        }
        let compiled = self.compiled;
        let mut changes = Vec::new();
        let mut compare = |field, from: String, to: String| {
            if from != to {
                changes.push(FieldChange { field, from, to });
            }
        };
        let codes = |classes: &[ActionClass]| match classes {
            [] => "none".to_owned(),
            some => some.iter().map(|c| c.code()).collect::<Vec<_>>().join(", "),
        };

        compare("severity_floor", compiled.severity_floor.as_str().into(), self.severity_floor().as_str().into());
        for (field, line) in [
            ("line2_may_propose", ResponseLine::Line2Investigator),
            ("line3_permitted", ResponseLine::Line3ActionReviewer),
            ("line4_permitted", ResponseLine::Line4AutonomousYolo),
        ] {
            compare(field, codes(compiled.permitted(line)), codes(self.permitted(line)));
        }
        compare("line4_yolo_mode", compiled.line4_yolo.mode.code().into(), self.yolo_mode().code().into());
        // The longest effect of what is still listed, before and after.
        let longest = |cap: &dyn Fn(ResponseLine, ActionClass) -> u32| {
            let caps = ResponseLine::ALL.into_iter().flat_map(|l| self.permitted(l).iter().map(move |c| (l, *c)));
            format!("{} seconds", caps.map(|(l, c)| cap(l, c)).max().unwrap_or(0))
        };
        compare(
            "max_lease_secs",
            longest(&|l, c| compiled.lease_cap_secs(l, c)),
            longest(&|l, c| self.lease_cap_secs(l, c)),
        );
        let window = compiled.line3.owner_window_secs;
        let asked = self.over.as_ref().and_then(|o| o.owner_window_secs).map_or(window, |asked| asked.max(window));
        compare("owner_window_secs", format!("{window} seconds"), format!("{asked} seconds"));
        for (field, list) in [
            ("extra_checks", self.extra_checks()),
            ("extra_lookalike_disqualifiers", self.extra_lookalike_disqualifiers()),
        ] {
            compare(field, "0 more".into(), format!("{} more", list.len()));
        }
        compare("operator_note", "none".into(), self.operator_note().map_or("none", |_| "added").into());

        if changes.is_empty() { ScenarioChange::Unchanged } else { ScenarioChange::Tightened(changes) }
    }
}

// ---------------------------------------------------------------------------------------------
// The export.
// ---------------------------------------------------------------------------------------------

/// A pack made ready to hand to somebody else. Only the operator's notes are taken out: the
/// pack's name, the titles and the extra checks go out as they were written, so show the operator
/// the file before it leaves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedExportPack {
    pack: CustomPlaybookPack,
    notes_included: bool,
    digest: String,
}

impl SanitizedExportPack {
    /// What is exported.
    pub fn pack(&self) -> &CustomPlaybookPack {
        &self.pack
    }

    /// Whether the operator's notes are in it.
    pub fn notes_included(&self) -> bool {
        self.notes_included
    }

    /// SHA-256, in lowercase hex, of its canonical JSON. The same content has the same digest, in
    /// whatever order the pack listed it.
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Export the pack a set was made from. Pass `false` for `include_notes` unless the operator
/// asked for their notes to go along.
pub fn export_sanitized_pack(set: &EffectivePlaybookSet, include_notes: bool) -> SanitizedExportPack {
    let mut pack = set.pack.clone();
    if !include_notes {
        pack.overrides.iter_mut().for_each(|o| o.operator_note = None);
        pack.advisory_scenarios.iter_mut().for_each(|a| a.operator_note = None);
    }
    // Strings, numbers and lists always serialize; an empty digest would match nothing.
    let digest = spud_proto::digest(&pack).map_or_else(|_| String::new(), |d| d.as_str().to_owned());
    SanitizedExportPack { pack, notes_included: include_notes, digest }
}

// ---------------------------------------------------------------------------------------------
// Files.
// ---------------------------------------------------------------------------------------------

/// Why a pack could not be read or written.
#[cfg(feature = "desk")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PackFileError {
    /// Over [`MAX_CUSTOM_PLAYBOOK_BYTES`].
    #[error("The pack is larger than 64 KiB.")]
    TooLarge,
    /// Not a pack: broken, with a member twice, or with one that does not belong.
    #[error("The file is not a playbook pack.")]
    Invalid,
}

#[cfg(feature = "desk")]
impl PackFileError {
    /// Stable code.
    pub const fn code(&self) -> &'static str {
        match self {
            PackFileError::TooLarge => "pack_too_large",
            PackFileError::Invalid => "pack_invalid",
        }
    }
}

/// Read a pack as TOML. The size is checked first; [`validate_and_merge`] comes after.
#[cfg(feature = "desk")]
pub fn parse_custom_pack_toml(bytes: &[u8]) -> Result<CustomPlaybookPack, PackFileError> {
    if bytes.len() > MAX_CUSTOM_PLAYBOOK_BYTES {
        return Err(PackFileError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| PackFileError::Invalid)?;
    toml::from_str(text).map_err(|_| PackFileError::Invalid)
}

/// Read a pack as JSON. The size is checked first; [`validate_and_merge`] comes after.
#[cfg(feature = "desk")]
pub fn parse_custom_pack_json(bytes: &[u8]) -> Result<CustomPlaybookPack, PackFileError> {
    if bytes.len() > MAX_CUSTOM_PLAYBOOK_BYTES {
        return Err(PackFileError::TooLarge);
    }
    spud_proto::from_slice(bytes, &spud_proto::strict::Limits::MANIFEST).map_err(|_| PackFileError::Invalid)
}

/// Write an export as TOML.
#[cfg(feature = "desk")]
pub fn export_pack_toml(export: &SanitizedExportPack) -> Result<String, PackFileError> {
    small_enough(toml::to_string(&export.pack).map_err(|_| PackFileError::Invalid)?)
}

/// Write an export as canonical JSON: the bytes [`SanitizedExportPack::digest`] is of.
#[cfg(feature = "desk")]
pub fn export_pack_json(export: &SanitizedExportPack) -> Result<String, PackFileError> {
    small_enough(spud_proto::canonical(&export.pack).map_err(|_| PackFileError::Invalid)?)
}

#[cfg(feature = "desk")]
fn small_enough(text: String) -> Result<String, PackFileError> {
    if text.len() > MAX_CUSTOM_PLAYBOOK_BYTES { Err(PackFileError::TooLarge) } else { Ok(text) }
}
