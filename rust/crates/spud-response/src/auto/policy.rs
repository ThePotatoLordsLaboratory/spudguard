//! The numbers in force, each class's mode, and when a class goes live or falls back.
//!
//! Every number is a named constant. A site may switch a class off or make a number
//! stricter; [`Policy::for_site`] refuses anything looser than the compiled value.
//!
//! **Going live** (STANDING-DEFAULTS.md section 1, "the promotion rule"): a class that reaches
//! a machine may go from shadow to live only when all of these hold, counted since its current
//! shadow period began:
//! - at least [`GO_LIVE_SHADOW_DAYS`] days and [`GO_LIVE_MIN_WOULD_ACT`] would-act outcomes,
//!   **or**, where real triggers are rare, at least [`GO_LIVE_RARE_SHADOW_DAYS`] days and
//!   [`GO_LIVE_MIN_CLEAN_DRILLS`] clean drills in a row on the disposable test guest;
//! - nothing from the trouble list below;
//! - its own tests pass (the caller supplies this from the class's qualification record; not
//!   supplied counts as "not passed").
//!
//! **Trouble**: each of these restarts a shadow period, and sends a live class back to shadow
//! by itself; coming back needs the whole shadow period again ([`ClassEvidence`]):
//! - a disagreement (a sampled outcome checked as wrong, the owner's "deny" of something the
//!   class proposed, or a model that looked and disagreed, after the fact; see
//!   [`super::decide::stance`]: a verdict that only fails to agree is not one, and neither is
//!   one that proposes another class, which is only a doubt, counted apart);
//! - a failed undo (a block or lease that did not end when it should have);
//! - an action outside its conditions (found by a check or a review after the fact);
//! - a ledger inconsistency (recorded by the caller, or found by the ledger itself: a real
//!   action recorded inside a shadow period);
//! - a case it acted or would have acted on was reopened, and a failed daily canary (both from
//!   the promotion rule in STANDING-DEFAULTS.md, kept here).
//!
//! **Not trouble**: a per-day, per-machine or "one at a time" limit that stopped a would-act or
//! an action. The limit did its job. It is counted per class, per day, with its reason code
//! ([`ClassEvidence::caps_tripped`], the ledger's `cap_tripped` events) and shown in the
//! class's progress, and it leaves the shadow period and the mode alone. Nor is a verdict that
//! is suspicious, needs review, is unsure or abstains.

use super::{ActionClass, ClassRules};
use spud_proto::Rejected;
use std::collections::BTreeSet;

/// Seconds in a day.
pub const DAY_SECS: i64 = 86_400;

/// Whole days a class stays in shadow before it may go live.
pub const GO_LIVE_SHADOW_DAYS: i64 = 30;
/// Would-act outcomes it must record in shadow.
pub const GO_LIVE_MIN_WOULD_ACT: u64 = 20;
/// Days in shadow on the drill route, where real triggers are rare.
pub const GO_LIVE_RARE_SHADOW_DAYS: i64 = 60;
/// Clean drills in a row on the disposable test guest, on the drill route.
pub const GO_LIVE_MIN_CLEAN_DRILLS: u64 = 20;
/// Disagreements allowed in shadow. Fixed at zero.
pub const GO_LIVE_MAX_DISAGREEMENTS: u64 = 0;
/// Failed canaries allowed in shadow. Fixed at zero.
pub const GO_LIVE_MAX_CANARY_FAILURES: u64 = 0;
/// Longest shadow period a site may demand (a year).
pub const GO_LIVE_SHADOW_DAYS_MAX: i64 = 365;
/// Longest wait for the owner a site may set (an hour).
pub const WAIT_SECS_MAX: i64 = 3_600;

/// Whether a class acts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClassMode {
    /// Switched off by the site: it neither records nor acts.
    Off,
    /// Records what it would have done and does nothing. Every class that changes anything
    /// starts here.
    Shadow,
    /// Acts, inside its limits.
    Live,
}

impl ClassMode {
    /// Stable name.
    pub fn as_str(self) -> &'static str {
        match self {
            ClassMode::Off => "off",
            ClassMode::Shadow => "shadow",
            ClassMode::Live => "live",
        }
    }
    /// Parse a stored name.
    pub fn parse(s: &str) -> Result<Self, Rejected> {
        match s {
            "off" => Ok(ClassMode::Off),
            "shadow" => Ok(ClassMode::Shadow),
            "live" => Ok(ClassMode::Live),
            _ => Err(Rejected::new("invalid_class_mode")),
        }
    }
}

/// What a site may set. An unset field keeps the compiled value. Class names are the stable
/// codes of [`ActionClass`]; an unknown name is refused, so a site cannot add a class.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SiteSettings {
    /// Classes the site switches off.
    pub off: Vec<String>,
    /// A longer shadow period.
    pub go_live_shadow_days: Option<i64>,
    /// More would-act outcomes before going live.
    pub go_live_min_would_act: Option<u64>,
    /// More clean drills before going live on the drill route.
    pub go_live_min_clean_drills: Option<u64>,
    /// Per class: a longer wait for the owner, a shorter effect, fewer a day.
    pub classes: Vec<(String, ClassTightening)>,
    /// Let an address block also be corroborated by the second route: at least
    /// [`super::decide::BLOCK_MIN_INDEPENDENT_SOURCES`] independent record sources on the
    /// machine naming the address. Off unless set: the coordinator's rule is the failure
    /// threshold only. The freshness check still needs the failure counts' time.
    pub block_by_independent_sources: bool,
}

/// A site's tightening of one class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassTightening {
    /// A longer wait (up to [`WAIT_SECS_MAX`]).
    pub wait_secs: Option<i64>,
    /// A shorter longest effect (not below the class's shortest).
    pub max_seconds: Option<u32>,
    /// Fewer per machine per day (at least one).
    pub per_target_per_day: Option<u32>,
    /// Fewer per day across the lab (at least one).
    pub lab_per_day: Option<u32>,
}

/// The numbers in force: the compiled ones, tightened by the site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    off: BTreeSet<ActionClass>,
    rules: [ClassRules; 5],
    /// Shadow days before going live.
    pub go_live_shadow_days: i64,
    /// Would-act outcomes before going live.
    pub go_live_min_would_act: u64,
    /// Clean drills in a row before going live on the drill route.
    pub go_live_min_clean_drills: u64,
    block_by_sources: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self::compiled()
    }
}

fn tighter<T: Copy>(value: Option<T>, ok: impl Fn(T) -> bool, compiled: T) -> Result<T, Rejected> {
    match value {
        None => Ok(compiled),
        Some(v) if ok(v) => Ok(v),
        Some(_) => Err(Rejected::new("site_setting_looser_than_compiled")),
    }
}

impl Policy {
    /// The compiled numbers, every class on.
    pub fn compiled() -> Self {
        Policy {
            off: BTreeSet::new(),
            rules: ActionClass::ALL.map(|c| *c.rules()),
            go_live_shadow_days: GO_LIVE_SHADOW_DAYS,
            go_live_min_would_act: GO_LIVE_MIN_WOULD_ACT,
            go_live_min_clean_drills: GO_LIVE_MIN_CLEAN_DRILLS,
            block_by_sources: false,
        }
    }

    /// Apply a site's settings. Refuses an unknown class (`unknown_action_class`), a class
    /// named twice (`site_setting_repeated`) and anything looser than compiled
    /// (`site_setting_looser_than_compiled`).
    pub fn for_site(site: &SiteSettings) -> Result<Self, Rejected> {
        let mut p = Policy::compiled();
        for name in &site.off {
            p.off.insert(ActionClass::parse(name)?);
        }
        p.go_live_shadow_days = tighter(
            site.go_live_shadow_days,
            |v| (GO_LIVE_SHADOW_DAYS..=GO_LIVE_SHADOW_DAYS_MAX).contains(&v),
            GO_LIVE_SHADOW_DAYS,
        )?;
        p.go_live_min_would_act =
            tighter(site.go_live_min_would_act, |v| v >= GO_LIVE_MIN_WOULD_ACT, GO_LIVE_MIN_WOULD_ACT)?;
        p.go_live_min_clean_drills =
            tighter(site.go_live_min_clean_drills, |v| v >= GO_LIVE_MIN_CLEAN_DRILLS, GO_LIVE_MIN_CLEAN_DRILLS)?;
        p.block_by_sources = site.block_by_independent_sources;
        let mut seen = BTreeSet::new();
        for (name, t) in &site.classes {
            let class = ActionClass::parse(name)?;
            if !seen.insert(class) {
                return Err(Rejected::new("site_setting_repeated"));
            }
            let c = *class.rules();
            let r = p.rules.get_mut(class.index()).ok_or(Rejected::new("unknown_action_class"))?;
            r.wait_secs = tighter(t.wait_secs, |v| (c.wait_secs..=WAIT_SECS_MAX.max(c.wait_secs)).contains(&v), c.wait_secs)?;
            r.max_seconds =
                tighter(t.max_seconds, |v| (c.min_seconds..=c.max_seconds).contains(&v), c.max_seconds)?;
            r.per_target_per_day =
                tighter(t.per_target_per_day, |v| (1..=c.per_target_per_day).contains(&v), c.per_target_per_day)?;
            r.lab_per_day = tighter(t.lab_per_day, |v| (1..=c.lab_per_day).contains(&v), c.lab_per_day)?;
        }
        Ok(p)
    }

    /// True only when the site switched on the second corroboration route for an address
    /// block ([`SiteSettings::block_by_independent_sources`]). False in the compiled policy.
    pub fn block_by_independent_sources(&self) -> bool {
        self.block_by_sources
    }

    /// True if the site switched this class off.
    pub fn is_off(&self, class: ActionClass) -> bool {
        self.off.contains(&class)
    }

    /// The rules in force for a class (compiled, tightened by the site).
    pub fn rules(&self, class: ActionClass) -> ClassRules {
        self.rules.get(class.index()).copied().unwrap_or(*class.rules())
    }
}

/// Every class's stored mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassBoard {
    modes: [ClassMode; 5],
}

impl Default for ClassBoard {
    fn default() -> Self {
        Self::start()
    }
}

impl ClassBoard {
    /// How every class starts: in shadow, except evidence collection which is live because it
    /// changes nothing.
    pub fn start() -> Self {
        ClassBoard {
            modes: ActionClass::ALL.map(|c| if c.rules().starts_live { ClassMode::Live } else { ClassMode::Shadow }),
        }
    }
    /// Set one class's stored mode.
    pub fn set(&mut self, class: ActionClass, mode: ClassMode) {
        if let Some(m) = self.modes.get_mut(class.index()) {
            *m = mode;
        }
    }
    /// The mode in force: off if the site switched it off; shadow for a class that may never
    /// act in this build, whatever is stored; otherwise the stored mode.
    pub fn mode(&self, policy: &Policy, class: ActionClass) -> ClassMode {
        if policy.is_off(class) {
            return ClassMode::Off;
        }
        let stored = self.modes.get(class.index()).copied().unwrap_or(ClassMode::Shadow);
        if !class.rules().may_act && stored == ClassMode::Live { ClassMode::Shadow } else { stored }
    }
}

/// What has happened to a class since its current mode began (counted from the ledger, the
/// canary and the drills).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassEvidence {
    /// Would-act outcomes recorded.
    pub would_act: u64,
    /// Live actions recorded.
    pub acted: u64,
    /// Disagreements: a sample checked as wrong, an owner's deny of something it proposed,
    /// or a model that looked disagreeing after the fact. Trouble.
    pub disagreements: u64,
    /// Days the daily canary did not arrive. Trouble.
    pub canary_failures: u64,
    /// Undos that failed (a lease or block that did not end when it should). Trouble.
    pub undo_failures: u64,
    /// Times a limit stopped a would-act or an action. Counted and shown; **not** trouble.
    pub caps_tripped: u64,
    /// Cases it acted or would have acted on that were reopened. Trouble.
    pub cases_reopened: u64,
    /// Actions or would-acts found outside their class's conditions after the fact. Trouble.
    pub outside_conditions: u64,
    /// Ledger inconsistencies (recorded, or found by the ledger). Trouble.
    pub ledger_inconsistencies: u64,
    /// Clean drills in a row on the disposable test guest (a failed drill resets this).
    pub clean_drills_in_a_row: u64,
    /// Times a model that looked proposed a different response than this class's. Counted and
    /// shown so the owner sees how often it happens; **not** trouble and never a disagreement.
    pub models_proposed_other: u64,
}

impl ClassEvidence {
    /// The first thing on the trouble list (see the module text), if any. A limit that stopped
    /// something is not on it.
    pub fn first_trouble(&self) -> Option<&'static str> {
        if self.disagreements > GO_LIVE_MAX_DISAGREEMENTS {
            Some("disagreement")
        } else if self.undo_failures > 0 {
            Some("undo_failed")
        } else if self.outside_conditions > 0 {
            Some("outside_conditions")
        } else if self.ledger_inconsistencies > 0 {
            Some("ledger_inconsistent")
        } else if self.cases_reopened > 0 {
            Some("case_reopened")
        } else if self.canary_failures > GO_LIVE_MAX_CANARY_FAILURES {
            Some("canary_failed")
        } else {
            None
        }
    }
}

/// A change of mode the program makes by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeChange {
    /// No change; the code says what is still missing (or that all is well).
    Stay(&'static str),
    /// Shadow to live.
    GoLive(&'static str),
    /// Live to shadow; the shadow period starts again.
    BackToShadow(&'static str),
    /// Still shadow, but the shadow period starts again from today.
    RestartShadow(&'static str),
}

impl ModeChange {
    /// Plain words for a reason code used here.
    pub fn plain(code: &str) -> &'static str {
        match code {
            "class_off" => "The site switched this class off.",
            "shadow_only_in_this_build" => "This class only records what it would do; this build never lets it act.",
            "starts_live" => "This class changes nothing, so it runs without a shadow period.",
            "live_and_clean" => {
                "Live, with no disagreement, failed undo, action outside its conditions, ledger inconsistency, reopened case or failed canary."
            }
            "shadow_too_short" => "Still in shadow: not enough days yet.",
            "shadow_too_few" => "Still in shadow: not enough would-act outcomes or clean drills yet.",
            "shadow_tests_not_passed" => "Still in shadow: its own tests have not passed.",
            "live_by_outcomes" => "Gone live: a full shadow period with enough would-act outcomes and no trouble.",
            "live_by_drills" => "Gone live: a long shadow period with enough clean drills and no trouble.",
            "shadow_disagreement" | "back_disagreement" => "Something it did or proposed was judged wrong.",
            "shadow_undo_failed" | "back_undo_failed" => "An undo did not happen when it should have.",
            "shadow_cap_tripped" | "back_cap_tripped" => {
                "A limit stopped it (an older build treated this as trouble; this one only counts it)."
            }
            "shadow_outside_conditions" | "back_outside_conditions" => "Something it did or would have done was outside its conditions.",
            "shadow_ledger_inconsistent" | "back_ledger_inconsistent" => "Its records in the ledger did not agree with each other.",
            "shadow_case_reopened" | "back_case_reopened" => "A case it acted on was reopened.",
            "shadow_canary_failed" | "back_canary_failed" => "The daily test alert did not arrive.",
            _ => "Unknown reason.",
        }
    }
}

fn shadow_code(t: &str) -> &'static str {
    match t {
        "disagreement" => "shadow_disagreement",
        "undo_failed" => "shadow_undo_failed",
        "outside_conditions" => "shadow_outside_conditions",
        "ledger_inconsistent" => "shadow_ledger_inconsistent",
        "case_reopened" => "shadow_case_reopened",
        _ => "shadow_canary_failed",
    }
}

fn back_code(t: &str) -> &'static str {
    match t {
        "disagreement" => "back_disagreement",
        "undo_failed" => "back_undo_failed",
        "outside_conditions" => "back_outside_conditions",
        "ledger_inconsistent" => "back_ledger_inconsistent",
        "case_reopened" => "back_case_reopened",
        _ => "back_canary_failed",
    }
}

/// Decide whether a class changes mode. `days_in_mode` is whole days since its current mode
/// began. `own_tests_passed` is the class's own qualification; pass `false` when not known.
pub fn evaluate_mode(
    policy: &Policy,
    class: ActionClass,
    mode: ClassMode,
    days_in_mode: i64,
    evidence: &ClassEvidence,
    own_tests_passed: bool,
) -> ModeChange {
    if policy.is_off(class) || mode == ClassMode::Off {
        return ModeChange::Stay("class_off");
    }
    let rules = class.rules();
    if rules.starts_live {
        return ModeChange::Stay("starts_live");
    }
    if !rules.may_act {
        // Never live in this build, even if a stored mode says so.
        return match mode {
            ClassMode::Live => ModeChange::BackToShadow("shadow_only_in_this_build"),
            _ => ModeChange::Stay("shadow_only_in_this_build"),
        };
    }
    match mode {
        ClassMode::Off => ModeChange::Stay("class_off"),
        // Live from a day still to come: the clock was ahead when that day was stored. Evidence
        // is counted from that day, so no trouble would be seen until it arrives.
        ClassMode::Live if days_in_mode < 0 => ModeChange::BackToShadow("back_ledger_inconsistent"),
        ClassMode::Live => match evidence.first_trouble() {
            Some(t) => ModeChange::BackToShadow(back_code(t)),
            None => ModeChange::Stay("live_and_clean"),
        },
        ClassMode::Shadow => {
            if let Some(t) = evidence.first_trouble() {
                return ModeChange::RestartShadow(shadow_code(t));
            }
            let by_outcomes = days_in_mode >= policy.go_live_shadow_days
                && evidence.would_act >= policy.go_live_min_would_act;
            let rare_days = GO_LIVE_RARE_SHADOW_DAYS.max(policy.go_live_shadow_days);
            let by_drills = days_in_mode >= rare_days && evidence.clean_drills_in_a_row >= policy.go_live_min_clean_drills;
            if days_in_mode < policy.go_live_shadow_days {
                ModeChange::Stay("shadow_too_short")
            } else if !by_outcomes && !by_drills {
                ModeChange::Stay("shadow_too_few")
            } else if !own_tests_passed {
                ModeChange::Stay("shadow_tests_not_passed")
            } else if by_outcomes {
                ModeChange::GoLive("live_by_outcomes")
            } else {
                ModeChange::GoLive("live_by_drills")
            }
        }
    }
}
