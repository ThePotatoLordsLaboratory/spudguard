//! The numbers: what each class needs, what a site may tighten, when a class goes live and
//! when it falls back, and the volume tripwire.
//!
//! Every number is a named constant. A site may switch a class off or make a number stricter;
//! [`Policy::for_site`] refuses anything looser than the compiled value.

use super::ClosingClass;
use crate::error::{CasesError, Result};
use spud_proto::types::Severity;
use std::collections::BTreeSet;

/// Seconds in a day.
pub const DAY_SECS: i64 = 86_400;

/// A repeat must come within this long of the earlier case being closed or reviewed
/// (seven days, the same as the model's pattern memory). A site may shorten it.
pub const REPEAT_WINDOW_SECS: i64 = 7 * DAY_SECS;
/// Shortest repeat window a site may set (one hour).
pub const REPEAT_WINDOW_MIN_SECS: i64 = 3_600;
/// A low or medium case with no model verdict may be closed as incomplete only after this
/// long (one day). A site may lengthen it.
pub const UNREVIEWED_AFTER_SECS: i64 = DAY_SECS;
/// Longest wait a site may set before closing unreviewed cases (thirty days).
pub const UNREVIEWED_AFTER_MAX_SECS: i64 = 30 * DAY_SECS;
/// The most severe case that may be closed unreviewed. A site may lower it to low.
pub const UNREVIEWED_MAX_SEVERITY: Severity = Severity::Medium;
/// The most severe case a model may clear. Fixed: it is already the lowest.
pub const MODEL_MAX_SEVERITY: Severity = Severity::Low;

/// A class stays in shadow at least this many whole days before it may go live.
pub const GO_LIVE_SHADOW_DAYS: i64 = 14;
/// A class must have recorded at least this many would-close decisions in shadow.
pub const GO_LIVE_MIN_WOULD_CLOSE: u64 = 200;
/// At least this many sampled would-close decisions must have been checked and agreed with.
pub const GO_LIVE_MIN_AGREED_SAMPLES: u64 = 10;
/// Disagreements allowed while in shadow. Fixed at zero.
pub const GO_LIVE_MAX_DISAGREEMENTS: u64 = 0;
/// Daily canary failures allowed while in shadow. Fixed at zero.
pub const GO_LIVE_MAX_CANARY_FAILURES: u64 = 0;
/// Longest shadow period a site may demand (a year).
pub const GO_LIVE_SHADOW_DAYS_MAX: i64 = 365;

/// The tripwire stops a class whose closings today exceed this many times its 14-day median.
pub const TRIPWIRE_MULTIPLE: u64 = 3;
/// The tripwire also stops a class whose closings today exceed this percentage of all cases.
pub const TRIPWIRE_SHARE_PERCENT: u64 = 90;
/// The share rule applies only once at least this many cases were seen today, so the first
/// few cases of a day cannot trip it by themselves.
pub const TRIPWIRE_SHARE_MIN_CASES: u64 = 100;
/// Days of history the median is taken over.
pub const TRIPWIRE_HISTORY_DAYS: i64 = 14;

/// Automatic outcomes sampled for checking each day.
pub const SAMPLES_PER_DAY: u32 = 5;
/// Most a site may raise the daily sample to.
pub const SAMPLES_PER_DAY_MAX: u32 = 20;

/// Whether a class acts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClassMode {
    /// Switched off by the site: it neither records nor closes.
    Off,
    /// Records what it would have done and changes nothing. Every class starts here.
    Shadow,
    /// Closes cases.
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
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "off" => Ok(ClassMode::Off),
            "shadow" => Ok(ClassMode::Shadow),
            "live" => Ok(ClassMode::Live),
            _ => Err(CasesError::rejected("invalid_class_mode")),
        }
    }
}

/// What a site may set. Every field is optional; an unset field keeps the compiled value.
/// Class names are the stable codes of [`ClosingClass`]; an unknown name is refused, so a
/// site cannot add a class.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SiteSettings {
    /// Classes the site switches off.
    pub off: Vec<String>,
    /// A shorter repeat window.
    pub repeat_window_secs: Option<i64>,
    /// A longer wait before closing unreviewed cases.
    pub unreviewed_after_secs: Option<i64>,
    /// A lower most-severe level for unreviewed closing (only `low`).
    pub unreviewed_max_severity: Option<Severity>,
    /// A longer shadow period.
    pub go_live_shadow_days: Option<i64>,
    /// More would-close decisions before going live.
    pub go_live_min_would_close: Option<u64>,
    /// More agreed samples before going live.
    pub go_live_min_agreed_samples: Option<u64>,
    /// A smaller tripwire multiple (1 or 2).
    pub tripwire_multiple: Option<u64>,
    /// A smaller tripwire share.
    pub tripwire_share_percent: Option<u64>,
    /// More samples a day.
    pub samples_per_day: Option<u32>,
    /// Classes exempt from the share tripwire ([`TRIPWIRE_SHARE_PERCENT`]). Only
    /// `unreviewed_after_a_day` may be named: it never calls a case clean, and on a quiet day
    /// it can rightly be most of what closes. The three-times-median tripwire still applies to
    /// it. Naming any other class is refused (`share_tripwire_exemption_not_allowed`), and an
    /// unknown name as `unknown_closing_class`.
    pub share_tripwire_exempt: Vec<String>,
}

/// The only class a site may exempt from the share tripwire.
pub const SHARE_TRIPWIRE_EXEMPTABLE: ClosingClass = ClosingClass::UnreviewedAfterADay;

/// The numbers in force: the compiled ones, tightened by the site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    off: BTreeSet<ClosingClass>,
    share_exempt: BTreeSet<ClosingClass>,
    /// Repeat window in seconds.
    pub repeat_window_secs: i64,
    /// Wait before an unreviewed case may close as incomplete.
    pub unreviewed_after_secs: i64,
    /// Most severe case closed unreviewed.
    pub unreviewed_max_severity: Severity,
    /// Shadow days before going live.
    pub go_live_shadow_days: i64,
    /// Would-close decisions before going live.
    pub go_live_min_would_close: u64,
    /// Agreed samples before going live.
    pub go_live_min_agreed_samples: u64,
    /// Tripwire multiple of the 14-day median.
    pub tripwire_multiple: u64,
    /// Tripwire share of all cases, in percent.
    pub tripwire_share_percent: u64,
    /// Samples a day.
    pub samples_per_day: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self::compiled()
    }
}

fn tighter<T: Copy>(value: Option<T>, ok: impl Fn(T) -> bool, compiled: T) -> Result<T> {
    match value {
        None => Ok(compiled),
        Some(v) if ok(v) => Ok(v),
        Some(_) => Err(CasesError::rejected("site_setting_looser_than_compiled")),
    }
}

impl Policy {
    /// The compiled numbers, all classes on.
    pub fn compiled() -> Self {
        Policy {
            off: BTreeSet::new(),
            share_exempt: BTreeSet::new(),
            repeat_window_secs: REPEAT_WINDOW_SECS,
            unreviewed_after_secs: UNREVIEWED_AFTER_SECS,
            unreviewed_max_severity: UNREVIEWED_MAX_SEVERITY,
            go_live_shadow_days: GO_LIVE_SHADOW_DAYS,
            go_live_min_would_close: GO_LIVE_MIN_WOULD_CLOSE,
            go_live_min_agreed_samples: GO_LIVE_MIN_AGREED_SAMPLES,
            tripwire_multiple: TRIPWIRE_MULTIPLE,
            tripwire_share_percent: TRIPWIRE_SHARE_PERCENT,
            samples_per_day: SAMPLES_PER_DAY,
        }
    }

    /// Apply a site's settings. Refuses an unknown class name (`unknown_closing_class`) and
    /// any number looser than the compiled one (`site_setting_looser_than_compiled`).
    pub fn for_site(site: &SiteSettings) -> Result<Self> {
        let mut off = BTreeSet::new();
        for name in &site.off {
            off.insert(ClosingClass::parse(name)?);
        }
        let mut share_exempt = BTreeSet::new();
        for name in &site.share_tripwire_exempt {
            let class = ClosingClass::parse(name)?;
            if class != SHARE_TRIPWIRE_EXEMPTABLE {
                return Err(CasesError::rejected("share_tripwire_exemption_not_allowed"));
            }
            share_exempt.insert(class);
        }
        Ok(Policy {
            off,
            share_exempt,
            repeat_window_secs: tighter(
                site.repeat_window_secs,
                |v| (REPEAT_WINDOW_MIN_SECS..=REPEAT_WINDOW_SECS).contains(&v),
                REPEAT_WINDOW_SECS,
            )?,
            unreviewed_after_secs: tighter(
                site.unreviewed_after_secs,
                |v| (UNREVIEWED_AFTER_SECS..=UNREVIEWED_AFTER_MAX_SECS).contains(&v),
                UNREVIEWED_AFTER_SECS,
            )?,
            unreviewed_max_severity: tighter(
                site.unreviewed_max_severity,
                |v| v <= UNREVIEWED_MAX_SEVERITY,
                UNREVIEWED_MAX_SEVERITY,
            )?,
            go_live_shadow_days: tighter(
                site.go_live_shadow_days,
                |v| (GO_LIVE_SHADOW_DAYS..=GO_LIVE_SHADOW_DAYS_MAX).contains(&v),
                GO_LIVE_SHADOW_DAYS,
            )?,
            go_live_min_would_close: tighter(
                site.go_live_min_would_close,
                |v| v >= GO_LIVE_MIN_WOULD_CLOSE,
                GO_LIVE_MIN_WOULD_CLOSE,
            )?,
            go_live_min_agreed_samples: tighter(
                site.go_live_min_agreed_samples,
                |v| v >= GO_LIVE_MIN_AGREED_SAMPLES,
                GO_LIVE_MIN_AGREED_SAMPLES,
            )?,
            tripwire_multiple: tighter(site.tripwire_multiple, |v| (1..=TRIPWIRE_MULTIPLE).contains(&v), TRIPWIRE_MULTIPLE)?,
            tripwire_share_percent: tighter(
                site.tripwire_share_percent,
                |v| (1..=TRIPWIRE_SHARE_PERCENT).contains(&v),
                TRIPWIRE_SHARE_PERCENT,
            )?,
            samples_per_day: tighter(
                site.samples_per_day,
                |v| (SAMPLES_PER_DAY..=SAMPLES_PER_DAY_MAX).contains(&v),
                SAMPLES_PER_DAY,
            )?,
        })
    }

    /// True if the site switched this class off.
    pub fn is_off(&self, class: ClosingClass) -> bool {
        self.off.contains(&class)
    }

    /// True if the site exempted this class from the share tripwire (only ever
    /// [`SHARE_TRIPWIRE_EXEMPTABLE`]).
    pub fn share_tripwire_exempt(&self, class: ClosingClass) -> bool {
        self.share_exempt.contains(&class)
    }
}

/// One class's standing today, as the decision needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassStatus {
    /// The stored mode (shadow or live). A site's "off" is applied from the [`Policy`].
    pub mode: ClassMode,
    /// Live closings by this class so far today.
    pub closed_today: u64,
    /// Median daily outcomes (closed plus would-close) of this class over the 14 days before
    /// today, rounded down. Days with none count as zero.
    pub median_14d: u64,
}

impl ClassStatus {
    /// Shadow, no volume: how every class starts.
    pub const START: ClassStatus = ClassStatus { mode: ClassMode::Shadow, closed_today: 0, median_14d: 0 };
}

/// Every class's standing, and how many cases were decided today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassBoard {
    status: [ClassStatus; 4],
    /// Cases decided today, including the one being decided now.
    pub cases_today: u64,
}

impl Default for ClassBoard {
    fn default() -> Self {
        ClassBoard { status: [ClassStatus::START; 4], cases_today: 0 }
    }
}

impl ClassBoard {
    /// All classes in shadow.
    pub fn new(cases_today: u64) -> Self {
        ClassBoard { status: [ClassStatus::START; 4], cases_today }
    }
    /// One class's status.
    pub fn get(&self, class: ClosingClass) -> ClassStatus {
        self.status.get(class.index()).copied().unwrap_or(ClassStatus::START)
    }
    /// Set one class's status.
    pub fn set(&mut self, class: ClosingClass, status: ClassStatus) {
        if let Some(s) = self.status.get_mut(class.index()) {
            *s = status;
        }
    }
    /// The mode in force: off if the site switched it off, otherwise the stored mode.
    pub fn mode(&self, policy: &Policy, class: ClosingClass) -> ClassMode {
        if policy.is_off(class) { ClassMode::Off } else { self.get(class).mode }
    }
}

/// Why the tripwire stopped a class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trip {
    /// Closings today above the multiple of the 14-day median.
    AboveMedian {
        /// Closings today, counting the one about to happen.
        closings: u64,
        /// The 14-day median.
        median: u64,
        /// The multiple in force.
        multiple: u64,
    },
    /// Closings today above the share of all cases.
    AboveShare {
        /// Closings today, counting the one about to happen.
        closings: u64,
        /// Cases today.
        cases: u64,
        /// The percentage in force.
        percent: u64,
    },
}

impl Trip {
    /// Stable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Trip::AboveMedian { .. } => "tripwire_above_median",
            Trip::AboveShare { .. } => "tripwire_above_share",
        }
    }
    /// Plain words.
    pub fn plain(&self) -> String {
        match self {
            Trip::AboveMedian { closings, median, multiple } => format!(
                "Stopped: {closings} closings today is more than {multiple} times the usual {median} a day."
            ),
            Trip::AboveShare { closings, cases, percent } => {
                format!("Stopped: {closings} closings is more than {percent}% of the {cases} cases today.")
            }
        }
    }
}

/// The tripwire: would `closings` closings today (counting the next one) stop the class?
/// With a median of zero any closing trips it: a class with no usual volume has no business
/// closing in bulk. Integer arithmetic only.
pub fn tripwire(policy: &Policy, closings: u64, median_14d: u64, cases_today: u64) -> Option<Trip> {
    let limit = median_14d.saturating_mul(policy.tripwire_multiple);
    if closings > limit {
        return Some(Trip::AboveMedian { closings, median: median_14d, multiple: policy.tripwire_multiple });
    }
    if cases_today >= TRIPWIRE_SHARE_MIN_CASES
        && closings.saturating_mul(100) > cases_today.saturating_mul(policy.tripwire_share_percent)
    {
        return Some(Trip::AboveShare { closings, cases: cases_today, percent: policy.tripwire_share_percent });
    }
    None
}

/// The tripwire for one class: [`tripwire`], except that the share rule is skipped for a
/// class the site exempted from it ([`Policy::share_tripwire_exempt`]). The median rule always
/// applies. This is the one [`decide()`](super::decide::decide) uses.
pub fn tripwire_for(policy: &Policy, class: ClosingClass, closings: u64, median_14d: u64, cases_today: u64) -> Option<Trip> {
    let trip = tripwire(policy, closings, median_14d, cases_today);
    match trip {
        Some(Trip::AboveShare { .. }) if policy.share_tripwire_exempt(class) => None,
        other => other,
    }
}

/// Median of daily counts, rounded down (the lower middle of an even list). Pass exactly the
/// [`TRIPWIRE_HISTORY_DAYS`] days before today, zeros included.
pub fn median_floor(days: &[u64]) -> u64 {
    let mut v = days.to_vec();
    v.sort_unstable();
    let n = v.len();
    if n == 0 {
        return 0;
    }
    if n % 2 == 1 {
        v.get(n / 2).copied().unwrap_or(0)
    } else {
        let a = v.get(n / 2 - 1).copied().unwrap_or(0);
        let b = v.get(n / 2).copied().unwrap_or(0);
        // floor((a+b)/2) without overflow.
        a / 2 + b / 2 + (a % 2 + b % 2) / 2
    }
}

/// What has happened to a class since its current mode began (counted from the ledger and
/// from the canary, which this crate does not run).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassEvidence {
    /// Would-close decisions recorded.
    pub would_close: u64,
    /// Live closings recorded.
    pub closed: u64,
    /// Sampled outcomes a check agreed with.
    pub agreed: u64,
    /// Sampled outcomes a check disagreed with, and reopened closings.
    pub disagreed: u64,
    /// Days the daily canary did not arrive as a page or a card.
    pub canary_failures: u64,
}

/// A change of mode the program makes by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeChange {
    /// No change; the reason says what is still missing (or that all is well).
    Stay(&'static str),
    /// Shadow to live.
    GoLive,
    /// Live to shadow; the shadow period starts again.
    BackToShadow(&'static str),
    /// Still shadow, but the shadow period starts again from today (a check disagreed or a
    /// canary failed while in shadow).
    RestartShadow(&'static str),
}

impl ModeChange {
    /// Plain words for a reason code used here.
    pub fn plain(code: &str) -> &'static str {
        match code {
            "class_off" => "The site switched this class off.",
            "live_and_clean" => "Live, with no disagreement and no failed canary.",
            "shadow_too_short" => "Still in shadow: not enough days yet.",
            "shadow_too_few" => "Still in shadow: not enough would-close decisions yet.",
            "shadow_too_few_agreed" => "Still in shadow: not enough checked samples agreed with yet.",
            "shadow_disagreement" => "Shadow restarted: a check disagreed with it.",
            "shadow_canary_failed" => "Shadow restarted: the daily test alert did not arrive.",
            "model_not_qualified" => "Still in shadow: the model has not passed its evaluation.",
            "back_disagreement" => "Back to shadow: a check disagreed with a closing.",
            "back_canary_failed" => "Back to shadow: the daily test alert did not arrive.",
            "back_ledger_inconsistent" => "Back to shadow: its live period began on a day still to come.",
            "back_tripwire" => "Back to shadow: it closed far more than usual today.",
            _ => "Unknown reason.",
        }
    }
}

/// Decide whether a class changes mode. `days_in_mode` is whole days since its current mode
/// began, **not** clamped at zero: pass `today.saturating_sub(since_day)` (`days_in_mode` of
/// [`super::progress::ClassProgress`] is clamped, for display). `model_qualified` matters only
/// for the model class: it may not go live until the model has passed a held-out evaluation
/// (not built yet, so pass `false`).
pub fn evaluate_mode(
    policy: &Policy,
    class: ClosingClass,
    mode: ClassMode,
    days_in_mode: i64,
    evidence: &ClassEvidence,
    model_qualified: bool,
) -> ModeChange {
    if policy.is_off(class) {
        return ModeChange::Stay("class_off");
    }
    match mode {
        ClassMode::Off => ModeChange::Stay("class_off"),
        // Live from a day still to come: the clock was ahead when that day was stored. Evidence
        // is counted from that day, so no disagreement would be seen until it arrives.
        ClassMode::Live if days_in_mode < 0 => ModeChange::BackToShadow("back_ledger_inconsistent"),
        ClassMode::Live => {
            if evidence.disagreed > 0 {
                ModeChange::BackToShadow("back_disagreement")
            } else if evidence.canary_failures > 0 {
                ModeChange::BackToShadow("back_canary_failed")
            } else {
                ModeChange::Stay("live_and_clean")
            }
        }
        ClassMode::Shadow => {
            if evidence.disagreed > GO_LIVE_MAX_DISAGREEMENTS {
                ModeChange::RestartShadow("shadow_disagreement")
            } else if evidence.canary_failures > GO_LIVE_MAX_CANARY_FAILURES {
                ModeChange::RestartShadow("shadow_canary_failed")
            } else if days_in_mode < policy.go_live_shadow_days {
                ModeChange::Stay("shadow_too_short")
            } else if evidence.would_close < policy.go_live_min_would_close {
                ModeChange::Stay("shadow_too_few")
            } else if evidence.agreed < policy.go_live_min_agreed_samples {
                ModeChange::Stay("shadow_too_few_agreed")
            } else if class == ClosingClass::ModelExpected && !model_qualified {
                ModeChange::Stay("model_not_qualified")
            } else {
                ModeChange::GoLive
            }
        }
    }
}
