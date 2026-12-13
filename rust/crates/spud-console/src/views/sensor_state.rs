//! One reading of each named sensor, from every member the console reads, old and new
//! (`UI-DESIGN.md`, "One reading of each sensor"). Needs you's rows, Today's sensors line, the
//! sentence about interruptions that have passed and the Devices table all take a sensor's state
//! from [`read`], so no page can call a sensor fine that another calls in trouble.
//!
//! **Fine is a whitelist.** A sensor is fine only when every fact of [`FINE_WHEN`] is present, of
//! the right type and good. A fact absent, null, of another type, or a word not listed is
//! *unknown*, unless it is one of the bad values, which make it *trouble*. The states, worst first:
//! not seeing, partly failing, unknown, fine; and apart, held back on purpose by the site.
//!
//! No member the list needs is one that an older sensor build never sends: `sources_omitted` is
//! written by the manager for every sensor seen (0 when the sensor does not send it, which an
//! older sensor that never leaves a source out does not); `fim_reader`, `fim_loss` and
//! `fim_holes` are written by the manager only when there is something to say, so their absence
//! means none, for every build; `fault_recovered` and `fault_kinds` (newer) are never required,
//! only a `false` in them counts. So there is no second, shorter list.

use crate::live::{AgentDeviceHealth, AgentDeviceView, AgentDevices};

/// The whitelist: every fact a fine sensor has, as (fact, fine when, bad values that make it
/// trouble). Anything else (absent, null, another type, another word) is unknown. Held to by
/// [`read`] in this order; the walking test of `today_live` makes each fact unknown or bad.
pub const FINE_WHEN: [(&str, &str, &str); 14] = [
    ("held", "absent", "(present: held back on purpose, neither fine nor a failure)"),
    ("delivered", "true", "false and named past the silence limit: not seeing"),
    ("silent_after_seconds and silent_seconds", "both counts, silent below the limit", "silent at or past the limit: not seeing"),
    ("health", "an object", ""),
    ("health.seen", "true", ""),
    ("health.sources_reported", "true", ""),
    ("health.failing_count", "0", "above 0: partly failing"),
    ("health.sources_omitted", "0", "(above 0 is unknown: a left-out source may be failing)"),
    ("shortened", "absent or false", "(present otherwise: the detail was cut, unknown)"),
    ("health.fault_latched", "true or false", ""),
    ("health.fim_reader", "absent or ok", "missing, stale, refused: partly failing"),
    ("health.fim_loss", "absent, or unrecovered 0 and open_ms null", "unrecovered above 0, open_ms a time: partly failing"),
    ("health.fim_holes", "absent", "positive counts: not seeing"),
    ("health.fault_recovered and fault_kinds", "not false; absent or of their shape", "fault_recovered false, a kind's recovered false: partly failing"),
];

/// Why a sensor cannot be seen now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotSeeing {
    /// Named past the silence limit and never delivered.
    NeverDelivered,
    /// Silent past the limit, for this many seconds.
    Silent(u64),
    /// Folders it cannot watch.
    Holes,
}

/// Something failing in part on a sensor that is seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// Sources failing; `true` when one is a silent journal source.
    FailingSources(u64, bool),
    /// It says it has not recovered from a loss (`fault_recovered: false`, or a kind of
    /// `fault_kinds` marked not recovered).
    NotRecovered,
    /// Its root reader is `missing`, `stale` or `refused`.
    Reader(String),
    /// File-change losses whose re-read did not finish (`fim_loss.unrecovered`).
    LossUnrecovered(u64),
    /// A re-read after a loss is still open (`fim_loss.open_ms`).
    ReReading,
}

/// A sensor's one state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// Held back on purpose by the site's settings.
    Held,
    /// It cannot be seen now.
    NotSeeing(NotSeeing),
    /// It is seen, and something fails in part.
    PartlyFailing,
    /// A fact of the whitelist is not known: the words for each.
    Unknown(Vec<&'static str>),
    /// Every fact of the whitelist known and good.
    Fine,
}

/// One named sensor, read once.
#[derive(Clone, Debug)]
pub struct Reading<'a> {
    /// The manager's entry.
    pub device: &'a AgentDeviceView,
    /// Its one state.
    pub state: State,
    /// What fails in part, also on a sensor that is not seen for another reason (said beside it).
    pub troubles: Vec<Trouble>,
    /// It has folders it cannot watch.
    pub holes: bool,
    /// It keeps a latched fault.
    pub latched: bool,
    /// The latch is an interruption that has passed: only for a fine sensor.
    pub passed: bool,
}

impl Reading<'_> {
    /// Not seeing, or partly failing: trouble now.
    pub fn trouble(&self) -> bool {
        matches!(self.state, State::NotSeeing(_) | State::PartlyFailing)
    }

    /// Its health, when the record has it.
    pub fn health(&self) -> Option<&AgentDeviceHealth> {
        self.device.health.as_ref()
    }
}

/// A device the site names that has never delivered a record, once the manager has named it for
/// the silence limit.
pub fn never_delivered_past_limit(limit: Option<u64>, d: &AgentDeviceView) -> bool {
    d.delivered == Some(false) && matches!((limit, d.named_seconds), (Some(limit), Some(n)) if n >= limit)
}

/// Heard from now: it says it delivered, and its last record is within the silence limit.
pub fn heard(limit: Option<u64>, d: &AgentDeviceView) -> bool {
    d.delivered == Some(true) && matches!((limit, d.silent_seconds), (Some(limit), Some(s)) if s < limit)
}

/// Read one sensor against [`FINE_WHEN`].
pub fn read(limit: Option<u64>, d: &AgentDeviceView) -> Reading<'_> {
    let h = d.health.as_ref();
    let holes = h.is_some_and(|h| !h.fim_holes.is_empty());
    let latched = h.and_then(|h| h.fault_latched) == Some(true);
    let mut troubles = Vec::new();
    if let Some(h) = h {
        if let Some(n) = h.failing_count.filter(|n| *n > 0) {
            let journal = h.failing_sources.as_ref().is_some_and(|l| l.iter().any(|(_, s)| s == "journal_source_silent"));
            troubles.push(Trouble::FailingSources(n, journal));
        }
        // A false in the aggregate or in any kind is trouble by itself.
        if h.fault_recovered == Some(false) || h.fault_kinds.iter().any(|k| k.3 == Some(false)) {
            troubles.push(Trouble::NotRecovered);
        }
        if let Some(state) = h.fim_reader.as_deref().filter(|s| matches!(*s, "missing" | "stale" | "refused")) {
            troubles.push(Trouble::Reader(state.to_owned()));
        }
        if let Some(n) = h.fim_unrecovered.filter(|n| *n > 0) {
            troubles.push(Trouble::LossUnrecovered(n));
        }
        if h.fim_loss_open == Some(true) {
            troubles.push(Trouble::ReReading);
        }
    }
    let state = if d.held.is_some() {
        State::Held
    } else if never_delivered_past_limit(limit, d) {
        State::NotSeeing(NotSeeing::NeverDelivered)
    } else if let (Some(limit), Some(silent)) = (limit, d.silent_seconds)
        && silent >= limit
    {
        State::NotSeeing(NotSeeing::Silent(silent))
    } else if holes {
        State::NotSeeing(NotSeeing::Holes)
    } else if !troubles.is_empty() {
        State::PartlyFailing
    } else {
        let unknown = whitelist_gaps(limit, d);
        if unknown.is_empty() { State::Fine } else { State::Unknown(unknown) }
    };
    let passed = latched && state == State::Fine;
    Reading { device: d, state, troubles, holes, latched, passed }
}

/// The facts of [`FINE_WHEN`] that are not known and good, in words. Empty: fine.
fn whitelist_gaps(limit: Option<u64>, d: &AgentDeviceView) -> Vec<&'static str> {
    let mut gaps = Vec::new();
    match d.delivered {
        Some(true) => {}
        Some(false) => gaps.push("it has not delivered a record yet"),
        None => gaps.push("whether it delivered is not said"),
    }
    if !matches!((limit, d.silent_seconds), (Some(l), Some(s)) if s < l) {
        gaps.push("its silence cannot be judged");
    }
    if d.shortened {
        gaps.push("its detail was cut to keep the record small");
    }
    let Some(h) = d.health.as_ref() else {
        gaps.push("its health is not in the record");
        return gaps;
    };
    match h.seen {
        Some(true) => {}
        Some(false) => gaps.push("it has never reported its own health"),
        None => gaps.push("whether it reported its own health is not said"),
    }
    if h.sources_reported != Some(true) {
        gaps.push("it does not name its sources");
    }
    if h.failing_count != Some(0) {
        gaps.push("it does not say whether its sources work");
    }
    match h.sources_omitted {
        Some(0) => {}
        Some(_) => gaps.push("it left sources out of its report, and one of them may be failing"),
        None => gaps.push("whether it left sources out is not said"),
    }
    if h.fault_latched.is_none() {
        gaps.push("whether it keeps a fault is not said");
    }
    if h.fim_reader.is_some() {
        gaps.push("its root reader is in a state this console has no words for");
    }
    if !h.malformed.is_empty() {
        gaps.push("part of its report is not of the manager's shape");
    }
    gaps
}

/// Every named sensor read once, with what the manager's totals say beyond them.
#[derive(Clone, Debug)]
pub struct Fleet<'a> {
    /// One reading per named sensor read.
    pub readings: Vec<Reading<'a>>,
    /// Named sensors past what the console reads.
    pub not_shown: u64,
    /// Sensors the manager counts with folders they cannot watch, beyond those it names here
    /// (`watch_holes.sensors`; per-sensor detail may have been cut to keep the record small).
    pub holes_unnamed: u64,
    /// Sensors the manager counts with a root reader not working, beyond those named here
    /// (`watch_holes.root_readers_not_working`).
    pub readers_unnamed: u64,
    /// Both totals read (`watch_holes` present, each a count): otherwise nothing is said of all.
    pub totals_known: bool,
}

impl<'a> Fleet<'a> {
    /// Read every named sensor. `totals` are `watch_holes`'s two counts, each read on its own.
    pub fn read(limit: Option<u64>, named: &'a [AgentDeviceView], not_shown: u64, totals: Option<(Option<u64>, Option<u64>)>) -> Self {
        let readings: Vec<Reading<'a>> = named.iter().map(|d| read(limit, d)).collect();
        let named_holes = readings.iter().filter(|r| r.holes).count() as u64;
        let named_readers = readings.iter().filter(|r| r.troubles.iter().any(|t| matches!(t, Trouble::Reader(_)))).count() as u64;
        let (holes, readers) = totals.unwrap_or((None, None));
        Fleet {
            holes_unnamed: holes.map_or(0, |n| n.saturating_sub(named_holes)),
            readers_unnamed: readers.map_or(0, |n| n.saturating_sub(named_readers)),
            totals_known: holes.is_some() && readers.is_some(),
            readings,
            not_shown,
        }
    }

    /// Gate of "All N sensors are reporting" and of the sensors' part of "All alive": at least
    /// one sensor not held, every sensor not held read fine, the list not cut, the manager's
    /// totals read, and none beyond what the named sensors show.
    pub fn all_fine(&self) -> bool {
        self.watched() > 0
            && self.not_shown == 0
            && self.totals_known
            && self.holes_unnamed == 0
            && self.readers_unnamed == 0
            && self.readings.iter().all(|r| matches!(r.state, State::Fine | State::Held))
    }

    /// Sensors not held back.
    pub fn watched(&self) -> usize {
        self.readings.iter().filter(|r| r.state != State::Held).count()
    }

    /// Sensors held back on purpose.
    pub fn held(&self) -> u64 {
        self.readings.iter().filter(|r| r.state == State::Held).count() as u64
    }

    /// Sensors not held and heard from within the limit.
    pub fn heard(&self, limit: Option<u64>) -> usize {
        self.readings.iter().filter(|r| r.state != State::Held && heard(limit, r.device)).count()
    }

    /// How many sensors are in each kind of state: not seeing (silent or never), not seeing for
    /// holes (named and unnamed), partly failing (named and unnamed readers), unknown (and one
    /// more when the manager's totals were not read).
    pub fn counts(&self) -> (u64, u64, u64, u64) {
        let mut blind = 0u64;
        let mut holed = self.holes_unnamed;
        let mut partly = self.readers_unnamed;
        let mut unknown = 0u64;
        for r in &self.readings {
            match r.state {
                State::NotSeeing(NotSeeing::Holes) => holed += 1,
                State::NotSeeing(_) => blind += 1,
                State::PartlyFailing => partly += 1,
                State::Unknown(_) => unknown += 1,
                State::Fine | State::Held => {}
            }
        }
        (blind, holed, partly, unknown)
    }
}

/// A kind of latched fault, in a few words ("sends repeated").
pub fn fault_kind_words(kind: &str) -> &'static str {
    match kind {
        "uplink_incomplete" => "sends repeated",
        "fim_loss" => "file watch lost events",
        "source_loss" => "a source lost records",
        "journal_loss" => "journal records lost",
        "audit_incomplete" => "a check left unfinished",
        "fim_reader" => "root reader trouble",
        _ => "another kind",
    }
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The interruptions that have passed, in one sentence, grouped by the newest kind each sensor
/// names (`fault_kinds`). `None` when no latch has passed.
///
/// Gates: "All N sensors are reporting." only when [`Fleet::all_fine`]; otherwise the sentence
/// speaks only of the fine sensors. "It says it has recovered" only when every sensor in it says
/// `fault_recovered: true` and none marks a kind as not recovered.
pub fn passed_sentence(fleet: &Fleet<'_>) -> Option<String> {
    let passed: Vec<&Reading<'_>> = fleet.readings.iter().filter(|r| r.passed).collect();
    if passed.is_empty() {
        return None;
    }
    let total = fleet.watched() as u64;
    let n = passed.len() as u64;
    let head = if fleet.all_fine() {
        format!("All {} reporting. {n} recorded an earlier interruption", plural(total, "sensor is", "sensors are"))
    } else {
        format!("Of the sensors that are otherwise fine, {n} recorded an earlier interruption")
    };
    let mut kinds: Vec<(&'static str, u64)> = Vec::new();
    let mut unnamed = 0u64;
    for r in &passed {
        let newest = r.health().and_then(|h| h.fault_kinds.iter().min_by_key(|(_, _, ago, _)| ago.unwrap_or(u64::MAX)));
        match newest {
            Some((kind, _, _, _)) => {
                let words = fault_kind_words(kind);
                match kinds.iter_mut().find(|(w, _)| *w == words) {
                    Some((_, c)) => *c += 1,
                    None => kinds.push((words, 1)),
                }
            }
            None => unnamed += 1,
        }
    }
    kinds.sort_by_key(|k| std::cmp::Reverse(k.1));
    let sentence = if kinds.is_empty() {
        format!("{head}.")
    } else {
        let mut parts: Vec<String> = kinds.iter().map(|(w, c)| format!("{w} on {c}")).collect();
        if unnamed > 0 {
            parts.push(format!("not said on {unnamed}"));
        }
        format!("{head}: {}.", parts.join(", "))
    };
    let said_recovered = passed.iter().all(|r| {
        r.health().is_some_and(|h| h.fault_recovered == Some(true) && h.fault_kinds.iter().all(|k| k.3 != Some(false)))
    });
    let keeps = match (n, said_recovered) {
        (1, true) => "It says it has recovered; it keeps the record until it has run quietly for a while.",
        (1, false) => "It keeps the record until it has run quietly for a while.",
        (_, true) => "Each says it has recovered; each keeps the record until it has run quietly for a while.",
        (_, false) => "Each keeps the record until it has run quietly for a while.",
    };
    Some(format!("{sentence} {keeps}"))
}

/// The one gate of the passed-interruption sentence, for Today and the Devices table alike: the
/// record current, the sensor report without an error, its list read; then [`passed_sentence`]
/// (which says "all" only when [`Fleet::all_fine`]).
pub fn passed_sentence_for(d: &AgentDevices, fresh: bool, totals: Option<(Option<u64>, Option<u64>)>) -> Option<String> {
    if !fresh || d.health_error.is_some() {
        return None;
    }
    let named = d.named.as_deref()?;
    passed_sentence(&Fleet::read(d.silent_after_seconds, named, d.named_not_shown, totals))
}
