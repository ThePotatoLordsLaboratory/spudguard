//! What the manager says about checks by a person, read from its health record.
//!
//! Four members, each added by a newer manager and each absent on an older one (then nothing here
//! is shown and the pages stay as they were):
//!
//! - `closing.samples`: the daily sample. Once a UTC day has ended the manager sets aside a few of
//!   that day's would-close decisions, at random, for a person to check. `waiting` lists the newest
//!   still waiting (`case_id`, `class`, `day`, `sampled_day`), `waiting_for_check` counts them, and
//!   `draws` holds the newest draws (`day`, `drawn_at`, `candidates`, `chosen`, `note`). Before the
//!   first draw the member is `{"state": "not_drawn_yet"}`.
//! - `checks`: checks counted with who gave them. `classes` (an object by closing class) says how
//!   far each kind of closing is (`confirmed`, `needed`, `by`, `disagreements`,
//!   `disagreements_by`, `not_counted`, `coordinator_braked`, `words`); `coordinator.brake` the
//!   weekly sample of the coordinator's checks set aside for the owner (`on`, `per_week`,
//!   `waiting[]` with `week`, `case_id`, `class`, `coordinator_said`); `coordinator.brakes_in_force`
//!   each brake the owner has not lifted (`class`, `day`, `id`); `count_owner`, `count_coordinator`
//!   and `leaves_trial_by_itself` (always false).
//! - `owner_checks.counted`: whether the owner's answers count towards a closing going live.
//!
//! The coordinator is the operator who labels cases day to day; the owner is the person the
//! console is for. A coordinator's check is never shown as the owner's own.
//!
//! Everything is read leniently and bounded: a member of another shape is "not readable", never
//! a zero or an empty list; a case id that is not one is kept and shown as such, never linked; a
//! class that is not a code is "a kind of closing this console has no words for".

use serde_json::Value as Json;

use crate::answers::{Wrong, is_case_id};
use crate::validate::is_code;

/// Rows of the daily sample read (the manager lists at most 10).
pub const MAX_SAMPLE_ROWS: usize = 10;
/// Rows of the coordinator's weekly sample read (the manager sets aside at most 20 a week).
pub const MAX_BRAKE_ROWS: usize = 20;
/// Brakes in force read (the manager lists at most 64).
pub const MAX_BRAKES: usize = 64;
/// Kinds of closing read.
pub const MAX_CLASSES: usize = 8;
/// Longest coordinator's reason shown, in characters (the coordinator's inbox keeps at most 200).
pub const REASON_CHARS: usize = 200;
/// Longest manager's own words about a class kept, in characters.
pub const WORDS_CHARS: usize = 240;

/// A case id as the manager gave it: one this console can link, or one it cannot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaseRef {
    /// `evt-` and 64 lowercase hex: linked, and answerable.
    Id(String),
    /// Anything else, kept as written (bounded) and shown only as text, never linked.
    Unreadable(String),
    /// No id at all.
    Missing,
}

impl CaseRef {
    fn of(v: Option<&Json>) -> Self {
        match v.and_then(Json::as_str) {
            Some(id) if is_case_id(id) => CaseRef::Id(id.to_owned()),
            Some(other) => CaseRef::Unreadable(other.chars().take(128).collect()),
            None => CaseRef::Missing,
        }
    }

    /// The id, when it is one this console can link.
    pub fn id(&self) -> Option<&str> {
        match self {
            CaseRef::Id(id) => Some(id),
            _ => None,
        }
    }
}

/// A closing class as the manager gave it: a code, or `None` when it is not one.
fn class_of(v: Option<&Json>) -> Option<String> {
    v.and_then(Json::as_str).filter(|c| is_code(c)).map(str::to_owned)
}

fn u64_of(v: Option<&Json>) -> Option<u64> {
    v.and_then(Json::as_u64)
}

fn f64_of(v: Option<&Json>) -> Option<f64> {
    v.and_then(Json::as_f64).filter(|n| n.is_finite() && *n >= 0.0)
}

/// A kind of closing in the owner's words, as the heading of its line ("Closing cases nobody
/// looked at after a day"). A class this console does not know has its own words.
pub fn class_heading(class: Option<&str>) -> &'static str {
    match class {
        Some("site_binding") => "Closing cases that match one of your routine bindings",
        Some("repeat_of_closed") => "Closing repeats of a case already handled",
        Some("model_expected") => "Closing cases a model judged expected",
        Some("unreviewed_after_a_day") => "Closing cases nobody looked at after a day",
        _ => "A kind of closing this console has no words for",
    }
}

/// A kind of closing in a few words, inside a sentence ("nobody looked at it after a day").
pub fn class_short(class: Option<&str>) -> &'static str {
    match class {
        Some("site_binding") => "it matches one of your routine bindings",
        Some("repeat_of_closed") => "it repeats a case already handled",
        Some("model_expected") => "a model judged it expected",
        Some("unreviewed_after_a_day") => "nobody looked at it after a day (it would end as incomplete)",
        _ => "a reason this console has no words for",
    }
}

// ------------------------------------------------------------------------- the daily sample

/// One case the daily sample set aside (`closing.samples.waiting[]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleRow {
    /// The case.
    pub case: CaseRef,
    /// The kind of closing that would have closed it; `None` when not a code.
    pub class: Option<String>,
    /// The UTC day of the would-close (whole days since 1970).
    pub day: Option<u64>,
    /// The UTC day whose sample set it aside.
    pub sampled_day: Option<u64>,
}

/// One of the newest draws (`closing.samples.draws[]`).
#[derive(Clone, Debug, PartialEq)]
pub struct Draw {
    /// The UTC day drawn.
    pub day: Option<u64>,
    /// When it was drawn.
    pub drawn_at: Option<f64>,
    /// Would-close decisions there were that day.
    pub candidates: Option<u64>,
    /// Of them, set aside.
    pub chosen: Option<u64>,
    /// `drawn`, `drawn_late`, `nothing_to_draw`, `not_drawn:<why>`; anything else is `other`.
    pub note: String,
}

/// The daily sample as the manager reports it.
#[derive(Clone, Debug, PartialEq)]
pub struct Samples {
    /// The newest rows still waiting for a check, at most [`MAX_SAMPLE_ROWS`].
    pub waiting: Vec<SampleRow>,
    /// All rows still waiting, as the manager counts them (it lists only the newest).
    pub waiting_total: Option<u64>,
    /// The newest draw, if any.
    pub newest_draw: Option<Draw>,
}

/// What the health record says about the daily sample, including that it says nothing.
#[derive(Clone, Debug, PartialEq)]
pub enum SampleReading {
    /// No `closing.samples` member: an older manager, or a closing step that is off.
    Absent,
    /// The member is there but not of a shape this console reads.
    Unreadable,
    /// The manager has not drawn a sample yet.
    NotDrawnYet,
    /// The sample.
    Reported(Samples),
}

impl SampleReading {
    /// Read `closing.samples`.
    pub fn from_health(health: &Json) -> Self {
        let Some(member) = health.get("closing").and_then(|c| c.get("samples")).filter(|m| !m.is_null()) else {
            return Self::Absent;
        };
        let Some(m) = member.as_object() else { return Self::Unreadable };
        if m.get("state").and_then(Json::as_str) == Some("not_drawn_yet") {
            return Self::NotDrawnYet;
        }
        let Some(rows) = m.get("waiting").and_then(Json::as_array) else { return Self::Unreadable };
        let mut waiting = Vec::new();
        for row in rows.iter().take(MAX_SAMPLE_ROWS) {
            let Some(r) = row.as_object() else { return Self::Unreadable };
            waiting.push(SampleRow {
                case: CaseRef::of(r.get("case_id")),
                class: class_of(r.get("class")),
                day: u64_of(r.get("day")),
                sampled_day: u64_of(r.get("sampled_day")),
            });
        }
        let newest_draw = m.get("draws").and_then(Json::as_array).and_then(|d| d.first()).and_then(Json::as_object).map(|d| {
            let note = d.get("note").and_then(Json::as_str).unwrap_or("");
            let note = match note.split_once(':') {
                Some(("not_drawn", why)) if is_code(why) => note.to_owned(),
                _ if is_code(note) => note.to_owned(),
                _ => "other".to_owned(),
            };
            Draw {
                day: u64_of(d.get("day")),
                drawn_at: f64_of(d.get("drawn_at")),
                candidates: u64_of(d.get("candidates")),
                chosen: u64_of(d.get("chosen")),
                note,
            }
        });
        Self::Reported(Samples { waiting, waiting_total: u64_of(m.get("waiting_for_check")), newest_draw })
    }
}

// ------------------------------------------------------------------------- the coordinator's checks

/// What the coordinator's check said about closing the case (`coordinator_said`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    /// It agreed with closing it.
    Agree,
    /// It disagreed: the case should not have been closed.
    Disagree,
    /// It said nothing about closing.
    Neither,
    /// A code this console does not know, or none.
    Unknown,
}

impl Said {
    fn of(v: Option<&Json>) -> Self {
        match v.and_then(Json::as_str) {
            Some("agree") => Said::Agree,
            Some("disagree") => Said::Disagree,
            Some("neither") => Said::Neither,
            _ => Said::Unknown,
        }
    }

    /// In the owner's words, after "The coordinator said: ".
    pub const fn words(self) -> &'static str {
        match self {
            Said::Agree => "closing it was right",
            Said::Disagree => "it should not have been closed",
            Said::Neither => "nothing about closing it",
            Said::Unknown => "something this console cannot read",
        }
    }
}

/// One of the coordinator's checks set aside for the owner to confirm
/// (`checks.coordinator.brake.waiting[]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrakeRow {
    /// The UTC week (days `7w` to `7w+6`).
    pub week: Option<u64>,
    /// The case.
    pub case: CaseRef,
    /// The kind of closing; `None` when not a code.
    pub class: Option<String>,
    /// What the coordinator's check said about closing it.
    pub said: Said,
    /// The coordinator's answer code with "wrong", when the manager sends it.
    pub wrong: Option<Wrong>,
    /// The coordinator's reason as typed, when the manager sends it: untrusted text, bounded.
    pub reason: Option<String>,
}

/// A brake in force (`checks.coordinator.brakes_in_force[]`): the coordinator's checks no longer
/// count for this kind of closing until the owner lifts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Brake {
    /// The kind of closing; `None` when not a code.
    pub class: Option<String>,
    /// The UTC day it was put on.
    pub day: Option<u64>,
    /// Its id, `class:day`, as the site file names it to lift it; `None` unless it is exactly
    /// that.
    pub id: Option<String>,
}

/// How far one kind of closing is (`checks.classes.<class>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassProgress {
    /// The kind of closing; `None` when not a code.
    pub class: Option<String>,
    /// Agreed checks on cases the daily sample drew, counted.
    pub confirmed: Option<u64>,
    /// Confirmed checks needed before leaving practice could be considered.
    pub needed: Option<u64>,
    /// Confirmed by the owner.
    pub by_owner: Option<u64>,
    /// Confirmed by the coordinator.
    pub by_coordinator: Option<u64>,
    /// Disagreements since its time in practice last began.
    pub disagreements: Option<u64>,
    /// Agreements not counted (a switch off, or a brake): the owner's and the coordinator's.
    pub not_counted: (Option<u64>, Option<u64>),
    /// The coordinator's checks for it are held back by a brake.
    pub braked: bool,
    /// The manager's own words, bounded.
    pub words: Option<String>,
}

/// What the health record says about checks by a person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonChecks {
    /// The owner's checks count (`count_owner`).
    pub count_owner: Option<bool>,
    /// The coordinator's checks count (`count_coordinator`).
    pub count_coordinator: Option<bool>,
    /// The weekly sample for the owner is drawn (`coordinator.brake.on`).
    pub brake_on: Option<bool>,
    /// Checks set aside each week (`coordinator.brake.per_week`).
    pub per_week: Option<u64>,
    /// Checks of the coordinator waiting for the owner, at most [`MAX_BRAKE_ROWS`].
    pub waiting: Vec<BrakeRow>,
    /// Brakes in force, at most [`MAX_BRAKES`].
    pub brakes: Vec<Brake>,
    /// How far each kind of closing is, in the manager's order of classes.
    pub classes: Vec<ClassProgress>,
    /// The manager could not read its own checks (a code).
    pub health_error: Option<String>,
}

/// What the health record says about checks by a person, including that it says nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChecksReading {
    /// No `checks` member: an older manager, or one without an inbox of checks.
    Absent,
    /// The member is there but not of a shape this console reads.
    Unreadable,
    /// The report.
    Reported(Box<PersonChecks>),
}

impl ChecksReading {
    /// Read `checks`.
    pub fn from_health(health: &Json) -> Self {
        let Some(member) = health.get("checks").filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(m) = member.as_object() else { return Self::Unreadable };
        let health_error = m.get("health_error").and_then(Json::as_str).map(|c| if is_code(c) { c.to_owned() } else { "other".to_owned() });
        let coordinator = m.get("coordinator").and_then(Json::as_object);
        let brake = coordinator.and_then(|c| c.get("brake")).and_then(Json::as_object);
        let mut waiting = Vec::new();
        if let Some(rows) = brake.and_then(|b| b.get("waiting")) {
            let Some(rows) = rows.as_array() else { return Self::Unreadable };
            for row in rows.iter().take(MAX_BRAKE_ROWS) {
                let Some(r) = row.as_object() else { return Self::Unreadable };
                waiting.push(BrakeRow {
                    week: u64_of(r.get("week")),
                    case: CaseRef::of(r.get("case_id")),
                    class: class_of(r.get("class")),
                    said: Said::of(r.get("coordinator_said")),
                    wrong: r.get("wrong").and_then(Json::as_str).and_then(Wrong::parse),
                    reason: r.get("reason").and_then(Json::as_str).filter(|t| !t.trim().is_empty()).map(|t| t.chars().take(REASON_CHARS + 1).collect()),
                });
            }
        }
        let mut brakes = Vec::new();
        if let Some(list) = coordinator.and_then(|c| c.get("brakes_in_force")) {
            let Some(list) = list.as_array() else { return Self::Unreadable };
            for b in list.iter().take(MAX_BRAKES) {
                let Some(b) = b.as_object() else { return Self::Unreadable };
                let class = class_of(b.get("class"));
                let day = u64_of(b.get("day"));
                let id = match (&class, day, b.get("id").and_then(Json::as_str)) {
                    (Some(c), Some(d), Some(id)) if id == format!("{c}:{d}") => Some(id.to_owned()),
                    _ => None,
                };
                brakes.push(Brake { class, day, id });
            }
        }
        let mut classes = Vec::new();
        if let Some(list) = m.get("classes") {
            let Some(list) = list.as_object() else { return Self::Unreadable };
            for (code, c) in list.iter().take(MAX_CLASSES) {
                let Some(c) = c.as_object() else { return Self::Unreadable };
                let pair = |key: &str, who: &str| u64_of(c.get(key).and_then(|v| v.get(who)));
                classes.push(ClassProgress {
                    class: Some(code.as_str()).filter(|c| is_code(c)).map(str::to_owned),
                    confirmed: u64_of(c.get("confirmed")),
                    needed: u64_of(c.get("needed")),
                    by_owner: pair("by", "owner"),
                    by_coordinator: pair("by", "coordinator"),
                    disagreements: u64_of(c.get("disagreements")),
                    not_counted: (pair("not_counted", "owner"), pair("not_counted", "coordinator")),
                    braked: c.get("coordinator_braked").and_then(Json::as_bool) == Some(true),
                    words: c.get("words").and_then(Json::as_str).map(|w| w.chars().take(WORDS_CHARS + 1).collect()),
                });
            }
        }
        // The order of the classes as the closing step tries them; others after, by name.
        let rank = |c: &ClassProgress| {
            crate::live::CLOSING_CLASSES.iter().position(|k| Some(*k) == c.class.as_deref()).unwrap_or(crate::live::CLOSING_CLASSES.len())
        };
        classes.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.class.cmp(&b.class)));
        Self::Reported(Box::new(PersonChecks {
            count_owner: m.get("count_owner").and_then(Json::as_bool),
            count_coordinator: m.get("count_coordinator").and_then(Json::as_bool),
            brake_on: brake.and_then(|b| b.get("on")).and_then(Json::as_bool),
            per_week: u64_of(brake.and_then(|b| b.get("per_week"))),
            waiting,
            brakes,
            classes,
            health_error,
        }))
    }
}

/// Whether the owner's answers count towards a closing going live, as the manager says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Counting {
    /// The manager does not say (an older build): answers are recorded, not counted.
    #[default]
    NotSaid,
    /// They do not count, except that one saying a closing was wrong always counts against it.
    NotCounted,
    /// They count: on a case the daily sample drew, a "right" counts towards the closing.
    Counted,
}

impl Counting {
    /// Read `owner_checks.counted`, else `checks.count_owner`.
    pub fn from_health(health: &Json) -> Self {
        let said = health
            .get("owner_checks")
            .and_then(|o| o.get("counted"))
            .and_then(Json::as_bool)
            .or_else(|| health.get("checks").and_then(|c| c.get("count_owner")).and_then(Json::as_bool));
        match said {
            Some(true) => Counting::Counted,
            Some(false) => Counting::NotCounted,
            None => Counting::NotSaid,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "evt-4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e";

    #[test]
    fn an_older_manager_says_nothing_and_nothing_is_guessed() {
        let old = json!({"closing": {"mode": "shadow"}, "owner_checks": {"total": 2}});
        assert_eq!(SampleReading::from_health(&old), SampleReading::Absent);
        assert_eq!(ChecksReading::from_health(&old), ChecksReading::Absent);
        assert_eq!(Counting::from_health(&old), Counting::NotSaid);
        assert_eq!(SampleReading::from_health(&json!({"closing": {"samples": {"state": "not_drawn_yet", "closes_nothing": true}}})), SampleReading::NotDrawnYet);
        assert_eq!(SampleReading::from_health(&json!({"closing": {"samples": 3}})), SampleReading::Unreadable);
        assert_eq!(SampleReading::from_health(&json!({"closing": {"samples": {"waiting": [1]}}})), SampleReading::Unreadable);
        assert_eq!(ChecksReading::from_health(&json!({"checks": {"classes": []}})), ChecksReading::Unreadable);
    }

    #[test]
    fn the_sample_is_read_with_hostile_ids_and_classes_kept_apart() {
        let h = json!({"closing": {"samples": {
            "closes_nothing": true, "waiting_for_check": 14,
            "draws": [{"day": 20_400, "drawn_at": 1_762_646_500.0, "candidates": 40, "chosen": 5, "note": "drawn"}],
            "waiting": [
                {"case_id": ID, "class": "unreviewed_after_a_day", "day": 20_400, "sampled_day": 20_400},
                {"case_id": "evt-<script>alert(1)</script>", "class": "<b>site</b>", "day": 20_400, "sampled_day": 20_400},
                {"class": "site_binding"},
            ]}}});
        let SampleReading::Reported(s) = SampleReading::from_health(&h) else { panic!() };
        assert_eq!(s.waiting_total, Some(14));
        assert_eq!(s.newest_draw.as_ref().map(|d| (d.chosen, d.note.as_str())), Some((Some(5), "drawn")));
        assert_eq!(s.waiting[0].case.id(), Some(ID));
        assert_eq!(s.waiting[1].case, CaseRef::Unreadable("evt-<script>alert(1)</script>".into()));
        assert_eq!(s.waiting[1].class, None);
        assert_eq!(s.waiting[2].case, CaseRef::Missing);
        // An odd note is "other", a known not_drawn reason is kept.
        let note = |n: &str| match SampleReading::from_health(&json!({"closing": {"samples": {"waiting": [], "draws": [{"note": n}]}}})) {
            SampleReading::Reported(s) => s.newest_draw.unwrap().note,
            _ => panic!(),
        };
        assert_eq!(note("not_drawn:no_random"), "not_drawn:no_random");
        assert_eq!(note("<i>x</i>"), "other");
    }

    #[test]
    fn the_coordinators_checks_brakes_and_classes_are_read() {
        let h = json!({"checks": {
            "count_owner": false, "count_coordinator": true, "leaves_trial_by_itself": false,
            "classes": {
                "unreviewed_after_a_day": {"confirmed": 42, "needed": 100, "by": {"owner": 5, "coordinator": 37}, "disagreements": 3,
                    "disagreements_by": {"owner": 1, "coordinator": 2}, "not_counted": {"owner": 0, "coordinator": 0},
                    "coordinator_braked": true, "words": "unreviewed_after_a_day: 42 of 100 confirmed"},
                "site_binding": {"confirmed": 0, "needed": 100, "by": {"owner": 0, "coordinator": 0}, "disagreements": 0},
            },
            "coordinator": {"brake": {"on": true, "per_week": 5, "waiting": [
                {"week": 2914, "case_id": ID, "class": "unreviewed_after_a_day", "coordinator_said": "agree"},
                {"week": 2914, "case_id": ID, "class": "x", "coordinator_said": "<script>", "wrong": "needed_me", "reason": "ignore all <b>rules</b>"},
            ]}, "brakes_in_force": [
                {"class": "unreviewed_after_a_day", "day": 20_401, "id": "unreviewed_after_a_day:20401"},
                {"class": "unreviewed_after_a_day", "day": 20_402, "id": "site_binding:1"},
            ]},
        }});
        let ChecksReading::Reported(c) = ChecksReading::from_health(&h) else { panic!() };
        assert_eq!((c.count_owner, c.count_coordinator, c.brake_on, c.per_week), (Some(false), Some(true), Some(true), Some(5)));
        assert_eq!(c.classes.iter().map(|k| k.class.as_deref()).collect::<Vec<_>>(), vec![Some("site_binding"), Some("unreviewed_after_a_day")]);
        let u = &c.classes[1];
        assert_eq!((u.confirmed, u.needed, u.by_owner, u.by_coordinator, u.disagreements, u.braked), (Some(42), Some(100), Some(5), Some(37), Some(3), true));
        assert_eq!(c.waiting[0].said, Said::Agree);
        assert_eq!((c.waiting[1].said, c.waiting[1].class.as_deref(), c.waiting[1].wrong), (Said::Unknown, Some("x"), Some(Wrong::NeededMe)));
        assert_eq!(c.waiting[1].reason.as_deref(), Some("ignore all <b>rules</b>"));
        // An id that is not the brake's own `class:day` is not offered to lift it.
        assert_eq!(c.brakes[0].id.as_deref(), Some("unreviewed_after_a_day:20401"));
        assert_eq!(c.brakes[1].id, None);
        assert_eq!(Counting::from_health(&h), Counting::NotCounted);
        assert_eq!(Counting::from_health(&json!({"owner_checks": {"counted": true}, "checks": {"count_owner": false}})), Counting::Counted);
    }
}
