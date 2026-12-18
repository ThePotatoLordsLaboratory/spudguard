//! Today and Needs you on the live console, and what each line and row reads.
//!
//! Every figure comes from four reads, all through [`LiveSource`], all short and read-only:
//!
//! - the manager's health record (`health.json`): its age, and the members `agent_devices`,
//!   `feeds`, `agent_cases.announcements`, `closing`, `actions`, `review`, `notifications`,
//!   `last_upkeep_error` and `model`;
//! - the working store (the hot queue), three lists of at most one page each: critical cases,
//!   high cases, and cases waiting for review (`state=needs_review`);
//! - the newest daily brief (`briefs/YYYY-MM-DD.json`), through [`LiveSource::brief`]: its
//!   `needs_a_person` counts and the machines it names.
//!
//! A record older than [`crate::live::STALE_AFTER_SECONDS`], a store that was busy, and a brief
//! that is missing or not yesterday's are said so: the line is "Can't tell", its number is
//! "unknown", and Needs you says its list may be short.

use maud::{Markup, html};
use serde_json::Value as Json;

use super::live::{never_either, never_fact, never_label, never_unknown, render_overview, unrecovered_words};
use super::needs_you::{Need, NeedList, NeedsCount, Rank};
use super::sensor_state::{Fleet, NotSeeing, Reading, State, Trouble};
use super::today::{Figure, Line, TodayParts, counted, render_lines};
use super::{fold, notice, safe_text};
use crate::live::{
    ActionsReading, AgentAnnouncementsReading, AgentCasesReading, AgentDevicesReading, BRIEF_NEED_KINDS, Brief,
    ClosingMode, ClosingProgressReading, ClosingReading, Freshness, LiveCasePage, LiveCaseQuery, LiveCaseRow,
    LiveReading, LiveSource, Overview, ReviewReading, input_words,
};
use crate::logic::{Tone, format_age, format_duration, format_time, state_label, total_of};

/// Everything Today and Needs you read, read once per page.
#[derive(Clone, Debug)]
pub struct LiveDay {
    /// The console's clock.
    pub now: f64,
    /// The health record.
    pub health: LiveReading<Overview>,
    /// Critical cases in the working store.
    pub critical: LiveReading<LiveCasePage>,
    /// High cases in the working store.
    pub high: LiveReading<LiveCasePage>,
    /// Cases in the working store that wait for a person's review.
    pub review: LiveReading<LiveCasePage>,
    /// The newest daily brief, as written.
    pub brief: LiveReading<Json>,
    /// The looks, second form (`crate::looks::LooksAnswer`): both sides from one snapshot.
    /// `Unavailable(LOOKS_NOT_SUPPLIED)` is an older manager: nothing is cleared and nothing is
    /// said about looks.
    pub looks: LiveReading<crate::looks::LooksAnswer>,
}

/// How many cases of each side the page asks the source for.
pub const LOOKS_ASKED: u32 = 40;

/// The code of the row that counts the waiting cases the manager did not send: high, critical or
/// waiting for review, which of them is not known.
pub const MORE_WAITING: &str = "more_waiting";

/// A case the looks answer may hold (X1): high or critical, or waiting for review.
fn waits_for_a_person(r: &LiveCaseRow) -> bool {
    matches!(r.severity.as_deref(), Some("high" | "critical")) || r.state == "needs_review"
}

/// The plain critical, high and review lists, not read because the looks answer was (V12, X1).
pub const NOT_READ_LOOKS_ANSWERED: &str = "not_read_looks_answered";

/// The health record, as Today can use it.
enum Record<'a> {
    /// Current: the overview and its age in words.
    Live(&'a Overview, String),
    /// Read, but too old or without a usable time: why, in words.
    Old(String),
    /// Not read: why, in words.
    Missing(String),
}

const DETAIL: &str = "/#detail";
const NEEDS: &str = "/needs-you";
const SOURCE: &str = "/source";
/// The Devices table in the manager's detail on Today, which shows each sensor's condition.
const DEVICES: &str = "/#devices";
const MODEL: &str = "/model";
/// Today's words for groups of high would-be cases of the trial.
const HIGH_TRIAL: (&str, &str) =
    ("group of high or critical cases in the trial", "groups of high or critical cases in the trial");
/// Today's words for sensors with folders they cannot watch.
const HOLES: (&str, &str) = ("sensor cannot watch some folders", "sensors cannot watch some folders");

impl LiveDay {
    /// The four reads.
    /// The day from documents, without a server or a store (Z10): the health record as the
    /// manager writes it and the brief as its reader serves it (with `row_looks` beside it), read
    /// at `now`. The case lists are read as empty and the looks answer for cases as not supplied,
    /// so only the rows that are not cases, the conditions and yesterday's rows are on it. Then
    /// [`LiveDay::needs`] gives Needs you's lists (`items` that wait, `looked_at`, `notes`,
    /// `partial`, `gaps`), [`render_needs`] its page, and [`LiveDay::lines`] Today's sentences.
    pub fn from_documents(health: &Json, brief: Json, now: f64) -> Self {
        let empty = || {
            LiveReading::Available(LiveCasePage { rows: vec![], total: Some(0), has_more: false, sealed_scope: None })
        };
        LiveDay {
            now,
            health: LiveReading::Available(Overview::from_health(health, now)),
            critical: empty(),
            high: empty(),
            review: empty(),
            brief: LiveReading::Available(brief),
            looks: LiveReading::Unavailable(crate::looks::LOOKS_NOT_SUPPLIED),
        }
    }

    pub fn read(live: &dyn LiveSource, now: f64) -> Self {
        let health = match live.health() {
            LiveReading::Available(h) => {
                let mut o = Overview::from_health(&h, now);
                // The site's names for the black boxes' machines, whether or not admin is unlocked.
                o.blackbox.apply_labels(&live.blackbox_labels());
                LiveReading::Available(o)
            }
            LiveReading::Busy => LiveReading::Busy,
            LiveReading::Unavailable(code) => LiveReading::Unavailable(code),
        };
        let severity = |s: &'static str| LiveCaseQuery { severity: Some(s), ..LiveCaseQuery::default() };
        // One read for every case that waits for a person (V12, X1): the looks answer, which
        // covers the high and critical cases and those waiting for review. The plain critical,
        // high and review lists are read only as its fallback (an older manager, or the answer
        // failed).
        // A busy working store is not asked again in the same page: each try waits for the
        // writer, and the page must still answer quickly.
        let looks = live.looks_answer(LOOKS_ASKED);
        let busy = looks == LiveReading::Busy;
        let (critical, high) = match &looks {
            LiveReading::Available(_) => {
                (LiveReading::Unavailable(NOT_READ_LOOKS_ANSWERED), LiveReading::Unavailable(NOT_READ_LOOKS_ANSWERED))
            }
            _ if busy => (LiveReading::Busy, LiveReading::Busy),
            _ => {
                let critical = live.cases(&severity("critical"));
                let high =
                    if critical == LiveReading::Busy { LiveReading::Busy } else { live.cases(&severity("high")) };
                (critical, high)
            }
        };
        let review = match &looks {
            LiveReading::Available(_) => LiveReading::Unavailable(NOT_READ_LOOKS_ANSWERED),
            _ if busy || critical == LiveReading::Busy => LiveReading::Busy,
            _ => live.cases(&LiveCaseQuery { state: Some("needs_review"), ..LiveCaseQuery::default() }),
        };
        LiveDay { now, health, critical, high, review, brief: live.brief(), looks }
    }

    fn record(&self) -> Record<'_> {
        match &self.health {
            LiveReading::Available(o) => match o.freshness {
                Freshness::Fresh { age } => Record::Live(o, format_age(Some(age))),
                Freshness::Stale { age } => {
                    Record::Old(format!("the health record is {} old", format_duration(Some(age))))
                }
                Freshness::Unknown => Record::Old("the health record has no usable time".into()),
            },
            LiveReading::Busy => Record::Missing("the health record was busy".into()),
            LiveReading::Unavailable(code) if *code == crate::live::READ_OUT_OF_TIME => {
                Record::Missing("the health record could not be read in time".into())
            }
            LiveReading::Unavailable(_) => Record::Missing("the health record could not be read".into()),
        }
    }

    /// "health record 40 s ago", or why there is none.
    fn record_since(&self) -> String {
        match self.record() {
            Record::Live(_, age) => format!("health record {age}"),
            Record::Old(why) | Record::Missing(why) => why,
        }
    }

    /// The record's own time, for conditions it reports as "seconds since".
    fn record_time(&self) -> f64 {
        match &self.health {
            LiveReading::Available(o) => o.generated_at.unwrap_or(self.now),
            _ => self.now,
        }
    }

    // ------------------------------------------------------------ needs you

    /// Everything that waits for the owner.
    pub fn needs(&self) -> NeedList {
        let mut items: Vec<Need> = Vec::new();
        let mut gaps: Vec<String> = Vec::new();
        let mut partial: Vec<String> = Vec::new();
        let mut notes: Vec<(String, Option<(String, String)>)> = Vec::new();
        let mut looked_rows: Vec<crate::views::needs_you::LookedRow> = Vec::new();
        let mut looked_total = 0u64;
        // With looks (V3 to V7): the waiting cases from the manager's one snapshot, each decided
        // again by the one rule; without them (an older manager, or the answer unread): every
        // high and critical case waits, from the case lists.
        let mut cleared: std::collections::HashSet<String> = std::collections::HashSet::new();
        let looks = match &self.looks {
            LiveReading::Unavailable(code) if *code == crate::looks::LOOKS_NOT_SUPPLIED => None,
            other => Some(other),
        };
        match looks {
            Some(LiveReading::Available(a)) => {
                looked_total = self.reconcile(a, &mut items, &mut partial, &mut notes, &mut looked_rows, &mut cleared);
            }
            _ => {
                // A looks read that failed is a gap, whatever the fallback lists say (X3): which
                // cases were looked at is not known, so every case is listed as waiting.
                if let Some(failed) = looks {
                    let how = match failed {
                        LiveReading::Busy => "could not be read: the working store was busy",
                        LiveReading::Unavailable(code) if *code == crate::live::READ_OUT_OF_TIME => {
                            "could not be read in time"
                        }
                        _ => "could not be read",
                    };
                    gaps.push(format!("which cases someone has looked at {how}, so every case is listed as waiting"));
                }
                for (severity, page, rank, short) in [
                    ("critical", &self.critical, Rank::Critical, ("critical case", "critical cases")),
                    ("high", &self.high, Rank::High, ("high case", "high cases")),
                ] {
                    match page {
                        LiveReading::Available(p) => {
                            items.extend(
                                p.rows
                                    .iter()
                                    .map(|r| case_need(r, rank, short, severity_why(), "never_high_or_critical")),
                            );
                            more_cases(
                                &mut items,
                                &mut gaps,
                                p,
                                rank,
                                short,
                                severity,
                                LiveCaseQuery { severity: Some(severity), ..LiveCaseQuery::default() },
                            );
                        }
                        other => gaps.push(store_gap(other, &format!("{severity} cases"))),
                    }
                }
            }
        }
        // Where the listed high and critical cases come from (register N26): the working store,
        // for as long as it keeps them; earlier ones are in the archive.
        if let LiveReading::Available(a) = &self.looks
            && let Some(complete) = a.archive_complete
        {
            if !complete {
                partial.push(
                    "The manager is adding earlier archived high and critical cases. Some may still be missing here."
                        .into(),
                );
            }
        } else if let Record::Live(o, _) = self.record()
            && let Some(hold) = o.hot_hold_seconds
        {
            notes.push((format!("High and critical cases are listed while they are in the working store, which keeps them for {}; earlier ones are in the archive:", format_duration(Some(hold as f64))), Some(("Archived cases".into(), LiveCaseQuery { store: crate::live::CaseStore::Archived, ..LiveCaseQuery::default() }.href()))));
        }
        // The review list: only without the looks answer, which covers it (X1).
        match &self.review {
            _ if matches!(self.looks, LiveReading::Available(_)) => {}
            LiveReading::Available(p) => {
                let before = items.len();
                for r in &p.rows {
                    // A case looked at is not added again from the review list (V6).
                    if !cleared.contains(&r.id) && !items.iter().take(before).any(|n| n.link.1.ends_with(&r.id)) {
                        items.push(case_need(
                            r,
                            Rank::KeptOpen,
                            ("case to review", "cases to review"),
                            "The model finished its report; a person has to judge it.",
                            "needs_review",
                        ));
                    }
                }
                more_cases(
                    &mut items,
                    &mut gaps,
                    p,
                    Rank::KeptOpen,
                    ("case to review", "cases to review"),
                    "waiting for review",
                    LiveCaseQuery { state: Some("needs_review"), ..LiveCaseQuery::default() },
                );
            }
            other => gaps.push(store_gap(other, "cases waiting for review")),
        }
        let mut unsure = Vec::new();
        let mut rows_out = RowsOut::default();
        match self.record() {
            Record::Live(o, _) => self.conditions(o, &mut items, &mut gaps, &mut partial, &mut unsure, &mut rows_out),
            Record::Old(why) => gaps.push(format!("{why}, so sensor, input and model conditions are not current")),
            Record::Missing(why) => gaps.push(format!("{why}, so sensor, input and model conditions are not known")),
        }
        self.brief_needs(&mut items, &mut gaps, &mut partial, &mut rows_out);
        // Rows that are not cases a person has looked at (R8): shown apart, counted apart.
        looked_total = looked_total.saturating_add(rows_out.looked.len() as u64);
        looked_rows.extend(rows_out.looked);
        notes.extend(rows_out.notes);
        NeedList::new(items, gaps, self.now)
            .with_partial(partial)
            .with_unsure_now(unsure)
            .with_looks(looked_rows, looked_total, notes)
            .with_yesterday_looks(rows_out.yesterday)
    }

    /// The manager's answer about looks, checked (V3) and reconciled (V6): each case decided again
    /// by the one rule; a case twice, or on both sides, counted once as waiting; a case on a side
    /// the rule does not give it waits; a total below the cases sent; each makes the list
    /// incomplete. Returns how many cases were looked at.
    fn reconcile(
        &self,
        a: &crate::looks::LooksAnswer,
        items: &mut Vec<Need>,
        partial: &mut Vec<String>,
        notes: &mut Vec<(String, Option<(String, String)>)>,
        looked_rows: &mut Vec<crate::views::needs_you::LookedRow>,
        cleared: &mut std::collections::HashSet<String>,
    ) -> u64 {
        use crate::looks::{Decision, Waits, decide};
        let mut seen: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for e in a.waiting.cases.iter().chain(&a.looked_at.cases) {
            *seen.entry(e.row.id.as_str()).or_default() += 1;
        }
        let twice = seen.values().filter(|n| **n > 1).count();
        let mut listed: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut contradicted = 0usize;
        let mut moved = 0u64;
        // A looked-at total below the cases sent: none of them is taken as looked at (X4).
        let looked_short = a.looked_at.total < a.looked_at.cases.len() as u64;
        for (on_waiting, e) in
            a.waiting.cases.iter().map(|e| (true, e)).chain(a.looked_at.cases.iter().map(|e| (false, e)))
        {
            if !listed.insert(e.row.id.as_str()) {
                continue;
            }
            let decision = decide(&e.looks, self.now);
            let once = seen.get(e.row.id.as_str()) == Some(&1);
            let in_scope = waits_for_a_person(&e.row);
            match decision {
                // An entry the answer should not hold (neither high, critical nor waiting for
                // review) is listed once, as waiting, never under Looked at.
                Decision::LookedAt(by) if !on_waiting && once && !looked_short && in_scope => {
                    cleared.insert(e.row.id.clone());
                    looked_rows.push(looked_row(e, by));
                }
                Decision::LookedAt(_) => {
                    // Twice, on the waiting side although the rule clears it, or sent beside a
                    // total too low: it waits.
                    if once && in_scope && (on_waiting || !looked_short) {
                        contradicted += 1;
                    }
                    if !on_waiting {
                        moved += 1;
                    }
                    items.push(waiting_need(e, Waits::NoLook, self.now));
                }
                Decision::Waits(why) => {
                    if !on_waiting {
                        moved += 1;
                        if once && in_scope {
                            contradicted += 1;
                        }
                    }
                    items.push(waiting_need(e, why, self.now));
                }
            }
        }
        if twice > 0 {
            partial.push(format!(
                "{} came more than once in the manager's answer; each is counted once, as waiting.",
                counted(twice as u64, "case", "cases")
            ));
        }
        if contradicted > 0 {
            partial.push(format!(
                "The manager put {} on a side the rule does not give it; each is listed as waiting.",
                counted(contradicted as u64, "case", "cases")
            ));
        }
        if a.waiting.total < a.waiting.cases.len() as u64 {
            partial.push("The manager's count of cases waiting is below the cases it sent.".into());
        }
        if looked_short {
            partial.push("The manager's count of cases looked at is below the cases it sent, so each of them is listed as waiting.".into());
        }
        // The waiting cases not sent, as one row (the manager's true total of that side).
        // The manager's answer orders them but does not say which of them are high or critical
        // and which only wait for review: never counted as high or critical.
        let rest = a.waiting.total.saturating_sub(a.waiting.cases.len() as u64);
        if rest > 0 {
            items.push(Need {
                rank: Rank::Waiting, at: None, what: format!("{rest} more {} high, critical or waiting for review", if rest == 1 { "case that is" } else { "cases that are" }), detail: None, machine: "Several".into(),
                when: Some("Older than the ones above".into()),
                why: "Each waits for you: it is high, critical or waiting for review. The manager did not send them, so which is which is not known here.".into(),
                code: MORE_WAITING.into(), link: ("See them all".into(), LiveCaseQuery::default().href()),
                short: ("more case that is high, critical or waiting for review", "more cases that are high, critical or waiting for review"), weight: rest,
            });
        }
        // An entry that is neither high, critical nor waiting for review: the answer should not
        // hold it; it is listed as waiting, never called high, and the list is incomplete.
        let odd = a.waiting.cases.iter().chain(&a.looked_at.cases).filter(|e| !waits_for_a_person(&e.row)).count();
        if odd > 0 {
            partial.push(format!(
                "The manager sent {} neither high, critical nor waiting for review; each is listed as waiting.",
                counted(odd as u64, "case", "cases")
            ));
        }
        // Forgetting is safe and told (V7).
        if let Some(n) = a.forgotten.filter(|n| *n > 0) {
            notes.push((format!("The manager has dropped {} of the coordinator since it started; a case whose only check was among them waits again.", counted(n, "older check", "older checks")), None));
        }
        a.looked_at.total.saturating_sub(moved).max(looked_rows.len() as u64)
    }

    /// Conditions from a current health record.
    fn conditions(
        &self,
        o: &Overview,
        items: &mut Vec<Need>,
        gaps: &mut Vec<String>,
        partial: &mut Vec<String>,
        unsure: &mut Vec<String>,
        rows_out: &mut RowsOut,
    ) {
        let blind = ("sensor or input down", "sensors or inputs down");
        match &o.agent_devices {
            // A manager without the sensors' input says nothing of sensors; one that decides from
            // sensor records and leaves out their report is missing it.
            AgentDevicesReading::Absent if matches!(o.agent_cases, AgentCasesReading::Reported(_)) => {
                gaps.push("the sensor report is missing from the health record".into());
                unsure.push("Sensors not reported".into());
            }
            AgentDevicesReading::Absent => {}
            AgentDevicesReading::Unreadable => {
                gaps.push("the sensor report in the health record could not be read".into());
                unsure.push("Sensor report unreadable".into());
            }
            AgentDevicesReading::Reported(d) => {
                if d.health_error.is_some() {
                    gaps.push("the manager could not read its own sensor table".into());
                    unsure.push("Sensor table unreadable".into());
                }
                match &d.named {
                    None => {
                        gaps.push("the list of named sensors could not be read".into());
                        unsure.push("Sensor list unreadable".into());
                    }
                    Some(named) => {
                        let fleet = Fleet::read(d.silent_after_seconds, named, d.named_not_shown, o.notes.watch_totals);
                        self.sensor_rows(&fleet, d.silent_after_seconds, items, partial, unsure);
                    }
                }
            }
        }
        for w in o.notes.urgent_waiting() {
            // Its level as the manager gives it; without one, "high or critical", never a guess.
            let (rank, level) = match w.highest_level.as_deref() {
                Some("critical") => (Rank::Critical, "critical"),
                Some("high") => (Rank::High, "high"),
                _ => (Rank::HighOrCritical, "high or critical"),
            };
            items.push(Need {
                rank, at: w.since,
                what: format!("A {level} case is waiting to be stored"),
                detail: None, machine: "This manager".into(), when: Some(format!("Waiting {} so far", format_duration(w.seconds.map(|s| s as f64)))),
                why: format!("The room kept for high and critical cases is used up, so it waits in {}. It is stored once there is room.", super::notes::input_sentence_words(&w.input)),
                code: "urgent_waiting".into(), link: ("Manager detail".into(), DETAIL.into()),
                short: ("urgent case waiting to be stored", "urgent cases waiting to be stored"), weight: 1,
            });
        }
        for p in o.notes.disk_low() {
            items.push(Need {
                rank: Rank::Mismatch,
                at: None,
                what: format!(
                    "Disk space is low: {} free {}",
                    p.free_percent.map_or_else(|| "under 5%".to_owned(), |f| format!("{f}%")),
                    super::notes::place_words(&p.name)
                ),
                detail: None,
                machine: "This manager".into(),
                when: Some(format!("As of the {}", self.record_since())),
                why: "Under 5% free. When it is full the manager cannot store what it reads.".into(),
                code: "disk_low".into(),
                link: ("Manager detail".into(), DETAIL.into()),
                short: ("disk low", "disks low"),
                weight: 1,
            });
        }
        if o.notifications_failed.is_none() {
            partial.push(
                "Whether phone messages failed to send is not read, so one that failed may be missing here.".into(),
            );
            unsure.push("Phone messages not read".into());
        }
        if !o.upkeep_known {
            partial.push("Whether a housekeeping step failed is not read.".into());
            unsure.push("Housekeeping not read".into());
        }
        if matches!(o.agent_cases, AgentCasesReading::Absent)
            && matches!(o.agent_devices, AgentDevicesReading::Reported(_))
        {
            partial.push("The sensor cases report is missing beside the sensor report, so a change or high case may be missing here.".into());
            unsure.push("Sensor cases not reported".into());
        }
        if !o.feeds_read {
            gaps.push("the list of inputs is missing from the health record or could not be read".into());
            unsure.push("Inputs not reported".into());
        } else if !inputs_agree(o) {
            partial.push(
                "The record lists its inputs twice and the two lists do not agree, so an input may be missing here."
                    .into(),
            );
            unsure.push("Inputs listed differently".into());
        }
        // An input that does not say its state, or says quiet without the facts that make it so,
        // is not "reading": the list is incomplete.
        let unclear = o.feeds.iter().filter(|f| feed_unclear(f)).count() as u64;
        if unclear > 0 {
            partial.push(format!(
                "{} not say clearly whether {} reading, so an input that stopped may be missing here.",
                counted(unclear, "input does", "inputs do"),
                if unclear == 1 { "it is" } else { "they are" }
            ));
            unsure.push(counted(unclear, "input unclear", "inputs unclear"));
        }
        for f in &o.feeds {
            // An input in error and a stale input are not seeing; an error wins. `quiet` is not stale.
            if feed_stale(f) {
                let input = safe_text(input_words(&f.name), 40);
                let age =
                    f.file_age_seconds.map_or_else(|| "longer than its limit".to_owned(), |a| format_duration(Some(a)));
                let limit = f.stale_after_seconds.map_or_else(
                    || "its limit".to_owned(),
                    |l| format!("its limit of {}", format_duration(Some(l as f64))),
                );
                items.push(Need {
                    rank: Rank::Blind, at: None,
                    what: format!("The input {input} has had nothing new for {age}"),
                    detail: None, machine: "This manager".into(), when: Some(format!("As of the {}", self.record_since())),
                    why: format!("Past {limit}, and nothing says its source is only quiet: what it would show is not seen until it reads something new."),
                    code: "stale".into(), link: ("Sensors and inputs".into(), SOURCE.into()), short: blind, weight: 1,
                });
            }
            if feed_stopped(f) {
                let code = f.last_error.as_deref().map_or_else(|| "error".to_owned(), |c| safe_text(c, 48));
                items.push(Need {
                    rank: Rank::Blind,
                    at: None,
                    what: format!("The input {} stopped reading", safe_text(input_words(&f.name), 40)),
                    detail: None,
                    machine: "This manager".into(),
                    when: Some(format!("As of the {}", self.record_since())),
                    why: "An input that stopped adds no cases: what it would show is not seen.".into(),
                    code,
                    link: ("Sensors and inputs".into(), SOURCE.into()),
                    short: blind,
                    weight: 1,
                });
            }
        }
        // High would-be cases of the trial: no case is opened for them, so the working store does
        // not list them. One row per machine and rule, as the manager groups them; a manager that
        // opens cases lists them in the working store, so then nothing here.
        if let AgentCasesReading::Reported(c) = &o.agent_cases
            && c.mode == crate::live::AgentCasesMode::Shadow
            && c.high_today.is_none()
        {
            partial.push("This manager does not list the trial's high would-be cases, and the case list does not have them, so they may be missing here.".into());
            unsure.push("High trial cases not listed".into());
        }
        if let AgentCasesReading::Reported(c) = &o.agent_cases
            && c.mode == crate::live::AgentCasesMode::Shadow
            && let Some(why) = c.high_today.as_ref().and_then(crate::live::HighToday::incomplete)
        {
            partial.push(why.into());
            unsure.push("High trial cases not counted whole".into());
        }
        if let AgentCasesReading::Reported(c) = &o.agent_cases
            && c.mode == crate::live::AgentCasesMode::Shadow
            && let Some(high) = &c.high_today
        {
            let state = RowLooksState::of(c.row_looks.as_ref(), o.row_looks_cut);
            let why = if state.served() {
                "These are would-be cases of the trial: sensor records rated high or critical today that no case was opened for, so the case list does not have them. They are listed for you to look at. The coordinator can record a look at one of these rows; you cannot answer about them here yet."
            } else {
                "These are would-be cases of the trial: sensor records rated high or critical today that no case was opened for, so the case list does not have them. They are listed for you to look at; an answer about them cannot be recorded here yet."
            };
            // The console's sentence has fixed words; the machine is shown as the machine, and the
            // rule in the manager's words, fenced as whose they are.
            let row = |what: String, machine: String, rule: Option<String>, weight: u64| Need {
                rank: Rank::HighOrCritical,
                at: None,
                what,
                detail: rule.map(super::needs_you::Said::manager_rule),
                machine,
                when: Some("Today (UTC)".into()),
                why: why.into(),
                code: "high_today".into(),
                link: ("Manager detail".into(), DETAIL.into()),
                short: HIGH_TRIAL,
                weight,
            };
            // The evidence beside each group (R6): by position, only when every group was read in
            // the manager's order, and its key members exactly the group's.
            let looks_list = high.group_looks.as_ref().filter(|_| !high.malformed);
            for (i, (machine, rule_key, n)) in high.groups.iter().enumerate().filter(|(_, (_, _, n))| *n > 0) {
                // The manager's words for the rule when it sends them; else its key.
                let rule = match high.rule_words.iter().find(|(k, _)| k == rule_key) {
                    Some((_, words)) => safe_text(words, 80),
                    None => format!("Rule {}", safe_text(rule_key, 40)),
                };
                let what = format!(
                    "{} of the trial today, on one machine and one rule",
                    counted(*n, "high or critical would-be case", "high or critical would-be cases")
                );
                let evidence = row_evidence(
                    looks_list,
                    i,
                    high.groups.len(),
                    &[("machine", Some(machine)), ("rule", Some(rule_key))],
                    None,
                );
                match row_outcome(state, evidence, self.now) {
                    // What it covered, from the look's own stored count, never the row's now (Z4).
                    RowOutcome::Looked(look, _) => rows_out.looked.push(row_looked(
                        what,
                        safe_text(machine, 48),
                        None,
                        &look,
                        covered_then(look.count, "then"),
                        DETAIL,
                    )),
                    RowOutcome::Waits(first, said, _) => {
                        let mut need = row(what, safe_text(machine, 48), Some(rule), 1);
                        attach(&mut need, &first, said);
                        items.push(need);
                    }
                }
            }
            // The rest stands for as many groups as the manager says (`more_groups`); without it,
            // one, and the list is marked incomplete (`HighToday::incomplete`).
            if let Some(more) = high.more.filter(|n| *n > 0) {
                let (where_, weight) = match high.more_groups.filter(|g| *g > 0) {
                    Some(g) => (format!("in {}", counted(g, "other group", "other groups")), g),
                    None => ("in other groups".to_owned(), 1),
                };
                items.push(row(
                    format!(
                        "{} of the trial today, {where_}",
                        counted(more, "more high or critical would-be case", "more high or critical would-be cases")
                    ),
                    "Several".into(),
                    None,
                    weight,
                ));
            }
        }
        // Forgetting is safe and told (R9): a row whose only look was dropped waits again.
        if let AgentCasesReading::Reported(c) = &o.agent_cases
            && let Some(n) =
                c.row_looks.as_ref().and_then(|r| r.get("forgotten")).and_then(Json::as_u64).filter(|n| *n > 0)
        {
            rows_out.notes.push((format!("The manager has dropped looks about {} since it began to keep looks about rows; a row whose only look was among them waits again.", counted(n, "older row", "older rows")), None));
        }
        if let AgentCasesReading::Reported(c) = &o.agent_cases
            && c.row_looks.is_some()
            && o.row_looks_cut
        {
            rows_out.notes.push(("The looks about rows that are not cases were left out of the health record to keep it small; those rows still wait.".into(), None));
        }
        match &o.agent_cases {
            AgentCasesReading::Reported(c) => match &c.announcements {
                AgentAnnouncementsReading::Reported(a) => {
                    let row = |what: String, detail: Option<super::needs_you::Said>, why: String, when: &str| Need {
                        rank: Rank::Mismatch, at: None, what, detail, machine: "See the sensor records".into(), when: Some(when.into()),
                        why, code: "announcement_mismatch".into(),
                        link: ("Manager detail".into(), DETAIL.into()), short: ("change not announced", "changes not announced"), weight: 1,
                    };
                    match a.unresolved {
                        // Only what nothing explains waits; what could not be compared and removals
                        // an announced replacement completed are lines of detail.
                        Some(n) if n > 0 => {
                            // Each listed change's evidence (R6), by position, only when the list was
                            // read whole and in the manager's order, its key exactly the change's.
                            let state = RowLooksState::of(c.row_looks.as_ref(), o.row_looks_cut);
                            let listed: &[crate::live::UnresolvedChange] = a.unresolved_list.as_deref().unwrap_or(&[]);
                            let looks_list = a.unresolved_looks.as_ref().filter(|_| a.unresolved_list_whole);
                            let mut waiting: Vec<&crate::live::UnresolvedChange> = Vec::new();
                            let mut notes_why: Vec<String> = Vec::new();
                            let mut words: Vec<super::needs_you::Said> = Vec::new();
                            // One listed change is one row (Z2): a look about one change of a file does
                            // not cover another change of the same file.
                            let evidences: Vec<Option<crate::looks::RowEvidence>> = listed.iter().enumerate()
                                .map(|(i, (machine, path, _, _))| row_evidence(looks_list, i, listed.len(), &[("machine", Some(machine)), ("path", path.as_deref())], None))
                                .collect();
                            for (i, change) in listed.iter().enumerate() {
                                let (machine, path, _, _) = change;
                                let same_file_looked = listed.iter().zip(&evidences).enumerate().any(|(j, ((m, p, _, _), e))| {
                                    j != i && m == machine && p == path && e.as_ref().is_some_and(|e| e.look.is_some())
                                });
                                match row_outcome(state, evidences.get(i).cloned().flatten(), self.now) {
                                    RowOutcome::Looked(look, record) => rows_out.looked.push(row_looked(
                                        "A change that did not match an announcement".into(), safe_text(machine, 48),
                                        Some(super::needs_you::Said::watched(path.as_deref().map_or_else(|| "path not available".to_owned(), |p| safe_text(p, 120)))),
                                        &look, record.map_or_else(|| "It covered this change.".to_owned(), |r| format!("It covered this change (record {r}).")), DETAIL,
                                    )),
                                    RowOutcome::Waits(first, said, recorded) => {
                                        waiting.push(change);
                                        let first = if recorded == crate::views::needs_you::YesterdayLook::None && same_file_looked && state == RowLooksState::Served {
                                            "No look is about this change; a look about another change of the same file does not cover it. ".to_owned()
                                        } else {
                                            first
                                        };
                                        if !first.is_empty() {
                                            notes_why.push(format!("Change {} of the list: {}", waiting.len(), first.trim_end()));
                                        }
                                        words.extend(said);
                                    }
                                }
                            }
                            let cleared = (listed.len() - waiting.len()) as u64;
                            let n_wait = n.saturating_sub(cleared);
                            // Every change looked at: no row waits.
                            if n_wait > 0 {
                                let detail = Some(&waiting).filter(|l| !l.is_empty()).map(|l| {
                                    super::needs_you::Said::watched(l.iter().map(|(machine, path, reason, ago)| format!("{}: {} ({}, {})",
                                        safe_text(machine, 48), path.as_deref().map_or_else(|| "path not available".to_owned(), |p| safe_text(p, 120)), unresolved_words(reason), format_age(ago.map(|s| s as f64)))).collect::<Vec<_>>().join("; "))
                                });
                                let n = n_wait;
                                let mut why = "A file changed in a way no announcement covers, and nothing explains it.".to_owned();
                                if let Some(c) = a.not_comparable.filter(|c| *c > 0) {
                                    why.push_str(&format!(" {c} more could not be compared: the sensor sends no content for that folder."));
                                }
                                if let Some(r) = a.removals_completed.filter(|r| *r > 0) {
                                    why.push_str(&format!(" {} by an announced replacement are not counted here.", counted(r, "removal completed", "removals completed")));
                                }
                                if (waiting.len() as u64) < n {
                                    why.push_str(" The list shows the first of them.");
                                }
                                if state.served() && (listed.len() as u64) < a.unresolved.unwrap_or(0) {
                                    why.push_str(" Whether someone has looked at the changes not listed is not known here.");
                                }
                                for note in &notes_why {
                                    why.push(' ');
                                    why.push_str(note);
                                }
                                let mut need = row(format!("{} did not match an announcement, and nothing explains {}", counted(n, "change", "changes"), if n == 1 { "it" } else { "them" }), detail, why, "Today");
                                chain_words(&mut need, words);
                                items.push(need);
                            }
                        }
                        Some(_) => {}
                        // Neither count readable: nothing can be said of them.
                        None if a.mismatch.is_none() => partial.push("The announced changes are reported without a count, so a change that did not match may be missing here.".into()),
                        // An older manager counts every kind together: one thing, said carefully.
                        None => {
                            if let Some(n) = a.mismatch.filter(|n| *n > 0) {
                                items.push(row(
                                    format!("{} not matched to an announcement; this build cannot tell how many could not be compared", counted(n, "change was", "changes were")),
                                    None,
                                    "This manager does not say which of them nothing explains: some may be removals an announced replacement completed, or changes in a folder the sensor sends no content for.".into(),
                                    // Its counter runs since its store began, not today alone.
                                    "Since this manager began counting, not today alone",
                                ));
                            }
                        }
                    }
                }
                AgentAnnouncementsReading::Unreadable => gaps.push("the announced changes could not be read".into()),
                AgentAnnouncementsReading::Absent => partial.push("This manager does not report announced changes, so a change that did not match may be missing here.".into()),
            },
            AgentCasesReading::Unreadable => {
                gaps.push("the sensor cases report could not be read".into());
                unsure.push("Sensor cases unreadable".into());
            }
            AgentCasesReading::Absent => {}
        }
        // The closing trial's holds by reason are a statistic, not things that wait: they are told
        // under "Decided without you?" ([`LiveDay::decided_detail`]) and add nothing here.
        if let ClosingReading::Reported(c) = &o.closing
            && c.health_error.is_some()
        {
            gaps.push("the manager could not read its closing record".into());
        }
        if let ReviewReading::Reported(r) = &o.review
            && r.health_error.is_some()
        {
            gaps.push("the manager could not read its own review records".into());
            unsure.push("Model records unreadable".into());
        }
        // A reviewer state this console has no words for, or an active reviewer whose counts of
        // today are not read: a row it should have may be missing.
        if let ReviewReading::Reported(r) = &o.review {
            if !matches!(r.state.as_str(), "active" | "off" | "fault" | "standing_back") {
                partial.push("The model reviewer reports a state this console has no words for.".into());
                unsure.push("Model state unclear".into());
            } else if r.state == "active" && (r.answers_today.is_none() || r.failed_today.is_none()) {
                partial.push(
                    "The model's answers of today could not be counted, so a failing model may be missing here.".into(),
                );
                unsure.push("Model answers not counted".into());
            }
        }
        match &o.review {
            ReviewReading::Reported(r) => {
                let model = |what: String, why: String, code: String, short| Need {
                    rank: Rank::Model,
                    at: None,
                    what,
                    detail: None,
                    machine: "The model host".into(),
                    when: Some("Today (UTC)".into()),
                    why,
                    code,
                    link: ("The model page".into(), MODEL.into()),
                    short,
                    weight: 1,
                };
                if r.state == "fault" {
                    let code = r.fault.as_deref().map_or_else(|| "fault".to_owned(), |c| safe_text(c, 48));
                    let (why, _) = crate::model::fault_words(r.fault.as_deref(), r.fault_detail.as_deref());
                    items.push(model(
                        "The model reviewer stopped".into(),
                        format!("It asks nothing until it is looked at: {why}."),
                        code,
                        ("model stopped", "model stopped"),
                    ));
                } else if r.state == "standing_back" {
                    let until = r.standing_back_until.map_or_else(|| "a time not reported".to_owned(), clock);
                    items.push(model(
                        "The model reviewer is standing back".into(),
                        format!("It paused after failures in a row and asks nothing until {until}."),
                        "standing_back".into(),
                        ("model standing back", "model standing back"),
                    ));
                } else if let Some(n) =
                    r.failed_today.filter(|n| model_failing_often(*n, r.calls_today, r.answers_today))
                {
                    items.push(model(
                        format!("The model gave no usable answer {} today", counted(n, "time", "times")),
                        "More than 5% of today's calls: it timed out, could not be reached, or answered in a form that cannot be used.".into(),
                        "model_no_answer".into(), ("model failure", "model failures"),
                    ));
                }
            }
            ReviewReading::Unreadable => {
                gaps.push("the model reviewer's report could not be read".into());
                unsure.push("Model reviewer unreadable".into());
            }
            // Switched off is not a report missing.
            ReviewReading::Absent if o.model.as_deref() == Some("none") => {}
            ReviewReading::Absent => {
                partial.push("The manager names a model but does not report on its model reviewer, so a reviewer that stopped may be missing here.".into());
                unsure.push("Model reviewer not reported".into());
            }
        }
    }

    /// One row per sensor in trouble, from its one reading (`sensor_state`): not seeing, or partly
    /// failing; a sensor that cannot be judged makes the list incomplete; the manager's totals the
    /// named sensors do not show give a row each.
    fn sensor_rows(
        &self,
        fleet: &Fleet<'_>,
        limit: Option<u64>,
        items: &mut Vec<Need>,
        partial: &mut Vec<String>,
        unsure: &mut Vec<String>,
    ) {
        let t0 = self.record_time();
        let blind = ("sensor or input down", "sensors or inputs down");
        if fleet.not_shown > 0 {
            partial.push(format!("{} named sensors are not shown: the list is longer than this console reads, so one of them that is silent or failing may be missing here.", fleet.not_shown));
            unsure.push("Sensor list cut".into());
        }
        if !fleet.totals_known {
            partial.push("The manager's totals of sensors with folders they cannot watch and of root readers down were not read, so such a sensor may be missing here.".into());
            unsure.push("Sensor totals not read".into());
        }
        let mut not_judged = 0u64;
        for r in &fleet.readings {
            let dev = r.device;
            let machine =
                dev.name.as_deref().map_or_else(|| "A sensor the site does not name".to_owned(), |n| safe_text(n, 48));
            let base = |rank, at, what: String, why: String, code: &str, short| Need {
                rank,
                at,
                what,
                detail: None,
                machine: machine.clone(),
                when: None,
                why,
                code: code.into(),
                link: ("The sensor in Devices".into(), DEVICES.into()),
                short,
                weight: 1,
            };
            let latched_at = r.health().and_then(|h| h.fault_latched_seconds).map(|s| t0 - s as f64);
            match &r.state {
                State::NotSeeing(NotSeeing::NeverDelivered) => items.push(base(
                    Rank::Blind,
                    dev.named_seconds.map(|s| t0 - s as f64),
                    "The sensor is named in the site file but has never sent a record".into(),
                    format!(
                        "Named for longer than the silence limit of {} without a record.",
                        format_duration(limit.map(|l| l as f64))
                    ),
                    "never_delivered",
                    blind,
                )),
                State::NotSeeing(NotSeeing::Silent(silent)) => items.push(base(
                    Rank::Blind,
                    Some(t0 - *silent as f64),
                    format!("The sensor has sent nothing for {}", format_duration(Some(*silent as f64))),
                    format!("Silent for longer than the limit of {}.", format_duration(limit.map(|l| l as f64))),
                    "silent",
                    blind,
                )),
                // One row for the sensor, which also says what else fails on it.
                State::NotSeeing(NotSeeing::Holes) => {
                    let holes = r.health().map(|h| h.fim_holes.as_slice()).unwrap_or_default();
                    let folders = holes.iter().map(|(_, n)| *n).fold(0u64, u64::saturating_add);
                    let reasons: Vec<String> =
                        holes.iter().map(|(r, n)| format!("{n} {}", crate::manager_notes::hole_words(r))).collect();
                    let mut why = format!(
                        "{}. What happens in them is not seen until this is fixed.",
                        capital(&reasons.join(", "))
                    );
                    for t in &r.troubles {
                        why.push(' ');
                        why.push_str(&trouble_also(t, r));
                    }
                    items.push(base(
                        Rank::Blind,
                        None,
                        format!(
                            "{} on the sensor {} not watched",
                            counted(folders, "folder", "folders"),
                            if folders == 1 { "is" } else { "are" }
                        ),
                        why,
                        "watch_hole",
                        HOLES,
                    ));
                }
                State::PartlyFailing => {
                    let Some(first) = r.troubles.first() else { continue };
                    let (what, code, short) = trouble_head(first);
                    let why = r.troubles.iter().map(|t| trouble_why(t, r)).collect::<Vec<_>>().join(" ");
                    let at = if matches!(first, Trouble::NotRecovered) { latched_at } else { None };
                    items.push(base(Rank::Mismatch, at, what, why, code, short));
                }
                State::Unknown(_) => not_judged += 1,
                // Held back on purpose: no row; told among what needs nobody.
                State::Fine | State::Held => {}
            }
        }
        if not_judged > 0 {
            partial.push(format!(
                "{} not report everything needed to judge {}, so a sensor in trouble may be missing here.",
                counted(not_judged, "sensor does", "sensors do"),
                if not_judged == 1 { "it" } else { "them" }
            ));
            unsure.push(format!("{} not judged", counted(not_judged, "sensor", "sensors")));
        }
        // The manager's totals beyond the named sensors (their detail may have been cut).
        if fleet.holes_unnamed > 0 {
            items.push(Need {
                rank: Rank::Blind, at: None,
                what: format!("{} cannot watch some folders", counted(fleet.holes_unnamed, "more sensor", "more sensors")),
                detail: None, machine: "Not named in the health record".into(), when: Some(format!("As of the {}", self.record_since())),
                why: "The manager counts them but did not say which. What happens in those folders is not seen until this is fixed.".into(),
                code: "watch_hole".into(), link: ("Manager detail".into(), DEVICES.into()), short: HOLES, weight: fleet.holes_unnamed,
            });
        }
        if fleet.readers_unnamed > 0 {
            items.push(Need {
                rank: Rank::Mismatch,
                at: None,
                what: format!(
                    "{} a root reader that is not working",
                    counted(fleet.readers_unnamed, "more sensor has", "more sensors have")
                ),
                detail: None,
                machine: "Not named in the health record".into(),
                when: Some(format!("As of the {}", self.record_since())),
                why: "The manager counts them but did not say which. Folders only root can read are not watched there."
                    .into(),
                code: "root_reader".into(),
                link: ("Manager detail".into(), DEVICES.into()),
                short: ("sensor partly failing", "sensors partly failing"),
                weight: fleet.readers_unnamed,
            });
        }
    }

    /// What yesterday's brief counts under "needs a person". High and critical cases are left
    /// out: the working store lists each case, and the trial's would-be cases come from the
    /// health record (`agent_cases.high_today`), both newer than any brief.
    fn brief_needs(
        &self,
        items: &mut Vec<Need>,
        gaps: &mut Vec<String>,
        partial: &mut Vec<String>,
        rows_out: &mut RowsOut,
    ) {
        let json = match &self.brief {
            LiveReading::Available(json) => json,
            LiveReading::Busy => return gaps.push("the daily brief was busy".into()),
            LiveReading::Unavailable(code) if *code == crate::live::READ_OUT_OF_TIME => {
                return gaps.push("yesterday's daily brief could not be read in time".into());
            }
            LiveReading::Unavailable(code) => {
                return gaps.push(format!("yesterday's daily brief is not readable here ({code})"));
            }
        };
        let brief = match Brief::from_json(json) {
            Ok(b) => b,
            Err(code) => return gaps.push(format!("yesterday's daily brief could not be read ({code})")),
        };
        let today = (self.now / 86_400.0).floor() as u64;
        if brief.day_number.saturating_add(1) < today {
            return gaps.push(format!("the newest daily brief is for {}, not yesterday", brief.day));
        }
        // A stored brief that could not count everything was read: it is incomplete in itself
        // (written again by a later build, say), which is not a source that could not be read.
        let uncounted: Vec<&str> = brief
            .needs
            .iter()
            .filter(|(k, c)| c.is_none() && *k != "stall_messages")
            .filter_map(|(k, _)| BRIEF_NEED_KINDS.iter().find(|(kind, _, _)| kind == k).map(|(_, _, many)| *many))
            .collect();
        if !uncounted.is_empty() {
            let list = match uncounted.split_last() {
                Some((last, [])) => (*last).to_owned(),
                Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
                None => String::new(),
            };
            partial.push(format!("Yesterday's stored brief is incomplete: it could not count {list}, so those of yesterday may be missing here."));
        } else if brief.complete == Some(false) {
            partial.push("Yesterday's stored brief is incomplete: it says it could not count everything, so some of yesterday may be missing here.".into());
        } else if brief.complete.is_none() {
            partial.push("Yesterday's stored brief does not say whether it could count everything, so some of yesterday may be missing here.".into());
        }
        if !brief.missing_kinds.is_empty() {
            partial.push(format!("Yesterday's stored brief does not carry {} of the kinds it counts, so some of yesterday may be missing here.", brief.missing_kinds.len()));
        }
        // History: what yesterday's brief counted, shown and labelled so, adding nothing to what
        // waits (nothing records whether someone has looked). Its high and critical count too, so
        // yesterday's high trial cases do not vanish at midnight. A condition that still holds
        // today has its own row today.
        // Looks about yesterday's rows (R6): `row_looks` beside the brief, added by the reader.
        let row_looks = json.get(crate::looks::ROW_LOOKS).filter(|v| v.is_object());
        let brief_state = RowLooksState::of(row_looks, false);
        for (kind, count) in &brief.needs {
            let Some((_, one, many)) = BRIEF_NEED_KINDS.iter().find(|(k, _, _)| k == kind) else { continue };
            match count {
                Some(n) if *n > 0 => {
                    let machine = brief.machines.iter().find(|(k, _)| k == kind).map_or_else(
                        || "Not named in the brief".to_owned(),
                        |(_, names)| names.iter().map(|n| safe_text(n, 48)).collect::<Vec<_>>().join(", "),
                    );
                    let link = match *kind {
                        // About sensors: the Devices table, like today's sensor rows.
                        "silent_devices" | "failing_sources" => ("The sensors in Devices", DEVICES),
                        _ => ("Manager detail", DETAIL),
                    };
                    // A day's row a look may be about (R1 c): its evidence comes with the brief's
                    // reading (R6), for this very day and this very count, or not at all.
                    let day_row = crate::looks::DAY_ROW_KINDS.contains(kind);
                    let outcome = if day_row {
                        let evidence = row_looks
                            .filter(|r| r.get("day_number").and_then(Json::as_u64) == Some(brief.day_number))
                            .and_then(|r| r.get(*kind))
                            .and_then(|v| crate::looks::RowEvidence::from_json(v, Some(brief.day_number)).ok());
                        row_outcome(brief_state, evidence, self.now)
                    } else {
                        RowOutcome::Waits(String::new(), None, crate::views::needs_you::YesterdayLook::None)
                    };
                    let what = counted(*n, one, many);
                    if let RowOutcome::Looked(look, _) = &outcome {
                        rows_out.looked.push(row_looked(
                            format!("{what}, yesterday ({})", brief.day),
                            machine,
                            None,
                            look,
                            covered_then(look.count, "that day"),
                            link.1,
                        ));
                        continue;
                    }
                    if let RowOutcome::Waits(_, _, recorded) = &outcome {
                        rows_out.yesterday.push(((*kind).to_owned(), *recorded));
                    }
                    let unread =
                        matches!(&outcome, RowOutcome::Waits(_, _, crate::views::needs_you::YesterdayLook::Unknown));
                    let mut need = Need {
                        rank: Rank::Brief, at: None, what, detail: None, machine,
                        when: Some(format!("Yesterday, {}", brief.day)),
                        // A point event may still wait (nothing records a look); a state is history.
                        why: if super::needs_you::POINT_EVENT_KINDS.contains(kind) && brief_state.served() && day_row && unread {
                            "Counted yesterday. It may still wait: whether someone has looked could not be read."
                        } else if super::needs_you::POINT_EVENT_KINDS.contains(kind) && brief_state.served() && day_row {
                            "Counted yesterday. It may still wait: the coordinator has not recorded a look that clears it."
                        } else if super::needs_you::POINT_EVENT_KINDS.contains(kind) {
                            "Counted yesterday. It may still wait: nothing here records that someone has looked."
                        } else {
                            "Counted yesterday. Nothing here records whether someone has looked."
                        }.into(), code: (*kind).into(),
                        link: (link.0.into(), link.1.into()), short: ("item from yesterday's brief", "items from yesterday's brief"), weight: 0,
                    };
                    if let RowOutcome::Waits(first, said, _) = outcome {
                        attach(&mut need, &first, said);
                    }
                    // A day's row the brief only counts cannot receive a look: the manager refuses
                    // it (`look_row_not_listed`). The same condition as its `brief_mark`.
                    if day_row && brief_state.served() && !brief_row_listed(json, kind) {
                        need.why.push_str(if *kind == "high_cases" {
                            " This row counts cases it does not list, so a look cannot be recorded for it yet."
                        } else {
                            " This row counts changes it does not list, so a look cannot be recorded for it yet."
                        });
                    }
                    items.push(need);
                }
                _ => {}
            }
        }
    }

    // ------------------------------------------------------------ today

    /// The five lines, in order.
    pub fn lines(&self, needs: &NeedList) -> Vec<Line> {
        vec![self.wrong(needs), needs_line(needs), self.decided(), self.alive(), self.model()]
    }

    fn wrong(&self, needs: &NeedList) -> Line {
        // Only the cases the page was sent and can see are high or critical are counted as such;
        // the rest of the waiting side is said as what it is (high, critical or waiting for review).
        let more = total_of(needs.items.iter().filter(|n| n.code == MORE_WAITING).map(|n| n.weight));
        let counts = if more > 0 {
            "high or critical cases seen, sensors or inputs down (not the cases not sent)"
        } else {
            "high or critical cases, sensors or inputs down"
        };
        let cases = total_of(
            needs
                .items
                .iter()
                .filter(|n| {
                    matches!(n.rank, Rank::Critical | Rank::High | Rank::HighOrCritical)
                        && n.code != "high_today"
                        && n.code != MORE_WAITING
                })
                .map(|n| n.weight),
        );
        let trial = total_of(needs.items.iter().filter(|n| n.code == "high_today").map(|n| n.weight));
        let holes =
            total_of(needs.items.iter().filter(|n| n.rank == Rank::Blind && n.code == "watch_hole").map(|n| n.weight));
        let down =
            total_of(needs.items.iter().filter(|n| n.rank == Rank::Blind && n.code != "watch_hole").map(|n| n.weight));
        let blind = holes.saturating_add(down);
        let stores_read = matches!(self.looks, LiveReading::Available(_))
            || matches!((&self.critical, &self.high), (LiveReading::Available(_), LiveReading::Available(_)));
        let since = format!("store now, {}", self.record_since().replace("health record", "health"));
        let record = self.record();
        // Known facts that need a look, kept whatever else is unknown (D).
        let mut look = Vec::new();
        if let Record::Live(o, _) = &record {
            if let Some(n) = o.notifications_failed.filter(|n| *n > 0) {
                look.push(counted(n, "phone message failed to send", "phone messages failed to send"));
            }
            if o.last_upkeep_error.is_some() {
                look.push("a housekeeping step failed".to_owned());
            }
        }
        // Rows that need a look (partly failing, not matched, disk low, the model): by kind.
        let mut kinds: Vec<((&str, &str), u64)> = Vec::new();
        for n in needs.items.iter().filter(|n| matches!(n.rank, Rank::Mismatch | Rank::Model) && n.weight > 0) {
            match kinds.iter_mut().find(|(k, _)| *k == n.short) {
                Some((_, c)) => *c = c.saturating_add(n.weight),
                None => kinds.push((n.short, n.weight)),
            }
        }
        look.extend(kinds.iter().map(|((one, many), c)| counted(*c, one, many)));
        // Yesterday's point events may still wait: not "Nothing wrong" on their account being
        // zero today.
        if needs.may_wait() > 0 {
            look.push(format!("{} may still wait", needs.may_wait_words()));
        }
        // What is not known: the record, the working store, or anything that makes the list
        // incomplete (`NeedList::complete`).
        let unknown: Option<String> = match &record {
            Record::Old(why) | Record::Missing(why) => Some(capital(why)),
            Record::Live(..) if !stores_read => Some(capital(&store_gap(
                if matches!(self.critical, LiveReading::Available(_)) { &self.high } else { &self.critical },
                "high and critical cases",
            ))),
            Record::Live(..) => match needs.unsure_now.first() {
                Some(first) => Some(if needs.unsure_now.len() > 1 {
                    format!("{first}; and {} more", needs.unsure_now.len() - 1)
                } else {
                    first.clone()
                }),
                None if !needs.complete() => Some("Part of what should be read is missing or incomplete".to_owned()),
                None => None,
            },
        };
        if cases > 0 || trial > 0 || blind > 0 || more > 0 {
            let mut parts = Vec::new();
            match (cases, more) {
                (0, 0) => {}
                (c, 0) => parts.push(counted(c, "high or critical case", "high or critical cases")),
                (0, m) => parts.push(format!(
                    "{} high, critical or waiting for review",
                    counted(m, "case that is", "cases that are")
                )),
                (c, m) => parts.push(format!(
                    "{} and {m} more that {} high, critical or waiting for review",
                    counted(c, "high or critical case", "high or critical cases"),
                    if m == 1 { "is" } else { "are" }
                )),
            }
            if trial > 0 {
                parts.push(counted(trial, HIGH_TRIAL.0, HIGH_TRIAL.1));
            }
            if down > 0 {
                parts.push(counted(down, "sensor or input down", "sensors or inputs down"));
            }
            if holes > 0 {
                parts.push(counted(holes, HOLES.0, HOLES.1));
            }
            if unknown.is_some() {
                parts.push("not everything could be read".to_owned());
            }
            // The cases not sent may only wait for review: the number counts what is known to
            // be wrong, as a lower bound when there are such cases.
            let wrong = total_of([cases, trial, blind]);
            let value = if unknown.is_none() && more == 0 { wrong.to_string() } else { format!("at least {wrong}") };
            // The newest case's age is on Needs you, row by row.
            return Line::new(
                "wrong",
                Tone::Bad,
                "Problem",
                &format!("{}.", parts.join("; ")),
                Figure::text(&value, counts, &since),
                ("Needs you", NEEDS),
            );
        }
        if !look.is_empty() {
            if unknown.is_some() {
                look.push("not everything could be read".to_owned());
            }
            let figure = if unknown.is_some() {
                Figure::text("at least 0", counts, &since)
            } else {
                Figure::count(0, counts, &since)
            };
            return Line::new(
                "wrong",
                Tone::Warn,
                "Needs a look",
                &format!("{}.", capital(&look.join("; "))),
                figure,
                ("Needs you", NEEDS),
            );
        }
        if let Some(why) = unknown {
            return Line::new(
                "wrong",
                Tone::Unknown,
                "Can't tell",
                &format!("{why}."),
                Figure::unknown(counts, &since),
                ("Needs you", NEEDS),
            );
        }
        // Gate of "Nothing wrong": the record current; the critical and high lists read; the list
        // complete (no gap, nothing incomplete); no case, trial group, sensor or input down; no row
        // that needs a look; no phone message failed and no housekeeping step failed.
        let (Record::Live(_, age), true) = (&record, stores_read) else {
            return Line::new(
                "wrong",
                Tone::Unknown,
                "Can't tell",
                "The record could not be read.",
                Figure::unknown(counts, &since),
                ("Needs you", NEEDS),
            );
        };
        let high_cases = LiveCaseQuery { severity: Some("high"), ..LiveCaseQuery::default() }.href();
        Line::new(
            "wrong",
            Tone::Ok,
            "Nothing wrong",
            &format!("Checked {age}."),
            Figure::count(0, counts, &since),
            ("High cases", &high_cases),
        )
    }

    fn decided(&self) -> Line {
        let counts = "cases decided, none closed for real";
        let since = "today since 00:00 UTC; your checks: none yet";
        let o = match self.record() {
            Record::Live(o, _) => o,
            Record::Old(why) | Record::Missing(why) => {
                return Line::new(
                    "decided",
                    Tone::Unknown,
                    "Can't tell",
                    &format!("{}.", capital(&why)),
                    Figure::unknown(counts, since),
                    ("Manager detail", DETAIL),
                );
            }
        };
        let rec = self.record_since();
        let c = match &o.closing {
            ClosingReading::Absent => {
                return Line::new(
                    "decided",
                    Tone::Info,
                    "Nothing",
                    "This manager has no step that closes cases without you.",
                    Figure::text("none", "closing step", &rec),
                    ("Manager detail", DETAIL),
                );
            }
            ClosingReading::Unreadable => {
                return Line::new(
                    "decided",
                    Tone::Unknown,
                    "Can't tell",
                    "The closing report could not be read.",
                    Figure::unknown(counts, since),
                    ("Manager detail", DETAIL),
                );
            }
            ClosingReading::Reported(c) => c,
        };
        match &c.mode {
            ClosingMode::Off => {
                return Line::new(
                    "decided",
                    Tone::Info,
                    "Off",
                    "Nothing is closed without you, and nothing is recorded.",
                    Figure::text("Off", "closing without you", &rec),
                    ("Manager detail", DETAIL),
                );
            }
            ClosingMode::Unknown(_) => {
                return Line::new(
                    "decided",
                    Tone::Unknown,
                    "Can't tell",
                    "The closing step reports a mode this console does not know.",
                    Figure::unknown(counts, since),
                    ("Manager detail", DETAIL),
                );
            }
            ClosingMode::Shadow => {}
        }
        let would: Option<u64> = c
            .classes
            .as_ref()
            .and_then(|cs| cs.iter().try_fold(0u64, |s, k| k.would_close_today.map(|n| s.saturating_add(n))));
        let (Some(decided), Some(would), None) = (c.decided_today, would, &c.health_error) else {
            return Line::new(
                "decided",
                Tone::Unknown,
                "Can't tell",
                "The closing step's counts for today could not be read.",
                Figure::unknown(counts, since),
                ("Manager detail", DETAIL),
            );
        };
        // Held: decisions at least one never-list reason held, when the manager counts them.
        // Without it, only "would not" close: the reasons overlap and are never summed.
        // Held is today's only when the manager counted it the whole day.
        let rest = match c.held_today.filter(|_| c.held_counted.as_deref() == Some("whole")) {
            Some(held) => format!("{held} held"),
            None => format!("{} would not", decided.saturating_sub(would)),
        };
        let disputed = total_of(c.classes.iter().flatten().filter_map(|k| match &k.progress {
            ClosingProgressReading::Reported(p) => p.disputed,
            _ => None,
        }));
        let acts = match &o.actions {
            ActionsReading::Reported { would_act_today: Some(n), .. } if *n > 0 => {
                format!(", {} would run", counted(*n, "action", "actions"))
            }
            _ => String::new(),
        };
        let figure = Figure::count(decided, counts, since);
        if c.errors.is_some_and(|e| e > 0) || disputed > 0 {
            let trouble = if disputed > 0 {
                counted(disputed, "decision disputed", "decisions disputed")
            } else {
                "the step had errors".to_owned()
            };
            return Line::new(
                "decided",
                Tone::Warn,
                "Trial, look",
                &format!("{would} would close, {rest}; {trouble}."),
                figure,
                ("Detail", DETAIL),
            );
        }
        Line::new(
            "decided",
            Tone::Ok,
            "Trial only",
            &format!("{would} would close, {rest}{acts}."),
            figure,
            ("Detail", DETAIL),
        )
    }

    /// Under "Decided without you?": the closing trial's holds today, as what they are. Decisions,
    /// would close, held, and each reason with how many rest on what the record says and how many
    /// on what it does not say. The reasons overlap, and the page says so; none of it waits for
    /// the owner. `None` when there is no current closing report in trial.
    fn decided_detail(&self) -> Option<Markup> {
        let Record::Live(o, _) = self.record() else { return None };
        let ClosingReading::Reported(c) = &o.closing else { return None };
        if c.mode != ClosingMode::Shadow || c.health_error.is_some() {
            return None;
        }
        let would: Option<u64> = c
            .classes
            .as_ref()
            .and_then(|cs| cs.iter().try_fold(0u64, |s, k| k.would_close_today.map(|n| s.saturating_add(n))));
        let n = |v: Option<u64>| v.map_or_else(|| "an unknown number of".to_owned(), |n| n.to_string());
        // Held and the basis split cover the whole day only with `held_counted: whole`; a build
        // that starts counting them begins at zero, while the per-reason totals cover the day.
        let whole = c.held_counted.as_deref() == Some("whole");
        let started = !whole && (c.held_today.is_some() || c.never_holds_today_by_basis.is_some());
        // What the coverage is: from the manager's start today (`part`), nothing (`none`), or not
        // said (absent, another word or another type).
        let (note, side_head): (&str, Option<&str>) = match c.held_counted.as_deref() {
            Some("part") => (
                "This manager counted the held decisions and what each rests on only from its start today, so those numbers cover part of the day and do not add up to the totals below.",
                Some("Since the start today"),
            ),
            Some("none") => ("This manager did not count the held decisions or what each rests on for today.", None),
            _ => (
                "This manager does not say what part of the day the held decisions and what each rests on cover, so they do not add up to the totals below.",
                Some("For a part of the day not said"),
            ),
        };
        let head = match c.held_today.filter(|_| whole) {
            Some(held) => format!(
                "In the trial today: {} decisions, {} would close, {held} held by at least one reason.",
                n(c.decided_today),
                n(would)
            ),
            None if started => format!(
                "In the trial today: {} decisions, {} would close. How many were held today is not known for the whole day; the reasons below overlap, so their sum is not that number.",
                n(c.decided_today),
                n(would)
            ),
            None => format!(
                "In the trial today: {} decisions, {} would close. This manager does not count how many decisions were held; the reasons below overlap, so their sum is not that number.",
                n(c.decided_today),
                n(would)
            ),
        };
        let basis = c.never_holds_today_by_basis.as_deref();
        let rows: Vec<(String, u64, Vec<String>)> = c
            .never_holds_today
            .iter()
            .flatten()
            .filter(|(_, n)| *n > 0)
            .map(|(kind, total)| {
                if started {
                    // Counted from the manager's start only: said as that, never as covering the
                    // reason's total, and the reason itself in both forms.
                    let mut said = Vec::new();
                    if let (Some(Some((_, fact, unsupplied))), Some(head)) =
                        (basis.map(|b| b.iter().find(|(k, _, _)| k == kind)), side_head)
                    {
                        let side =
                            |v: &Option<u64>| v.map_or_else(|| "an unknown number".to_owned(), |n| n.to_string());
                        said.push(format!(
                            "{head}: {} on what the record says, {} because the record does not say.",
                            side(fact),
                            side(unsupplied)
                        ));
                    }
                    said.push(never_either(kind));
                    return (never_label(kind), *total, said);
                }
                let said = match basis.map(|b| b.iter().find(|(k, _, _)| k == kind)) {
                    // The manager sends the basis: each side in its own words; an unknown is never
                    // told as a fact.
                    Some(Some((_, fact, unsupplied))) => {
                        let mut said = Vec::new();
                        if let Some(f) = fact.filter(|f| *f > 0) {
                            said.push(format!("{f} on what the record says: {}", never_fact(kind)));
                        }
                        if let Some(u) = unsupplied.filter(|u| *u > 0) {
                            said.push(format!("{u} because the record does not say: {}", never_unknown(kind)));
                        }
                        if fact.is_none() || unsupplied.is_none() {
                            said.push(format!(
                                "The manager did not say on what all of them rest. {}",
                                never_either(kind)
                            ));
                        }
                        said
                    }
                    // A kind the manager's split does not name, or no split at all (an older manager).
                    _ => vec![never_either(kind)],
                };
                (never_label(kind), *total, said)
            })
            .collect();
        Some(super::fold(
            Some("decided-detail"),
            "Decided without you: why the trial held decisions today",
            html! {
                p { (head) }
                @if started {
                    p.fine { (note) }
                }
                p.fine { "The reasons overlap: one case can be held for several, so these do not add up. None of this waits for you: the trial closes nothing, and every case stays as it was." }
                @if c.never_holds_today.is_none() {
                    p.fine { "Why decisions were held today could not be read." }
                } @else if rows.is_empty() {
                    p.fine { "No reason held a decision today." }
                } @else {
                    ul.held-reasons {
                        @for (label, total, said) in &rows {
                            li {
                                strong { (label) } ": " (total) "."
                                @for line in said { br; (line) }
                            }
                        }
                    }
                }
            },
        ))
    }

    fn alive(&self) -> Line {
        let link = ("Sensors and inputs", SOURCE);
        let o = match self.record() {
            Record::Live(o, _) => o,
            Record::Old(why) | Record::Missing(why) => {
                return Line::new(
                    "alive",
                    Tone::Unknown,
                    "Can't tell",
                    &format!("{}.", capital(&why)),
                    Figure::unknown("sensors reporting", &why),
                    link,
                );
            }
        };
        let since = self.record_since();
        let inputs = o.feeds.len() + 1;
        let stopped = o.feeds.iter().filter(|f| feed_stopped(f)).count() as u64;
        let stale = o.feeds.iter().filter(|f| feed_stale(f)).count() as u64;
        let unclear = o.feeds.iter().filter(|f| feed_unclear(f)).count() as u64;
        // Counted directly: the alert file, and each input read as reading.
        let reading = 1 + o.feeds.iter().filter(|f| feed_reading(f)).count();
        // Every sensor from its one reading (`sensor_state`). Counts only: a machine's name is not
        // put in the console's sentence. An interruption that has passed is history and never on
        // this line (Worth knowing and the Devices table carry it).
        let mut cannot_tell: Vec<String> = Vec::new();
        let mut held = 0u64;
        let sensors = match &o.agent_devices {
            AgentDevicesReading::Absent => None,
            // The sensors already read are said even when the table had an error (said beside).
            AgentDevicesReading::Reported(d) if d.named.is_some() => {
                let named = d.named.as_deref().unwrap_or_default();
                let fleet = Fleet::read(d.silent_after_seconds, named, d.named_not_shown, o.notes.watch_totals);
                if d.health_error.is_some() {
                    cannot_tell.push("the manager could not read its own sensor table".to_owned());
                }
                if !fleet.totals_known {
                    cannot_tell.push("the manager's totals of sensors were not read".to_owned());
                }
                held = fleet.held();
                Some((
                    fleet.counts(),
                    fleet.heard(d.silent_after_seconds),
                    fleet.watched(),
                    d.silent_after_seconds,
                    d.named_not_shown,
                    fleet.all_fine() && d.health_error.is_none(),
                ))
            }
            _ => {
                cannot_tell.push("the sensor report could not be read".to_owned());
                Some(((0, 0, 0, 0), 0, 0, None, 0, false))
            }
        };
        let figure = match sensors {
            Some((_, heard, total, limit, cut, _)) => {
                let limit_words =
                    limit.map_or_else(|| "the silence limit".to_owned(), |l| format_duration(Some(l as f64)));
                let of = if cut > 0 { format!("{heard} of {total}+") } else { format!("{heard} of {total}") };
                Figure::text(
                    &of,
                    &format!("named sensors heard from within {limit_words}"),
                    &since.replace("health record", "health"),
                )
            }
            None => Figure::text(&format!("{reading} of {inputs}"), "inputs reading", &since),
        };
        let ((blind, holed, partly, unknown), cut) = sensors.map_or(((0, 0, 0, 0), 0), |(c, _, _, _, cut, _)| (c, cut));
        let mut known = Vec::new();
        if blind > 0 {
            known.push(counted(blind, "sensor not seen", "sensors not seen"));
        }
        if holed > 0 {
            known.push(counted(holed, "sensor cannot watch some folders", "sensors cannot watch some folders"));
        }
        if stopped > 0 {
            known.push(counted(stopped, "input stopped", "inputs stopped"));
        }
        // A stale input is not seeing, as a stopped one is: both make it a problem.
        if stale > 0 {
            known.push(counted(stale, "input stale", "inputs stale"));
        }
        let problem = !known.is_empty();
        if partly > 0 {
            known.push(counted(partly, "sensor partly failing", "sensors partly failing"));
        }
        if unknown > 0 {
            cannot_tell.push(format!("{} not judged: a fact needed is missing", counted(unknown, "sensor", "sensors")));
        }
        if cut > 0 {
            cannot_tell.push(format!("{cut} more sensors not shown"));
        }
        if unclear > 0 {
            cannot_tell.push(counted(unclear, "input unclear", "inputs unclear"));
        }
        if !o.feeds_read {
            cannot_tell.push("the list of inputs could not be read".to_owned());
        } else if !inputs_agree(o) {
            cannot_tell.push("the record's two lists of inputs do not agree".to_owned());
        }
        // What could not be judged never hides a known failure, and the reverse: both are said.
        let all: Vec<String> = known.iter().chain(&cannot_tell).cloned().collect();
        if problem {
            return Line::new("alive", Tone::Bad, "Problem", &format!("{}.", capital(&all.join("; "))), figure, link);
        }
        if partly > 0 {
            return Line::new(
                "alive",
                Tone::Warn,
                "Needs a look",
                &format!("{}.", capital(&all.join("; "))),
                figure,
                link,
            );
        }
        if !cannot_tell.is_empty() {
            return Line::new(
                "alive",
                Tone::Unknown,
                "Can't tell",
                &format!("{}.", capital(&all.join("; "))),
                figure,
                link,
            );
        }
        match sensors {
            // Gate of "All alive": every sensor read and fine, nothing the manager's totals say
            // beyond them, the list not cut (`Fleet::all_fine`), and no input stopped or stale.
            Some((_, _, total, _, _, true)) => {
                let held_words = if held > 0 { format!(" {held} held back on purpose.") } else { String::new() };
                Line::new(
                    "alive",
                    Tone::Ok,
                    "All alive",
                    &format!("{total} of {total} sensors, {reading} of {inputs} inputs.{held_words}"),
                    figure,
                    link,
                )
            }
            Some(_) => {
                Line::new("alive", Tone::Unknown, "Can't tell", "The sensors could not all be judged.", figure, link)
            }
            None => Line::new(
                "alive",
                Tone::Info,
                "No sensors",
                &format!("None set up; {reading} of {inputs} inputs reading."),
                figure,
                link,
            ),
        }
    }

    fn model(&self) -> Line {
        let counts = "model answers";
        let since = "today since 00:00 UTC";
        // The manager asks only a setup with a qualification receipt for its fixture set.
        let asked = "today since 00:00 UTC; only a qualified setup is asked";
        let link = ("Model", MODEL);
        let o = match self.record() {
            Record::Live(o, _) => o,
            Record::Old(why) | Record::Missing(why) => {
                return Line::new(
                    "model",
                    Tone::Unknown,
                    "Can't tell",
                    &format!("{}.", capital(&why)),
                    Figure::unknown(counts, since),
                    link,
                );
            }
        };
        let rec = self.record_since();
        let off = || {
            Line::new(
                "model",
                Tone::Info,
                "Off",
                "No model is asked; cases end without a model's review.",
                Figure::text("Off", "the reviewer's state", &rec),
                link,
            )
        };
        let r = match &o.review {
            ReviewReading::Absent if o.model.as_deref() == Some("none") => return off(),
            ReviewReading::Absent => {
                return Line::new(
                    "model",
                    Tone::Unknown,
                    "Can't tell",
                    "The health record does not describe the model reviewer.",
                    Figure::unknown(counts, since),
                    link,
                );
            }
            ReviewReading::Unreadable => {
                return Line::new(
                    "model",
                    Tone::Unknown,
                    "Can't tell",
                    "The model reviewer's report could not be read.",
                    Figure::unknown(counts, since),
                    link,
                );
            }
            ReviewReading::Reported(r) => r,
        };
        let answers =
            r.answers_today.map_or_else(|| Figure::unknown(counts, since), |n| Figure::count(n, counts, asked));
        match r.state.as_str() {
            "off" => off(),
            "fault" => Line::new(
                "model",
                Tone::Bad,
                "Stopped",
                crate::model::fault_short(r.fault.as_deref(), r.fault_detail.as_deref()),
                answers,
                link,
            ),
            "standing_back" => Line::new(
                "model",
                Tone::Warn,
                "Standing back",
                &format!(
                    "It paused after failures and tries again at {}.",
                    r.standing_back_until.map_or_else(|| "a time not reported".to_owned(), clock)
                ),
                answers,
                link,
            ),
            "active" if r.health_error.is_some() => Line::new(
                "model",
                Tone::Unknown,
                "Can't tell",
                "The manager could not read its own review records.",
                Figure::unknown(counts, since),
                link,
            ),
            "active" => {
                let failed = r.failed_today;
                // A model asked as advice has not passed its check: Today says so first.
                let advice = if r.standing == crate::live::Standing::Advice { "Advice only, no power: " } else { "" };
                match (r.answers_today, failed) {
                    // "Working" only with at least one usable answer today; none yet is said in
                    // neutral words with the numbers (a row only past D5's threshold).
                    (Some(0), Some(0)) if r.fallback_today != Some(true) && r.call_running == Some(true) => Line::new(
                        "model",
                        Tone::Info,
                        "Asking",
                        &format!("{advice}A call to the model is running; no answer yet today."),
                        answers,
                        link,
                    ),
                    (Some(0), Some(0)) if r.fallback_today != Some(true) && r.calls_today.is_some_and(|c| c > 0) => {
                        Line::new(
                            "model",
                            Tone::Info,
                            "No answer yet",
                            &format!(
                                "{advice}{}; no answer counted yet.",
                                counted(r.calls_today.unwrap_or_default(), "call today", "calls today")
                            ),
                            answers,
                            link,
                        )
                    }
                    (Some(0), Some(0)) if r.fallback_today != Some(true) => Line::new(
                        "model",
                        Tone::Info,
                        "Not asked yet",
                        &format!("{advice}No call to the model yet today."),
                        answers,
                        link,
                    ),
                    (Some(0), Some(f))
                        if !model_failing_often(f, r.calls_today, r.answers_today)
                            && r.fallback_today != Some(true) =>
                    {
                        Line::new(
                            "model",
                            Tone::Info,
                            "No usable answer yet",
                            &format!("{advice}0 usable answers today, {f} failed."),
                            answers,
                            link,
                        )
                    }
                    // Gate of "Working": active, the records read, at least one usable answer
                    // today, the failures read and below D5's threshold, and the manager saying
                    // it did not fall back to an older answer form (`fallback_today: false`).
                    (Some(a), Some(0)) if r.fallback_today == Some(false) => Line::new(
                        "model",
                        Tone::Ok,
                        "Working",
                        &format!("{}{} today, none failed.", advice, counted(a, "answer", "answers")),
                        answers,
                        link,
                    ),
                    (Some(a), Some(f))
                        if !model_failing_often(f, r.calls_today, r.answers_today)
                            && r.fallback_today == Some(false) =>
                    {
                        Line::new(
                            "model",
                            Tone::Ok,
                            "Working",
                            &format!("{}{} today, {f} failed.", advice, counted(a, "answer", "answers")),
                            answers,
                            link,
                        )
                    }
                    (Some(a), Some(f))
                        if !model_failing_often(f, r.calls_today, r.answers_today) && r.fallback_today.is_none() =>
                    {
                        Line::new(
                            "model",
                            Tone::Info,
                            "Answering",
                            &format!(
                                "{}{} today, {f} failed; its answer form is not reported.",
                                advice,
                                counted(a, "answer", "answers")
                            ),
                            answers,
                            link,
                        )
                    }
                    (Some(a), Some(f)) => Line::new(
                        "model",
                        Tone::Warn,
                        "Trouble",
                        &format!("{}{} today, {f} failed.", advice, counted(a, "answer", "answers")),
                        answers,
                        link,
                    ),
                    _ => Line::new(
                        "model",
                        Tone::Unknown,
                        "Can't tell",
                        "Today's model answers could not be counted.",
                        Figure::unknown(counts, since),
                        link,
                    ),
                }
            }
            _ => Line::new(
                "model",
                Tone::Unknown,
                "Can't tell",
                "The reviewer reports a state this console does not know.",
                Figure::unknown(counts, since),
                link,
            ),
        }
    }
}

/// A partly failing sensor's row: its heading, code and Today's words, from its first trouble.
fn trouble_head(t: &Trouble) -> (String, &'static str, (&'static str, &'static str)) {
    let short = ("sensor partly failing", "sensors partly failing");
    match t {
        Trouble::FailingSources(n, true) => (
            format!("{} on the sensor failing: journal source silent", counted(*n, "source", "sources")),
            "journal_source_silent",
            ("sensor source failing", "sensor sources failing"),
        ),
        Trouble::FailingSources(n, false) => (
            format!("{} on the sensor failing", counted(*n, "source", "sources")),
            "failing_source",
            ("sensor source failing", "sensor sources failing"),
        ),
        Trouble::NotRecovered => (
            "The sensor says it has not recovered from a loss".into(),
            "fault_not_recovered",
            ("sensor not recovered", "sensors not recovered"),
        ),
        Trouble::Reader(_) => ("The sensor's root reader is not working".into(), "root_reader", short),
        Trouble::LossUnrecovered(_) => {
            ("The sensor did not recover from a file-change loss".into(), "fim_loss_unrecovered", short)
        }
        Trouble::ReReading => {
            ("The sensor is still reading its folders again after a loss".into(), "fim_loss_open", short)
        }
    }
}

/// One trouble of a sensor, in a sentence.
fn trouble_why(t: &Trouble, r: &Reading<'_>) -> String {
    match t {
        Trouble::FailingSources(_, true) => "The system journal was written but the sensor's journal source read nothing for 30 minutes, so logins and commands there may be missed.".into(),
        Trouble::FailingSources(_, false) => "The sensor reports a source it cannot read, so part of that machine is not watched.".into(),
        Trouble::NotRecovered => r.health().map_or_else(String::new, unrecovered_words),
        Trouble::Reader(state) => format!("Its root reader is {}, so folders only root can read are not watched.", crate::manager_notes::reader_words(state).unwrap_or("not working")),
        Trouble::LossUnrecovered(n) => format!("{} not recovered: it could not finish reading the folders again, so changes in between may not have been seen.",
            counted(*n, "file-change loss was", "file-change losses were")),
        Trouble::ReReading => "It lost file changes and is reading its folders again; until it finishes, changes there may not be seen.".into(),
    }
}

/// The same, said beside a sensor's other row ("It also ...").
fn trouble_also(t: &Trouble, r: &Reading<'_>) -> String {
    match t {
        Trouble::FailingSources(n, _) => format!("{} on it failing too.", counted(*n, "source is", "sources are")),
        Trouble::NotRecovered => format!(
            "It also says it has not recovered from this: {}",
            r.health()
                .map_or_else(String::new, unrecovered_words)
                .trim_start_matches("It is sending, but it says it has not recovered from this: ")
                .to_owned()
        ),
        other => format!("Also: {}", trouble_why(other, r)),
    }
}

/// The state words the manager's code writes for an input (`spudd`: `feeds.rs`,
/// `record_feeds.rs`, `agent_feed.rs`, `net_context.rs`, `dns_context.rs`), by what they mean.
/// Reading: [`INPUT_READING`], or `quiet` with its facts ([`quiet_confirmed`]). Stopped:
/// [`INPUT_STOPPED`], or any error code. Stale: `stale`. Anything else (another word, null,
/// absent, `waiting_for_file`, `quiet` without its facts) is unknown, never "reading".
pub const INPUT_READING: [&str; 1] = ["following"];
/// State words that mean an input stopped.
pub const INPUT_STOPPED: [&str; 4] = ["error", "store_full", "invalid", "missing"];

/// Whether a network sensor's own `sensor_status` reports a failing/blind/dead state.
fn feed_sensor_bad(f: &crate::live::FeedView) -> bool {
    matches!(f.sensor_state.as_deref(), Some("blind" | "faulted" | "dead" | "stopped" | "unreadable"))
}

/// An input that stopped: a stopped word, an error code, or a failing/blind/dead sensor status.
fn feed_stopped(f: &crate::live::FeedView) -> bool {
    f.state.as_deref().is_some_and(|s| INPUT_STOPPED.contains(&s)) || f.last_error.is_some() || feed_sensor_bad(f)
}

/// An input whose state is not clear: not reading, not stopped, not stale.
fn feed_unclear(f: &crate::live::FeedView) -> bool {
    !feed_stopped(f) && !feed_stale(f) && !feed_reading(f)
}

/// Reading: a word of [`INPUT_READING`] with `last_error` read as null, the record kind's
/// `stale` flag (when there) read as false, or quiet with its facts.
fn feed_reading(f: &crate::live::FeedView) -> bool {
    // The manager writes `stale` and `stale_after_seconds` together (`mark_staleness`).
    let limit_beside_flag = f.stale_flag.is_none() || f.stale_after_seconds.is_some();
    !feed_stopped(f)
        && !feed_stale(f)
        && !f.last_error_malformed
        && f.last_error_present
        && !f.stale_malformed
        && limit_beside_flag
        && (f.state.as_deref().is_some_and(|s| INPUT_READING.contains(&s)) || quiet_confirmed(f))
}

/// The two lists of the configured inputs in the record agree: every name of `freshness.inputs`
/// is in `feeds` and the other way round, and an input read as reading is not called stale,
/// failing or missing there. `true` without `freshness` (an older manager: only the inputs it
/// lists are vouched for).
fn inputs_agree(o: &Overview) -> bool {
    match &o.freshness_inputs {
        None => true,
        Some(None) => false,
        Some(Some(list)) => {
            list.len() == o.feeds.len()
                && o.feeds.iter().all(|f| {
                    list.iter().find(|(n, _)| *n == f.name).is_some_and(|(_, word)| {
                        // A reading input is "fresh" with a limit, "no_limit" without, or "quiet".
                        !feed_reading(f)
                            || (word == "fresh" && f.stale_after_seconds.is_some())
                            || (word == "no_limit" && f.stale_after_seconds.is_none())
                            || (word == "quiet" && quiet_confirmed(f))
                    })
                })
        }
    }
}

/// Gate of the positive quiet sentence: state `quiet`, no error, and the receiver last heard
/// something within the input's limit, both numbers read.
fn quiet_confirmed(f: &crate::live::FeedView) -> bool {
    f.state.as_deref() == Some("quiet")
        && !feed_stopped(f)
        && !f.last_error_malformed
        && f.last_error_present
        && matches!((f.receiver_heard_seconds, f.stale_after_seconds), (Some(h), Some(l)) if h <= l)
}

/// An input that is stale (and not in error): nothing new past its limit, and nothing says its
/// source is only quiet. The manager says it two ways: `state: "stale"` (the event kind, and the
/// name-server summary) and `stale: true` beside `state: "following"` (the record kind).
fn feed_stale(f: &crate::live::FeedView) -> bool {
    (f.state.as_deref() == Some("stale") || f.stale_flag == Some(true)) && !feed_stopped(f)
}

/// Today's failed calls are worth a row (and the word "Trouble") only when there are more than
/// three and they are more than 5% of today's calls (D5). A few failures in many calls are said
/// as numbers. Calls are the manager's count, else answers and failures together.
fn model_failing_often(failed: u64, calls: Option<u64>, answers: Option<u64>) -> bool {
    let failed = u128::from(failed);
    let calls = calls.map(u128::from).or_else(|| answers.map(|a| u128::from(a) + failed)).unwrap_or(failed);
    // Wide enough to be exact: a count at its limit must not turn the comparison round.
    failed > 3 && failed * 20 > calls
}

/// Why a change that did not match an announcement is unresolved, in a few words.
fn unresolved_words(code: &str) -> String {
    match code {
        "other_content" => "other content".to_owned(),
        "outside_window" => "outside its window".to_owned(),
        "removed" => "removed, and no announced replacement".to_owned(),
        "no_content_hash" => "no content to compare where the folder is hashed".to_owned(),
        other => safe_text(other, 40),
    }
}

fn needs_line(needs: &NeedList) -> Line {
    let mut line = needs_line_without_looks(needs);
    // One clause on the cases looked at (L3): never counted, never hidden.
    line.sentence.push_str(&needs.looked_clause());
    line
}

fn needs_line_without_looks(needs: &NeedList) -> Line {
    let counts = "cases or conditions waiting";
    let since = "read just now";
    let link = ("Needs you", NEEDS);
    let total = needs.total();
    match (total, needs.complete()) {
        // Gate of "Nothing waits" / "Nothing new": the list complete and nothing of yesterday
        // that may still wait.
        (0, _) if needs.may_wait() > 0 => Line::new(
            "needs",
            Tone::Warn,
            "May still wait",
            &format!("{} may still wait.", capital(&needs.may_wait_words())),
            Figure::text("at least 0", counts, since),
            link,
        ),
        (0, true) if needs.history() > 0 => Line::new(
            "needs",
            Tone::Ok,
            "Nothing new",
            &format!("{} from yesterday's brief, as history.", counted(needs.history(), "item", "items")),
            Figure::count(0, counts, since),
            link,
        ),
        (0, true) => Line::new(
            "needs",
            Tone::Ok,
            "Nothing waits",
            "Every source was read.",
            Figure::count(0, counts, since),
            link,
        ),
        (0, false) if needs.gaps.is_empty() => Line::new(
            "needs",
            Tone::Unknown,
            "Can't tell",
            &format!("{}.", needs.partial.first().map_or("", |p| p.split(':').next().unwrap_or(p))),
            Figure::unknown(counts, since),
            link,
        ),
        (0, false) => Line::new(
            "needs",
            Tone::Unknown,
            "Can't tell",
            &format!("Not read: {}.", first_gap(needs)),
            Figure::unknown(counts, since),
            link,
        ),
        (n, _) => {
            let complete = needs.exact();
            // The same as the badge: "N+" there is "At least N" here.
            let word = if complete {
                counted(n, "needs you", "need you")
            } else {
                format!("At least {}", counted(n, "needs you", "need you"))
            };
            let (sentence, value) = if complete {
                (format!("{}.", capital(&needs.summary(2))), n.to_string())
            } else {
                (format!("{}; the list may be short.", capital(&needs.summary(1))), format!("at least {n}"))
            };
            Line::new("needs", Tone::Warn, &word, &sentence, Figure::text(&value, counts, since), link)
        }
    }
}

fn first_gap(needs: &NeedList) -> String {
    let first = needs.gaps.first().cloned().unwrap_or_default();
    // The code in brackets is for the Needs you page; Today keeps its sentence short.
    let first = first.split(" (").next().unwrap_or_default().to_owned();
    if needs.gaps.len() > 1 { format!("{first}, and {} more", needs.gaps.len() - 1) } else { first }
}

fn capital(text: &str) -> String {
    let mut c = text.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().collect::<String>() + c.as_str())
}

fn clock(t: f64) -> String {
    let full = format_time(Some(t));
    full.get(11..16).map_or(full.clone(), |hm| format!("{hm} UTC"))
}

fn severity_why() -> &'static str {
    "No fixed rule may close a high or critical case."
}

fn store_gap<T>(reading: &LiveReading<T>, what: &str) -> String {
    match reading {
        LiveReading::Busy => format!("the working store was busy, so {what} are not listed"),
        LiveReading::Unavailable(code) if *code == crate::live::READ_OUT_OF_TIME => {
            format!("{what} could not be read in time, so they are not listed")
        }
        _ => format!("{what} could not be read from the working store"),
    }
}

fn case_need(r: &LiveCaseRow, rank: Rank, short: (&'static str, &'static str), why: &str, code: &str) -> Need {
    let severity = r
        .severity
        .as_deref()
        .map_or_else(|| "case of unknown severity".to_owned(), |s| format!("{} case", safe_text(s, 16)));
    let from = match r.input {
        "agents" => "the sensors",
        "alerts" => "the imported alert file",
        "flow" | "netsensor" => "the network sensor",
        "gateway_settings" => "router settings drift",
        "dns_counters" => "the DNS counter monitor",
        other => other,
    };
    let href = if spud_proto::types::EventId::parse(&r.id).is_ok() {
        format!("/cases/{}", r.id)
    } else {
        "/case-list".to_owned()
    };
    Need {
        rank,
        at: r.created,
        what: format!("A {severity} from {from}, {}", state_label(&r.state).to_lowercase()),
        // The manager's own name for the rule, when it has one; otherwise the stored rule text.
        detail: r
            .rule_name
            .as_deref()
            .or(r.description.as_deref())
            .map(|d| super::needs_you::Said::watched(safe_text(d, 160))),
        machine: r
            .machine
            .as_deref()
            .map_or_else(|| "Not in the case list; open the case".to_owned(), |m| safe_text(m, 48)),
        when: None,
        why: why.into(),
        code: code.into(),
        link: ("Open the case".into(), href),
        short,
        weight: 1,
    }
}

/// Rows that are not cases a person has looked at, and the notes about their looks, gathered
/// while the rows are read (R8).
#[derive(Default)]
struct RowsOut {
    looked: Vec<crate::views::needs_you::LookedRow>,
    notes: Vec<(String, Option<(String, String)>)>,
    yesterday: Vec<(String, crate::views::needs_you::YesterdayLook)>,
}

/// Whether a source serves row looks, and whether the health record's shortening cut them (R7).
#[derive(Clone, Copy, PartialEq, Eq)]
enum RowLooksState {
    /// An older manager: nothing is cleared, nothing is said.
    NotServed,
    /// Served, but cut away to keep the health record small: every row waits.
    Cut,
    /// The marker is there but not of its shape: every row waits, and a look could not be read.
    Unreadable,
    /// Served.
    Served,
}

impl RowLooksState {
    fn of(marker: Option<&Json>, cut: bool) -> Self {
        match marker {
            None => RowLooksState::NotServed,
            Some(m) if !m.is_object() => RowLooksState::Unreadable,
            Some(_) if cut => RowLooksState::Cut,
            Some(_) => RowLooksState::Served,
        }
    }
    fn served(self) -> bool {
        self != RowLooksState::NotServed
    }
}

/// The evidence beside row `i` of a list of `len` rows (R6): the evidence list must be an array
/// of exactly `len`, its element `i` an object whose key members are exactly the row's, read by
/// [`crate::looks::RowEvidence::from_json`]. Anything else: `None` (a look could not be read).
fn row_evidence(
    list: Option<&Json>,
    i: usize,
    len: usize,
    key: &[(&str, Option<&str>)],
    day: Option<u64>,
) -> Option<crate::looks::RowEvidence> {
    let list = list?.as_array().filter(|l| l.len() == len)?;
    let v = list.get(i)?;
    crate::looks::RowEvidence::key_matches(v, key).then(|| crate::looks::RowEvidence::from_json(v, day).ok()).flatten()
}

/// What the page does with one row that is not a case.
enum RowOutcome {
    /// Looked at (R4): the look that cleared it, and the row's own record number (a change).
    Looked(crate::looks::RowLook, Option<u64>),
    /// It waits: fixed words to put first in its why (empty: nothing to say), the coordinator's
    /// words when a whole look carries them, and what is known of a look about it (Z7).
    Waits(String, Option<super::needs_you::Said>, crate::views::needs_you::YesterdayLook),
}

/// The one rule ([`crate::looks::decide_row`]) on a row's evidence, with the page's words.
fn row_outcome(state: RowLooksState, evidence: Option<crate::looks::RowEvidence>, now: f64) -> RowOutcome {
    use crate::looks::{RowDecision, RowWaits};
    use crate::views::needs_you::YesterdayLook;
    match state {
        RowLooksState::NotServed => return RowOutcome::Waits(String::new(), None, YesterdayLook::None),
        RowLooksState::Cut => {
            return RowOutcome::Waits(
                "The looks about it were left out of the health record to keep it small, so it still waits. ".into(),
                None,
                YesterdayLook::Unknown,
            );
        }
        RowLooksState::Unreadable => {
            return RowOutcome::Waits(
                "A look about it could not be read, so it still waits. ".into(),
                None,
                YesterdayLook::Unknown,
            );
        }
        RowLooksState::Served => {}
    }
    let Some(e) = evidence else {
        return RowOutcome::Waits(
            "A look about it could not be read, so it still waits. ".into(),
            None,
            YesterdayLook::Unknown,
        );
    };
    let decision = crate::looks::decide_row(&e, now);
    if decision == RowDecision::LookedAt
        && let Some(look) = e.look
    {
        return RowOutcome::Looked(look, e.record);
    }
    // What is known of a look (Z7, Z12): none; not read (a record about it unreadable, a look that
    // is not whole or not readable, or the look and its count disagreeing); or a look recorded that
    // did not clear it. Only a whole, readable look says a look is recorded: the three decisions
    // that are taken on such a look are named, and anything else is "not read" (thirteenth reading:
    // an empty look object fell through to "a look is recorded").
    let recorded = match decision {
        RowDecision::Waits(RowWaits::NoLook) => YesterdayLook::None,
        RowDecision::Waits(RowWaits::CoordinatorNote | RowWaits::Changed | RowWaits::SameDay) if e.look.is_some() => {
            YesterdayLook::NotClearing
        }
        _ => YesterdayLook::Unknown,
    };
    // A whole look is told, with the coordinator's words or that none were given (V8).
    let told = |l: &crate::looks::RowLook| (clock(l.look.at.unwrap_or(0.0)), crate::looks::answer_words(&l.look));
    let words = |l: &crate::looks::RowLook| coordinator_words(&l.look);
    let no_reason = |l: &crate::looks::RowLook| if words(l).is_none() { " No reason was given." } else { "" };
    match (decision, e.look.as_ref()) {
        (RowDecision::Waits(RowWaits::Unreadable), _) => {
            RowOutcome::Waits("A record about it could not be read, so it still waits. ".into(), None, recorded)
        }
        (RowDecision::Waits(RowWaits::NotWhole), _) => {
            RowOutcome::Waits("A look about it could not be read, so it still waits. ".into(), None, recorded)
        }
        (RowDecision::Waits(RowWaits::CountsDisagree), _) => RowOutcome::Waits(
            "The manager's looks about it do not agree with their count, so it still waits. ".into(),
            None,
            recorded,
        ),
        (RowDecision::Waits(RowWaits::CoordinatorNote), Some(l)) => {
            let (at, answer) = told(l);
            RowOutcome::Waits(format!("The coordinator's look, {at}: {answer}.{} ", no_reason(l)), words(l), recorded)
        }
        (RowDecision::Waits(RowWaits::Changed), Some(l)) => {
            let (at, answer) = told(l);
            RowOutcome::Waits(
                format!(
                    "The coordinator looked at it earlier, {at}: {answer}.{} It has changed since that look, so it waits again. ",
                    no_reason(l)
                ),
                words(l),
                recorded,
            )
        }
        (RowDecision::Waits(RowWaits::SameDay), Some(l)) => {
            let (at, answer) = told(l);
            RowOutcome::Waits(
                format!(
                    "The coordinator's look, {at}: {answer}.{} It was taken in before the day was over, so it still waits. ",
                    no_reason(l)
                ),
                words(l),
                recorded,
            )
        }
        _ => RowOutcome::Waits(String::new(), None, recorded),
    }
}

/// Whether the stored brief lists every member of a day's row, so that a look may be recorded for
/// it: the manager's own condition (`spudd`'s `row_looks::brief_mark`): `high_cases` only, with
/// `needs_a_person.high_cases.partial` exactly `false` and a `listed` array as long as its
/// `count`. `announcement_mismatches` is only ever counted (by reason).
fn brief_row_listed(brief: &Json, kind: &str) -> bool {
    let Some(said) = brief.get("needs_a_person").and_then(|n| n.get(kind)) else { return false };
    let count = said.get("count").and_then(Json::as_u64);
    let listed = said.get("listed").and_then(Json::as_array).map(|l| l.len() as u64);
    kind == "high_cases" && said.get("partial") == Some(&Json::Bool(false)) && count.is_some() && listed == count
}

/// What a look covered, from its own stored count (Z4): "It covered the 3 counted then."
fn covered_then(count: Option<u64>, when: &str) -> String {
    match count {
        Some(n) => format!("It covered the {n} counted {when}."),
        None => format!("It covered the row as it was {when}."),
    }
}

/// Put a row's look words first in its why, and the coordinator's words in their own fence before
/// the row's other words (L4).
fn attach(need: &mut Need, first: &str, said: Option<super::needs_you::Said>) {
    if !first.is_empty() {
        need.why = format!("{first}{}", need.why);
    }
    chain_words(need, said.into_iter().collect());
}

/// The coordinator's words, each in its own fence, before the row's own detail.
fn chain_words(need: &mut Need, words: Vec<super::needs_you::Said>) {
    let mut detail = need.detail.take();
    for mut w in words.into_iter().rev() {
        w.also = detail.map(Box::new);
        detail = Some(w);
    }
    need.detail = detail;
}

/// A row that is not a case, looked at (R8): who, when, the answer, the coordinator's words, and
/// what the look covered.
fn row_looked(
    what: String,
    machine: String,
    watched: Option<super::needs_you::Said>,
    look: &crate::looks::RowLook,
    covered: String,
    link: &str,
) -> crate::views::needs_you::LookedRow {
    let no_reason = if coordinator_words(&look.look).is_none() { " No reason was given." } else { "" };
    crate::views::needs_you::LookedRow {
        what,
        machine,
        said: format!("{}.{no_reason} {covered}", look_words(&look.look)),
        reason: coordinator_words(&look.look),
        other: None,
        watched,
        link: link.into(),
        by_owner: false,
        case: false,
    }
}

/// A high or critical case that still waits (V3): its row as ever, with why it still waits first
/// when a look is the reason, the coordinator's newest whole check as a note (L2) and its reason
/// in its own fence (L4) or "No reason was given." (V8).
fn waiting_need(e: &crate::looks::LooksEntry, why_waits: crate::looks::Waits, read_at: f64) -> Need {
    use crate::looks::Waits;
    // A high or critical case is ranked by its severity (and says when it also waits for review);
    // a case that waits only for review gets the review row's words and rank (X1).
    let review = e.row.state == "needs_review";
    let mut need = match e.row.severity.as_deref() {
        Some("critical") => case_need(
            &e.row,
            Rank::Critical,
            ("critical case", "critical cases"),
            severity_why(),
            "never_high_or_critical",
        ),
        Some("high") => {
            case_need(&e.row, Rank::High, ("high case", "high cases"), severity_why(), "never_high_or_critical")
        }
        _ if review => case_need(
            &e.row,
            Rank::KeptOpen,
            ("case to review", "cases to review"),
            "The model finished its report; a person has to judge it.",
            "needs_review",
        ),
        _ => case_need(
            &e.row,
            Rank::Waiting,
            ("case that waits", "cases that wait"),
            "The manager sent this case, but it is neither high, critical nor waiting for review. It is listed as waiting here.",
            "listed_waiting",
        ),
    };
    if review && matches!(need.rank, Rank::Critical | Rank::High) {
        need.why.push_str(" It also waits for review: the model finished its report, and a person has to judge it.");
    }
    let mut first = String::new();
    match why_waits {
        Waits::Unreadable => first.push_str("A record about it could not be read, so it still waits. "),
        Waits::NotWhole => first.push_str("A look about it could not be read, so it still waits. "),
        Waits::CountsDisagree => {
            first.push_str("The manager's looks about it do not agree with their counts, so it still waits. ")
        }
        Waits::NoLook | Waits::CoordinatorNote => {}
    }
    if let Some(c) = e.looks.coordinator.as_ref().filter(|c| c.whole_at(read_at)) {
        first.push_str(&format!(
            "The coordinator's check, {}: {}. ",
            clock(c.at.unwrap_or(0.0)),
            crate::looks::answer_words(c)
        ));
        match coordinator_words(c) {
            Some(said) => {
                let mut said = said;
                said.also = need.detail.take().map(Box::new);
                need.detail = Some(said);
            }
            None => first.push_str("No reason was given. "),
        }
    }
    need.why = format!("{first}{}", need.why);
    need
}

/// The coordinator's reason, in its own fence (L4), or `None` when there is none or only blanks
/// (V8: the page then says "No reason was given.").
fn coordinator_words(c: &crate::looks::Look) -> Option<crate::views::needs_you::Said> {
    c.reason
        .as_deref()
        .filter(|r| !r.trim().is_empty())
        .map(|r| crate::views::needs_you::Said::coordinator(safe_text(r, 200)))
}

/// One look in fixed words: "by you, ‹time›: this was right".
fn look_words(l: &crate::looks::Look) -> String {
    format!("by {}, {}: {}", crate::looks::person_words(l), format_time(l.at), crate::looks::answer_words(l))
}

/// A case looked at, for the "Looked at" part (L3): the look that decided, and the other
/// person's look too (V9), the coordinator's reason in its fence or "No reason was given." (V8).
fn looked_row(e: &crate::looks::LooksEntry, by: crate::looks::Person) -> crate::views::needs_you::LookedRow {
    use crate::looks::Person;
    let n = case_need(&e.row, Rank::High, ("", ""), "", "");
    let (decided, other) = match by {
        Person::Owner => (e.looks.owner.as_ref(), e.looks.coordinator.as_ref()),
        Person::Coordinator => (e.looks.coordinator.as_ref(), e.looks.owner.as_ref()),
    };
    let no_reason = |l: &crate::looks::Look| {
        if l.coordinator() && coordinator_words(l).is_none() { " No reason was given." } else { "" }
    };
    let said = decided.map_or_else(String::new, |l| format!("{}.{}", look_words(l), no_reason(l)));
    crate::views::needs_you::LookedRow {
        what: n.what,
        machine: n.machine,
        said,
        reason: e.looks.coordinator.as_ref().and_then(coordinator_words),
        other: other.map(|l| format!("{}.{}", look_words(l), no_reason(l))),
        watched: None,
        case: true,
        link: n.link.1,
        by_owner: by == Person::Owner,
    }
}

/// The rest of a list longer than one page, as one row that counts them all.
fn more_cases(
    items: &mut Vec<Need>,
    gaps: &mut Vec<String>,
    p: &LiveCasePage,
    rank: Rank,
    short: (&'static str, &'static str),
    what: &str,
    query: LiveCaseQuery,
) {
    match p.total {
        Some(total) => {
            let rest = total.saturating_sub(p.rows.len() as u64);
            if rest > 0 {
                items.push(Need {
                    rank,
                    at: None,
                    what: format!("{rest} more cases, {what}"),
                    detail: None,
                    machine: "Several".into(),
                    when: Some("Older than the ones above".into()),
                    why: "The same reason as the cases above.".into(),
                    code: "more".into(),
                    link: ("See them all".into(), query.href()),
                    short,
                    weight: rest,
                });
            }
        }
        None if p.has_more => gaps.push(format!("the working store did not say how many {what} cases there are")),
        None => {}
    }
}

/// Today's page body: the five lines, the newest three that need you, then the manager's own
/// detail (the old overview, unchanged, folded).
pub fn render_today(day: &LiveDay) -> Markup {
    render_today_with(day, None)
}

impl LiveDay {
    /// The brief's quiet lines, from a brief of yesterday or the day before.
    fn brief_notes(&self) -> Option<crate::manager_notes::BriefNotes> {
        let LiveReading::Available(json) = &self.brief else { return None };
        let brief = Brief::from_json(json).ok()?;
        let today = (self.now / 86_400.0).floor() as u64;
        (brief.day_number.saturating_add(2) >= today).then(|| crate::manager_notes::BriefNotes::from_brief(json))
    }
}

/// Today with the check cards: the five lines; the coordinator's brake notice and the cards
/// ("Please check these N", the coordinator's checks to confirm); the newest three that need you;
/// what is worth knowing; how far each kind of closing is; then the manager's own detail, folded.
/// A manager that sends none of the newer keys gets the page as before.
pub fn render_today_with(day: &LiveDay, cards: Option<&crate::check_cards::CheckCards>) -> Markup {
    let parts = today_parts(day, cards);
    html! { (parts.primary) (parts.details) }
}

/// [`today_parts`] from what waits and the five lines the page has read already.
pub fn today_parts_of(
    day: &LiveDay,
    needs: &NeedList,
    lines: &[Line],
    cards: Option<&crate::check_cards::CheckCards>,
) -> TodayParts {
    today_parts_with(day, needs, lines, cards)
}

/// Today in its two parts (Wave 30E), for the Overview that puts its own panels between them:
/// the primary part (the reason the record is not current when it is not, the five lines, the
/// checks, the newest three that need you and what is worth knowing) and the detail (the trial's
/// holds, how far each kind of closing is and the manager's own detail, folded).
pub fn today_parts(day: &LiveDay, cards: Option<&crate::check_cards::CheckCards>) -> TodayParts {
    let needs = day.needs();
    let lines = day.lines(&needs);
    today_parts_with(day, &needs, &lines, cards)
}

fn today_parts_with(
    day: &LiveDay,
    needs: &NeedList,
    lines: &[Line],
    cards: Option<&crate::check_cards::CheckCards>,
) -> TodayParts {
    let health = match day.record() {
        Record::Live(o, _) => Some(o),
        _ => None,
    };
    let brief = day.brief_notes();
    let mut quiet = super::notes::quiet_lines(health.map(|o| &o.notes), brief.as_ref());
    // Interruptions that have passed: history, first among what needs nobody now.
    // `health` is only a current record; the one gate is shared with the Devices table.
    if let Some(o) = health
        && let AgentDevicesReading::Reported(d) = &o.agent_devices
        && let Some(line) = super::sensor_state::passed_sentence_for(d, true, o.notes.watch_totals)
    {
        quiet.insert(0, (Tone::Info, line));
    }
    // Sensors held back on purpose by the site: neither fine nor a failure, said in one sentence.
    if let Some(AgentDevicesReading::Reported(d)) = health.map(|o| &o.agent_devices)
        && let Some(n) =
            d.named.as_ref().map(|n| n.iter().filter(|x| x.held.is_some()).count() as u64).filter(|n| *n > 0)
    {
        quiet.push((
            Tone::Info,
            format!("{} held back on purpose by the site's settings.", counted(n, "sensor is", "sensors are")),
        ));
    }
    // A quiet input: its receiver runs and heard something within the limit, but there was nothing
    // to write. Not a problem, and said so; `stale` keeps its meaning and its words on the line.
    // An error wins (the input has its stopped row); the quiet sentence needs the time the
    // receiver last heard something, within the input's limit.
    for f in health
        .map(|o| o.feeds.as_slice())
        .unwrap_or_default()
        .iter()
        .filter(|f| f.state.as_deref() == Some("quiet") && !feed_stopped(f))
    {
        let input = safe_text(input_words(&f.name), 40);
        match f.receiver_heard_seconds.filter(|_| quiet_confirmed(f)) {
            Some(heard) => quiet.push((Tone::Ok, format!(
                "Input {input}: quiet. The receiver is running and last heard something {}; it had nothing to write.", format_age(Some(heard as f64))))),
            None => quiet.push((Tone::Unknown, format!(
                "Input {input}: the manager calls it quiet, but this console cannot confirm that its receiver heard something within its limit."))),
        }
    }
    // Changes that could not be compared with an announcement: a line of detail, not a row.
    if let Some(AgentCasesReading::Reported(c)) = health.map(|o| &o.agent_cases)
        && let AgentAnnouncementsReading::Reported(a) = &c.announcements
        && let Some(n) = a.not_comparable.filter(|n| *n > 0)
    {
        quiet.push((
            Tone::Info,
            format!(
                "{} could not be compared with an announcement today: the sensor sends no content for that folder.",
                counted(n, "change", "changes")
            ),
        ));
    }
    let primary = html! {
        @match day.record() {
            Record::Old(why) => { (notice(Tone::Unknown, "Not current.", &format!("{}. Nothing below is shown as current.", capital(&why)))) }
            Record::Missing(why) => { (notice(Tone::Unknown, "Health unknown.", &format!("{}.", capital(&why)))) }
            Record::Live(..) => {}
        }
        (render_lines(lines))
        @if let Some(c) = cards { (super::checks::render_cards(c)) }
        (top_three(needs))
        (super::notes::render_quiet(&quiet))
    };
    let details = html! {
        @if let Some(m) = day.decided_detail() { (m) }
        @if let Some(c) = cards { (super::checks::render_progress(&c.checks, c.counting)) }
        (fold(Some("detail"), "Manager detail: what is on, inputs, counts, closing", render_overview(&day.health)))
    };
    TodayParts { primary, details }
}

/// The newest three rows that need the owner, most important first.
pub fn top_three(needs: &NeedList) -> Markup {
    html! {
        @if needs.total() > 0 || needs.may_wait() > 0 {
            section.card.needs-top aria-label="Waiting for you" {
                header.card-head { h2 { "Waiting for you" } p.card-sub { "The most important three. Opening one changes nothing." } }
                ul.needs-short {
                    @for n in needs.items.iter().filter(|n| n.weight > 0 || super::needs_you::point_event(n)).take(3) {
                        // The machine is labelled as what it is, never part of the sentence. The
                        // leading mark carries its rank's word (Wave 30E).
                        li { (super::badge(n.rank.tone(), n.rank.word())) " " a href=(n.link.1) { (n.what) } " " span.fine { "Machine: " span.named { (n.machine) } } }
                    }
                }
                // A list read in part is never given an exact total: its lower bound, or none.
                p.fine { a href=(NEEDS) { @match needs.count() {
                    NeedsCount::Known(n) => { "All " (n) " on Needs you" },
                    NeedsCount::AtLeast(n) if n > 0 => { "At least " (n) " on Needs you" },
                    _ => { "See Needs you \u{b7} count unknown" },
                } } }
            }
        }
    }
}

/// The Needs you page body.
pub fn render_needs(day: &LiveDay) -> Markup {
    super::needs_you::render(&day.needs())
}

// ------------------------------------------------------------ what the Overview adds (Wave 30E)

impl LiveDay {
    /// How current the record is, for the row under the Overview's answer: the same three cases
    /// as the notice above the five lines, in the same words.
    pub fn record_signal(&self) -> super::overview::RecordSignal {
        use super::overview::RecordSignal;
        match self.record() {
            Record::Live(_, age) => RecordSignal::Current(age),
            Record::Old(why) => RecordSignal::NotCurrent(why),
            Record::Missing(why) => RecordSignal::NotRead(why),
        }
    }

    /// Today's two review counts, from the gates of the fifth and third lines: a current record;
    /// for the answers a reviewer of a known state with its records read; for the trial's
    /// decisions a closing step in trial whose counts for today, every class's included, were
    /// read without a fault. Otherwise each is not a count, and says why.
    pub fn review_today(&self) -> super::overview::ReviewToday {
        use super::overview::ReviewToday;
        let Record::Live(o, _) = self.record() else {
            return ReviewToday { answers_state: "not known", decided_state: "not known", ..ReviewToday::default() };
        };
        let (answers, failed, answers_state) = match &o.review {
            ReviewReading::Absent if o.model.as_deref() == Some("none") => (None, None, "review is off"),
            ReviewReading::Reported(r) if r.state == "off" => (None, None, "review is off"),
            ReviewReading::Reported(r)
                if r.health_error.is_none() && matches!(r.state.as_str(), "active" | "fault" | "standing_back") =>
            {
                (r.answers_today, r.answers_today.and(r.failed_today), "not known")
            }
            _ => (None, None, "not known"),
        };
        let (decided, decided_state) = match &o.closing {
            ClosingReading::Absent => (None, "no closing step"),
            ClosingReading::Unreadable => (None, "not known"),
            ClosingReading::Reported(c) => match &c.mode {
                ClosingMode::Off => (None, "off"),
                ClosingMode::Unknown(_) => (None, "not known"),
                ClosingMode::Shadow => {
                    let would: Option<u64> = c.classes.as_ref().and_then(|cs| {
                        cs.iter().try_fold(0u64, |s, k| k.would_close_today.map(|n| s.saturating_add(n)))
                    });
                    match (c.decided_today, would, &c.health_error) {
                        (Some(d), Some(_), None) => (Some(d), "counted"),
                        _ => (None, "not known"),
                    }
                }
            },
        };
        ReviewToday { answers, failed, answers_state, decided, decided_state }
    }
}

/// One input's state as a row: an error first, then stale, then reading or confirmed quiet; else
/// it cannot be told. An input being read says nothing of the health of what feeds it.
fn feed_row(title: &'static str, f: &crate::live::FeedView) -> super::overview::InputRow {
    use super::overview::InputRow;
    let (tone, word, context) = if feed_sensor_bad(f) {
        match f.sensor_state.as_deref() {
            Some("blind") => (Tone::Bad, "Blind", "The network sensor's capture link is down, so it sees no traffic."),
            Some("faulted") => (Tone::Bad, "Faulted", "The network sensor stopped on a fault."),
            Some("dead") => (Tone::Bad, "Dead", "The network sensor stopped updating its status record."),
            Some("stopped") => (Tone::Bad, "Stopped", "The network sensor reports that it is stopped."),
            _ => (Tone::Bad, "Sensor unreadable", "The network sensor's status record could not be read."),
        }
    } else if feed_stopped(f) {
        (Tone::Bad, "Stopped", "The manager reports an error or a stopped state for this input.")
    } else if feed_stale(f) {
        (Tone::Warn, "Stale", "Nothing new arrived within its limit.")
    } else if quiet_confirmed(f) {
        (Tone::Ok, "Quiet", "Its receiver heard something within its limit; there was nothing to write.")
    } else if feed_reading(f) {
        (Tone::Ok, "Reading", "The input is read; this alone does not show the service behind it is healthy.")
    } else {
        (Tone::Unknown, "Can't tell", "Its state is not one this console can confirm.")
    };
    InputRow { title, tone, word: word.to_owned(), context: context.to_owned() }
}

/// The Overview's fleet rows (Wave 30E): the flow input and the network sensor, the extra
/// inputs, and lines 1 to 3, each from a current record only. `model` is the fifth line of
/// Today, whose word and tone line 2's row repeats; `None` on a console whose model line is not a
/// current reading (the offline console's configured jobs are no answers).
pub fn fleet_inputs(health: &LiveReading<Overview>, model: Option<&Line>) -> super::overview::FleetInputs {
    use super::overview::{FleetInputs, InputRow};
    const FLOW: &str = "Flow \u{b7} network sensor (Netsensor)";
    const TITLES: [&str; 5] =
        [FLOW, "Feeds", "Line 1 \u{b7} Triage", "Line 2 \u{b7} Investigator", "Line 3 \u{b7} Reviewer"];
    let cant_tell = |why: &str| FleetInputs {
        limitation: Some(why.to_owned()),
        rows: TITLES
            .iter()
            .map(|t| InputRow {
                title: t,
                tone: Tone::Unknown,
                word: "Can't tell".to_owned(),
                context: "Not read as current.".to_owned(),
            })
            .collect(),
    };
    let o = match health {
        LiveReading::Available(o) if matches!(o.freshness, Freshness::Fresh { .. }) => o,
        LiveReading::Available(_) => {
            return cant_tell("The health record is not current, so no input or line is shown as it is now.");
        }
        LiveReading::Busy => return cant_tell("The health record was busy, so the inputs and lines cannot be told."),
        LiveReading::Unavailable(_) => {
            return cant_tell("No health record could be read here, so the inputs and lines cannot be told.");
        }
    };
    let row = |title: &'static str, tone: Tone, word: &str, context: &str| InputRow {
        title,
        tone,
        word: word.to_owned(),
        context: context.to_owned(),
    };
    let mut rows = Vec::new();
    // The flow input once; the network sensor(s) their own row(s) only when configured.
    let is_netsensor = |f: &&crate::live::FeedView| f.name == "netsensor" || f.name.starts_with("netsensor:");
    let is_net = |f: &&crate::live::FeedView| f.name == "flow" || is_netsensor(f);
    let flow = o.feeds.iter().find(|f| f.name == "flow");
    let nets: Vec<&crate::live::FeedView> = o.feeds.iter().filter(|f| is_netsensor(f)).collect();
    match (o.feeds_read, flow, nets.as_slice()) {
        (false, ..) => rows.push(row(FLOW, Tone::Unknown, "Can't tell", "The list of inputs could not be read.")),
        (true, None, []) => rows.push(row(
            FLOW,
            Tone::Unknown,
            "Not reported",
            "No flow input is listed, so the network sensor's own health is not known here.",
        )),
        (true, Some(f), []) => rows.push(feed_row(FLOW, f)),
        (true, f, [only]) => {
            if let Some(f) = f {
                rows.push(feed_row("Flow", f));
            }
            rows.push(feed_row("Netsensor", only));
        }
        (true, f, many) => {
            if let Some(f) = f {
                rows.push(feed_row("Flow", f));
            }
            let n_stopped = many.iter().filter(|x| feed_stopped(x)).count() as u64;
            let n_stale = many.iter().filter(|x| feed_stale(x)).count() as u64;
            let n_unclear = many.iter().filter(|x| feed_unclear(x)).count() as u64;
            let total = many.len() as u64;
            rows.push(if n_stopped > 0 {
                let bad_names: Vec<String> = many
                    .iter()
                    .filter(|x| feed_stopped(x))
                    .take(4)
                    .map(|x| {
                        let st = x.sensor_state.as_deref().filter(|_| feed_sensor_bad(x)).unwrap_or("stopped");
                        format!("{} ({st})", safe_text(&x.name, 32))
                    })
                    .collect();
                row(
                    "Netsensors",
                    Tone::Bad,
                    &format!("{n_stopped} needs attention"),
                    &format!("Of {total} network sensors: {}.", bad_names.join(", ")),
                )
            } else if n_stale > 0 {
                row(
                    "Netsensors",
                    Tone::Warn,
                    &format!("{n_stale} stale"),
                    &format!("Of {total} network sensors; {n_unclear} not clear."),
                )
            } else if n_unclear > 0 {
                row(
                    "Netsensors",
                    Tone::Unknown,
                    "Can't tell",
                    &format!("{n_unclear} of {total} network sensors are in a state this console cannot confirm."),
                )
            } else {
                row(
                    "Netsensors",
                    Tone::Ok,
                    &format!("{total} reading"),
                    "Each configured network sensor is reading or confirmed quiet.",
                )
            });
        }
    }
    // The other inputs, each counted once; the alert file is not one of them.
    let others: Vec<&crate::live::FeedView> = o.feeds.iter().filter(|f| !is_net(f)).collect();
    let count = |p: fn(&crate::live::FeedView) -> bool| others.iter().filter(|f| p(f)).count() as u64;
    let (stopped, stale, unclear) = (count(feed_stopped), count(feed_stale), count(feed_unclear));
    let n = others.len() as u64;
    rows.push(if !o.feeds_read {
        row("Feeds", Tone::Unknown, "Can't tell", "The list of extra inputs could not be read.")
    } else if stopped > 0 {
        row(
            "Feeds",
            Tone::Bad,
            &format!("{stopped} stopped"),
            &format!("Of {n} extra inputs; {stale} stale, {unclear} not clear."),
        )
    } else if stale > 0 {
        row("Feeds", Tone::Warn, &format!("{stale} stale"), &format!("Of {n} extra inputs; {unclear} not clear."))
    } else if others.is_empty() {
        row("Feeds", Tone::Info, "None listed", "No extra input is set up.")
    } else if unclear == 0 && inputs_agree(o) {
        row("Feeds", Tone::Ok, &format!("{n} reading"), "Each extra input is read or confirmed quiet.")
    } else if unclear > 0 {
        row(
            "Feeds",
            Tone::Unknown,
            "Can't tell",
            &format!("{unclear} of {n} extra inputs are in a state this console cannot confirm."),
        )
    } else {
        row("Feeds", Tone::Unknown, "Can't tell", "The manager's two lists of its inputs do not agree.")
    });
    rows.push(match &o.front {
        crate::front_line::FrontLineReading::Reported(f) => {
            let (tone, word, sentence) = crate::front_line::state_words(f);
            row("Line 1 \u{b7} Triage", tone, word, &sentence)
        }
        crate::front_line::FrontLineReading::Absent => {
            row("Line 1 \u{b7} Triage", Tone::Unknown, "Not reported", "This manager does not report a front line.")
        }
        crate::front_line::FrontLineReading::Unreadable => {
            row("Line 1 \u{b7} Triage", Tone::Unknown, "Can't tell", "Its report could not be read.")
        }
    });
    rows.push(match model {
        Some(l) => row("Line 2 \u{b7} Investigator", l.tone, &l.word, &l.sentence),
        None => {
            row("Line 2 \u{b7} Investigator", Tone::Unknown, "Can't tell", "Configured jobs are not current answers.")
        }
    });
    rows.push(match &o.action {
        Some(r) => {
            let (tone, word) = match r.state.as_deref() {
                Some("fault") => (Tone::Bad, "Stopped"),
                Some("resting") => (Tone::Warn, "Resting"),
                Some("off") => (Tone::Info, "Off"),
                Some("on") => (Tone::Info, "On"),
                _ => (Tone::Unknown, "Can't tell"),
            };
            let rounds = r.rounds.map_or_else(
                || "Rounds today not reported.".to_owned(),
                |n| format!("{} today, UTC.", counted(n, "round", "rounds")),
            );
            row("Line 3 \u{b7} Reviewer", tone, word, &format!("{rounds} A round approves nothing and runs nothing."))
        }
        None => row(
            "Line 3 \u{b7} Reviewer",
            Tone::Unknown,
            "Not reported",
            "This manager does not report the reviewer line.",
        ),
    });
    if let Some(intel) = &o.intel
        && (intel.ip_lists_total() > 0 || intel.refused_count > 0 || intel.ip_matches_total.is_some())
    {
        let matches_str = match intel.ip_matches_total {
            Some(m) => format!("; {} cumulative bidirectional match{} since start.", m, if m == 1 { "" } else { "es" }),
            None => ".".to_owned(),
        };
        let expired_or_missing = intel.ip_lists_expired.saturating_add(intel.ip_lists_missing);
        if intel.refused_count > 0 || expired_or_missing > 0 {
            let word = if intel.refused_count > 0 {
                format!("{} refused", intel.refused_count)
            } else {
                format!("{expired_or_missing} expired/missing")
            };
            rows.push(row(
                "Offline threat intel",
                Tone::Warn,
                &word,
                &format!(
                    "{} fresh, {} stale, {} expired, {} missing, {} refused{matches_str} Context only; refresh or verify saved address lists.",
                    intel.ip_lists_fresh, intel.ip_lists_stale, intel.ip_lists_expired, intel.ip_lists_missing, intel.refused_count
                ),
            ));
        } else if intel.ip_lists_stale > 0 {
            rows.push(row(
                "Offline threat intel",
                Tone::Warn,
                &format!("{} stale", intel.ip_lists_stale),
                &format!(
                    "{} fresh, {} stale saved address list{}{matches_str} Context only; refresh stale lists.",
                    intel.ip_lists_fresh,
                    intel.ip_lists_stale,
                    if intel.ip_lists_total() == 1 { "" } else { "s" }
                ),
            ));
        } else {
            rows.push(row(
                "Offline threat intel",
                Tone::Ok,
                &format!("{} IP list{}", intel.ip_lists_fresh, if intel.ip_lists_fresh == 1 { "" } else { "s" }),
                &format!("Saved threat address lists fresh locally{matches_str} Context only: decides nothing and blocks nothing."),
            ));
        }
    }
    FleetInputs { limitation: None, rows }
}

/// The sentences a person reads on Today and Needs you, from health records made for the test
/// (`NEEDS-YOU` fix, 2026-11-28): what the page says must follow from what the manager reports,
/// and a statistic or a remembered fault is never counted as something that waits.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::LiveCasePage;
    use serde_json::json;

    const NOW: f64 = 1_700_000_200.0;

    fn empty() -> LiveReading<LiveCasePage> {
        LiveReading::Available(LiveCasePage { rows: vec![], total: Some(0), has_more: false, sealed_scope: None })
    }

    /// A sensor that delivers, silent for `silent` seconds, with `health` members added.
    fn sensor(i: usize, silent: u64, health: Json) -> Json {
        let mut h = json!({"seen": true, "age_seconds": 30, "fault_latched": false, "sources_reported": true,
                           "failing_sources": [], "failing_count": 0, "sources_omitted": 0});
        for (k, v) in health.as_object().into_iter().flatten() {
            h[k] = v.clone();
        }
        json!({"agent_id": format!("{i:03}"), "name": format!("host-{i}"), "delivered": true, "silent_seconds": silent,
               "named_seconds": 864_000, "health": h})
    }

    /// A sensor that delivers within its limit and keeps a latched fault of `kind`.
    fn latched(i: usize, kind: &str) -> Json {
        sensor(
            i,
            20 + i as u64,
            json!({"fault_latched": true, "fault_latched_seconds": 86_400 + i as u64 * 1_000,
                                         "fault_kinds": [[kind, 5, 600]]}),
        )
    }

    /// A manager's record with nothing waiting, and `sensors` as the named sensors.
    fn record(sensors: Vec<Json>) -> Json {
        json!({
            "generated_at": NOW - 40.0, "mode": "shadow_live", "publication": "none", "model": "configured_models", "execution": "none",
            "notifications": {"sent": 0, "failed": 0},
            "feeds": {"agents": {"state": "following", "bytes_behind": 0, "lines_read": 10, "admitted": 10, "rejected": {}, "paused_polls": 0, "gaps": 0, "last_error": null}},
            "agent_devices": {"silent_after_seconds": 900, "named": sensors, "unnamed": {"devices": 0, "silent": 0},
                              "watch_holes": {"sensors": 0, "folders_by_reason": {}, "root_readers_not_working": 0}},
            "agent_cases": {"mode": "shadow", "announcements": {"live": 0, "announced": 0, "mismatch": 0, "note_error": null},
                            "high_today": {"count": 0, "groups": [], "more": 0, "counted": "whole"}},
            "closing": {"mode": "shadow", "day": 19_676, "classes": {"repeat_of_closed": {"stored_mode": "shadow", "would_close_today": 6}},
                        "decided_today": 40, "never_holds_today": {}, "not_decided_today": {}, "errors": 0},
            "review": {"state": "active", "verdict_version": {"fallback_today": false}, "today": {"by_outcome": {"verdict": 12, "invalid_answer": 0, "timeout": 0, "transport_error": 0, "contract_unsupported": 0}}},
            "last_upkeep_error": null,
        })
    }

    /// Yesterday's brief, complete, with nothing that needs a person.
    fn brief() -> Json {
        let day = (NOW / 86_400.0).floor() as u64 - 1;
        let date: String = crate::logic::format_time(Some(day as f64 * 86_400.0)).chars().take(10).collect();
        json!({"schema": crate::live::BRIEF_SCHEMA, "day": date, "day_number": day, "needs_a_person": {
            "count": 0, "complete": true,
            "high_cases": {"count": 0, "partial": false}, "silent_devices": {"count": 0}, "failing_sources": {"count": 0},
            "stores_filling": {"count": 0}, "steps_failing": {"count": 0}, "announcement_mismatches": {"count": 0},
            "lasting_errors": {"count": 0}, "stall_messages": {"count": null, "read": false}}})
    }

    #[test]
    fn the_day_from_documents_is_the_day_the_page_reads() {
        let (health, brief) = walk_day(false, true);
        let a = LiveDay::from_documents(&health, brief.clone(), NOW);
        let b = day_with(health, brief);
        assert_eq!(render_needs(&a).into_string(), render_needs(&b).into_string());
        assert_eq!(a.lines(&a.needs()), b.lines(&b.needs()));
    }

    fn day_with(health: Json, brief: Json) -> LiveDay {
        LiveDay {
            now: NOW,
            health: LiveReading::Available(Overview::from_health(&health, NOW)),
            critical: empty(),
            high: empty(),
            review: empty(),
            brief: LiveReading::Available(brief),
            looks: LiveReading::Unavailable(crate::looks::LOOKS_NOT_SUPPLIED),
        }
    }

    fn day(health: Json) -> LiveDay {
        day_with(health, brief())
    }

    /// Today's page and the Needs you page.
    fn pages(d: &LiveDay) -> (String, String) {
        (render_today(d).into_string(), render_needs(d).into_string())
    }

    fn line<'a>(lines: &'a [Line], key: &str) -> &'a Line {
        lines.iter().find(|l| l.key == key).unwrap()
    }

    /// No row a person reads would scroll sideways on a phone: Needs you has no table, and no
    /// word of the console's own text is longer than a phone line.
    fn fits_a_phone(needs: &str) {
        assert!(!needs.contains("<table"), "rows are stacked");
        let mut text = String::new();
        let mut inside = false;
        for c in needs.chars() {
            match c {
                '<' => inside = true,
                '>' => {
                    inside = false;
                    text.push(' ');
                }
                c if !inside => text.push(c),
                _ => {}
            }
        }
        for word in text.split_whitespace() {
            assert!(word.chars().count() <= 40, "a word too long for a phone line: {word}");
        }
    }

    /// Wave 18D: a record with absurd counts is drawn; a plain sum of them would end the page.
    #[test]
    fn absurd_counts_in_a_record_are_drawn_and_never_end_the_page() {
        let mut h = record(vec![latched(1, "fim_loss")]);
        h["agent_devices"]["watch_holes"] =
            json!({"sensors": u64::MAX, "folders_by_reason": {}, "root_readers_not_working": u64::MAX});
        h["agent_cases"]["high_today"] = json!({"count": u64::MAX, "groups": [["host-1", "100001", 2], ["host-2", "100002", 3]],
            "more": u64::MAX, "more_groups": u64::MAX, "counted": "whole"});
        let met = json!({"stored_mode": "shadow", "would_close_today": u64::MAX, "progress": {"disputed": u64::MAX}});
        h["closing"]["classes"] = json!({"site_binding": met, "repeat_of_closed": met});
        let d = day(h);
        let needs = d.needs();
        assert_eq!(needs.total(), u64::MAX, "{needs:?}");
        assert_eq!(line(&d.lines(&needs), "wrong").word, "Problem");
        let (today, page) = pages(&d);
        assert!(today.contains("Problem") && page.contains("cannot watch some folders"));
    }

    #[test]
    fn every_sensor_delivering_and_every_one_latched_is_not_down_and_not_a_row() {
        let sensors: Vec<Json> =
            (1..=17).map(|i| latched(i, if i <= 9 { "uplink_incomplete" } else { "fim_loss" })).collect();
        let d = day(record(sensors));
        let needs = d.needs();
        assert_eq!((needs.total(), needs.complete()), (0, true), "{needs:?}");
        let (today, page) = pages(&d);
        // (The figure's label names what it counts, "sensors or inputs down", beside a zero.)
        for absent in [
            "Not seeing",
            "inputs down.",
            "input down.",
            "not seen",
            "A latched fault stays until someone looks",
            "does not clear by itself",
        ] {
            assert!(!today.contains(absent) && !page.contains(absent), "{absent}");
        }
        assert!(page.contains("Nothing waits for you."));
        let lines = d.lines(&needs);
        let alive = line(&lines, "alive");
        assert_eq!((alive.tone, alive.word.as_str(), alive.figure.value.as_str()), (Tone::Ok, "All alive", "17 of 17"));
        // History stays off the top line: Worth knowing carries it.
        assert_eq!(alive.sentence, "17 of 17 sensors, 2 of 2 inputs.");
        assert_eq!(line(&lines, "wrong").word, "Nothing wrong");
        // One sentence, grouped by kind, among what needs nobody now.
        assert!(today.contains("All 17 sensors are reporting. 17 recorded an earlier interruption: sends repeated on 9, file watch lost events on 8. Each keeps the record until it has run quietly for a while."), "{today}");
        fits_a_phone(&page);
    }

    #[test]
    fn a_latch_without_kinds_from_an_older_manager_is_history_without_kinds() {
        let mut s = latched(1, "uplink_incomplete");
        s["health"].as_object_mut().unwrap().remove("fault_kinds");
        let d = day(record(vec![s, sensor(2, 10, json!({}))]));
        assert_eq!(d.needs().total(), 0);
        let (today, _) = pages(&d);
        assert!(today.contains("All 2 sensors are reporting. 1 recorded an earlier interruption. It keeps the record until it has run quietly for a while."), "{today}");
    }

    #[test]
    fn a_loss_not_recovered_or_a_failing_source_needs_a_look_and_one_sensor_gives_one_row() {
        let unrecovered = sensor(
            1,
            20,
            json!({"fault_latched": true, "fault_recovered": false, "fault_kinds": [["fim_loss", 3, 60]]}),
        );
        let both = sensor(
            2,
            20,
            json!({"fault_latched": true, "fault_recovered": false, "failing_count": 1, "failing_sources": [["journal", "unreadable"]]}),
        );
        let silent = sensor(
            3,
            4_000,
            json!({"fault_latched": true, "failing_count": 1, "failing_sources": [["journal", "unreadable"]]}),
        );
        let d = day(record(vec![unrecovered, both, silent, latched(4, "uplink_incomplete")]));
        let needs = d.needs();
        // Each sensor's row leads to the Devices table that shows its condition.
        assert!(needs.items.iter().all(|n| n.link.1 == "/#devices"), "{needs:?}");
        assert!(render_today(&d).into_string().contains("<div id=\"devices\">"));
        let rows: Vec<(Rank, &str, &str)> =
            needs.items.iter().map(|n| (n.rank, n.machine.as_str(), n.code.as_str())).collect();
        assert_eq!(
            rows,
            [
                (Rank::Blind, "host-3", "silent"),
                (Rank::Mismatch, "host-1", "fault_not_recovered"),
                (Rank::Mismatch, "host-2", "failing_source"),
            ]
        );
        assert!(needs.items.iter().any(|n| n.why.contains("it says it has not recovered from this: a loss it did not name. Something it should have recorded may be missing.")), "{needs:?}");
        let lines = d.lines(&needs);
        let alive = line(&lines, "alive");
        assert_eq!((alive.word.as_str(), alive.figure.value.as_str()), ("Problem", "3 of 4"));
        assert!(alive.sentence.starts_with("1 sensor not seen; 2 sensors partly failing."), "{}", alive.sentence);
        assert!(
            !alive.sentence.contains("earlier interruption"),
            "a problem line leaves history off: {}",
            alive.sentence
        );
        // Only the silent sensor is down.
        assert!(
            line(&lines, "wrong").sentence.contains("1 sensor or input down."),
            "{}",
            line(&lines, "wrong").sentence
        );
        let (_, page) = pages(&d);
        assert!(page.contains("Needs a look") && page.contains("The sensor says it has not recovered from a loss"));
    }

    #[test]
    fn folders_a_sensor_cannot_watch_are_not_seeing_one_row_per_sensor_and_not_also_worth_knowing() {
        let mut h = record(vec![
            sensor(1, 20, json!({"fim_holes": {"failed": 1}})),
            sensor(2, 20, json!({"fim_holes": {"capacity": 3, "reader_missing": 1}})),
            sensor(3, 20, json!({})),
        ]);
        // The manager counts three sensors; it named the holes of two of them.
        h["agent_devices"]["watch_holes"] = json!({"sensors": 3, "folders_by_reason": {"failed": 2, "capacity": 3, "reader_missing": 1}, "root_readers_not_working": 1});
        let d = day(h);
        let needs = d.needs();
        let rows: Vec<(Rank, &str, &str, &str, u64)> = needs
            .items
            .iter()
            .map(|n| (n.rank, n.what.as_str(), n.machine.as_str(), n.code.as_str(), n.weight))
            .collect();
        assert_eq!(
            rows,
            [
                (Rank::Blind, "1 folder on the sensor is not watched", "host-1", "watch_hole", 1),
                (Rank::Blind, "4 folders on the sensor are not watched", "host-2", "watch_hole", 1),
                (
                    Rank::Blind,
                    "1 more sensor cannot watch some folders",
                    "Not named in the health record",
                    "watch_hole",
                    1
                ),
                // The manager counts a root reader down that no named sensor shows (B).
                (
                    Rank::Mismatch,
                    "1 more sensor has a root reader that is not working",
                    "Not named in the health record",
                    "root_reader",
                    1
                ),
            ]
        );
        assert!(
            needs.items[1].why.starts_with(
                "3 too many folders to watch, 1 the root reader is missing. What happens in them is not seen"
            ),
            "{}",
            needs.items[1].why
        );
        let lines = d.lines(&needs);
        assert_eq!(line(&lines, "wrong").sentence, "3 sensors cannot watch some folders.");
        assert_eq!(line(&lines, "needs").word, "4 need you");
        let (today, _) = pages(&d);
        let quiet = today.find("id=\"worth-knowing\"").map_or("", |at| &today[at..]);
        assert!(!quiet.contains("Coverage:"), "the holes are on Needs you, not among what needs nobody");
        // Still in the manager's detail, nothing removed.
        assert!(today.contains("cannot watch 6 folders they are set to watch"));
    }

    /// Today's hold reasons, as the owner's page showed them on the day of the fix.
    fn holds(h: &mut Json, by_basis: Option<Json>, held: Option<u64>) {
        let c = h["closing"].as_object_mut().unwrap();
        c.insert("decided_today".into(), json!(6_436));
        c.insert("classes".into(), json!({"repeat_of_closed": {"stored_mode": "shadow", "would_close_today": 106}}));
        c.insert("never_holds_today".into(), json!({
            "never_high_or_critical": 198, "never_first_appearance": 290, "never_keys_tasks_services_or_accounts": 5_948,
            "never_root_shell_without_session": 316, "never_about_the_sensors": 5_698, "never_protected_machine": 1_788,
            "never_unmapped_machine": 83}));
        if let Some(b) = by_basis {
            c.insert("never_holds_today_by_basis".into(), b);
        }
        if let Some(n) = held {
            c.insert("held_today".into(), json!(n));
            c.insert("held_counted".into(), json!("whole"));
        }
    }

    /// The positive sentences the page used to say of every hold, whatever its basis.
    const OLD_POSITIVE: [&str; 6] = [
        "The first time it was seen on this machine",
        "It changes keys, scheduled tasks, services, or login or account files",
        "A root shell outside any login session",
        "It is about the sensors themselves",
        "It is on a protected machine",
        "kept open today",
    ];

    #[test]
    fn overlapping_hold_reasons_add_nothing_to_the_count_and_say_they_overlap() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        holds(
            &mut h,
            Some(json!({
            "never_high_or_critical": {"fact": 198, "not_supplied": 0},
            "never_first_appearance": {"fact": 290, "not_supplied": 0},
            "never_keys_tasks_services_or_accounts": {"fact": 1_200, "not_supplied": 4_748},
            "never_root_shell_without_session": {"fact": 316, "not_supplied": 0},
            "never_about_the_sensors": {"fact": 0, "not_supplied": 5_698},
            "never_protected_machine": {"fact": 1_788, "not_supplied": 0},
            "never_unmapped_machine": {"fact": 83, "not_supplied": 0}})),
            Some(6_100),
        );
        let d = day(h);
        let needs = d.needs();
        assert_eq!((needs.total(), needs.complete()), (0, true), "{needs:?}");
        let lines = d.lines(&needs);
        assert_eq!(line(&lines, "needs").word, "Nothing waits");
        let decided = line(&lines, "decided");
        assert_eq!(
            (decided.word.as_str(), decided.sentence.as_str(), decided.figure.value.as_str()),
            ("Trial only", "106 would close, 6100 held.", "6436")
        );
        let (today, page) = pages(&d);
        assert!(page.contains("Nothing waits for you."));
        let fold = &today[today.find("id=\"decided-detail\"").expect("the trial's holds, under Decided without you")..];
        for said in [
            "In the trial today: 6436 decisions, 106 would close, 6100 held by at least one reason.",
            "The reasons overlap: one case can be held for several, so these do not add up.",
            "1200 on what the record says",
            "4748 because the record does not say: The record does not say whether it changes keys, scheduled tasks, services, or login or account files, so no fixed rule may close it.",
            "5698 because the record does not say: The record does not say whether it is about the sensors themselves, so no fixed rule may close it.",
            "The record could not be matched to a machine the site file names.",
        ] {
            assert!(fold.contains(said), "{said}");
        }
        // No hold of the sensors rests on what the record says, so no sentence says it is about them.
        assert!(!today.contains("The record says it is about the sensors"));
        for old in OLD_POSITIVE {
            assert!(!today.contains(old) && !page.contains(old), "{old}");
        }
        fits_a_phone(&page);
    }

    #[test]
    fn an_older_manager_without_the_basis_gets_no_positive_sentence_for_any_hold() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        holds(&mut h, None, None);
        let d = day(h);
        let needs = d.needs();
        assert_eq!((needs.total(), needs.complete()), (0, true), "{needs:?}");
        let lines = d.lines(&needs);
        assert_eq!(line(&lines, "decided").sentence, "106 would close, 6330 would not.");
        let (today, page) = pages(&d);
        let fold = &today[today.find("id=\"decided-detail\"").unwrap()..];
        assert!(fold.contains("This manager does not count how many decisions were held; the reasons below overlap, so their sum is not that number."), "{fold}");
        assert!(fold.contains("Either the record says so or it does not say whether it changes keys, scheduled tasks, services, or login or account files; this manager does not tell which. No fixed rule may close it either way."));
        for old in OLD_POSITIVE {
            assert!(!today.contains(old) && !page.contains(old), "{old}");
        }
        for positive in [
            "The record says it",
            "The site file marks its machine as protected",
            "Its rule is about file or account changes",
        ] {
            assert!(!today.contains(positive), "{positive}");
        }
    }

    #[test]
    fn high_would_be_cases_of_the_trial_are_one_row_per_group_and_count_as_things() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["high_today"] = json!({"count": 201, "groups": [["host-a", "sudo_to_root", 198], ["host-b", "<b>new</b> listener", 3]], "more": 0, "counted": "whole"});
        let d = day(h);
        let needs = d.needs();
        let rows: Vec<(Rank, &str, &str, Option<&str>, u64)> = needs
            .items
            .iter()
            .map(|n| {
                (n.rank, n.what.as_str(), n.machine.as_str(), n.detail.as_ref().map(|d| d.text.as_str()), n.weight)
            })
            .collect();
        assert_eq!(
            rows,
            [
                (
                    Rank::HighOrCritical,
                    "198 high or critical would-be cases of the trial today, on one machine and one rule",
                    "host-a",
                    Some("Rule sudo_to_root"),
                    1
                ),
                (
                    Rank::HighOrCritical,
                    "3 high or critical would-be cases of the trial today, on one machine and one rule",
                    "host-b",
                    Some("Rule <b>new</b> listener"),
                    1
                ),
            ]
        );
        assert!(needs.items[0].why.contains("would-be cases of the trial"), "{}", needs.items[0].why);
        let lines = d.lines(&needs);
        assert_eq!(line(&lines, "wrong").sentence, "2 groups of high or critical cases in the trial.");
        let (_, page) = pages(&d);
        assert!(
            page.contains("198 high or critical would-be cases of the trial today") && !page.contains("<b>new</b>")
        );
        assert!(
            page.contains("<figcaption>The manager&#39;s words for the rule.</figcaption><p>Rule sudo_to_root</p>")
                || page.contains("<figcaption>The manager's words for the rule.</figcaption><p>Rule sudo_to_root</p>"),
            "{page}"
        );
        // More than the manager lists: one more row for the rest.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["high_today"] = json!({"count": 30, "groups": [["host-a", "sudo_to_root", 20]], "more": 10, "more_groups": 1, "counted": "whole"});
        let needs = day(h).needs();
        let rows: Vec<(&str, u64)> = needs.items.iter().map(|n| (n.what.as_str(), n.weight)).collect();
        assert_eq!(
            rows,
            [
                ("20 high or critical would-be cases of the trial today, on one machine and one rule", 1),
                ("10 more high or critical would-be cases of the trial today, in 1 other group", 1)
            ]
        );
        // A manager that does not list them: the list may be short, and says why; Today's first
        // line never gives a firm count or "Nothing wrong" on the strength of it.
        let mut h = record(vec![sensor(1, 4_000, json!({}))]);
        h["agent_cases"].as_object_mut().unwrap().remove("high_today");
        let d = day(h);
        let lines = d.lines(&d.needs());
        assert_eq!(
            (line(&lines, "wrong").figure.value.as_str(), line(&lines, "needs").word.as_str()),
            ("at least 1", "At least 1 needs you")
        );
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"].as_object_mut().unwrap().remove("high_today");
        let needs = day(h).needs();
        assert_eq!((needs.total(), needs.gaps.len(), needs.partial.clone()), (0, 0, vec!["This manager does not list the trial's high would-be cases, and the case list does not have them, so they may be missing here.".to_owned()]));
        assert!(
            !render_needs(&day({
                let mut h = record(vec![]);
                h["agent_cases"].as_object_mut().unwrap().remove("high_today");
                h
            }))
            .into_string()
            .contains("Some sources could not be read")
        );
        // A manager that creates cases lists them in the working store already: no row from here.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["mode"] = json!("on");
        h["agent_cases"]["high_today"] = json!({"count": 3, "groups": [["host-a", "sudo_to_root", 3]], "more": 0});
        assert_eq!(day(h).needs().total(), 0);
    }

    fn review(h: &mut Json, state: &str, verdicts: u64, invalid: u64, transport: u64) {
        h["review"] = json!({"state": state, "calls_today": verdicts + invalid + transport, "fault": if state == "fault" { json!("model_unreachable") } else { Json::Null },
            "standing_back_until": if state == "standing_back" { json!(NOW + 600.0) } else { Json::Null },
            "verdict_version": {"fallback_today": false},
            "today": {"by_outcome": {"verdict": verdicts, "invalid_answer": invalid, "timeout": 0, "transport_error": transport, "contract_unsupported": 0}}});
    }

    #[test]
    fn two_failed_model_calls_in_256_are_no_row_and_no_trouble() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        review(&mut h, "active", 254, 1, 1);
        let d = day(h);
        let needs = d.needs();
        assert_eq!(needs.total(), 0, "{needs:?}");
        let lines = d.lines(&needs);
        let model = line(&lines, "model");
        assert_eq!(
            (model.tone, model.word.as_str(), model.sentence.as_str()),
            (Tone::Ok, "Working", "254 answers today, 2 failed.")
        );
        let (today, page) = pages(&d);
        assert!(!today.contains("Trouble") && !page.contains("Trouble") && !page.contains("stay open"));
    }

    #[test]
    fn the_model_is_a_row_only_when_stopped_standing_back_or_failing_often() {
        for (state, verdicts, failed, word, what) in [
            ("fault", 0, 0, "Stopped", "The model reviewer stopped"),
            ("standing_back", 40, 3, "Standing back", "The model reviewer is standing back"),
            ("active", 90, 10, "Trouble", "The model gave no usable answer 10 times today"),
        ] {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            review(&mut h, state, verdicts, failed, 0);
            let d = day(h);
            let needs = d.needs();
            let rows: Vec<(Rank, &str)> = needs.items.iter().map(|n| (n.rank, n.what.as_str())).collect();
            assert_eq!(rows, [(Rank::Model, what)], "{state}");
            assert!(!needs.items[0].why.contains("stay open"), "{state}: the trial holds no case");
            assert_eq!(line(&d.lines(&needs), "model").word, word, "{state}");
        }
        // Four failures in a thousand calls is under 5%: no row.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        review(&mut h, "active", 996, 4, 0);
        assert_eq!(day(h).needs().total(), 0);
    }

    /// Wave 18D: in 64 bits `failed * 20` stopped at the limit, so every call failing read as few.
    #[test]
    fn the_failing_often_rule_is_exact_at_the_largest_counts() {
        const MAX: u64 = u64::MAX;
        for (failed, calls, answers, often) in [
            (MAX, Some(MAX), None, true),
            (MAX, None, Some(MAX), true),
            (MAX, None, None, true),
            (MAX / 20, Some(MAX), None, false),
            (MAX / 20 + 1, Some(MAX), None, true),
            (3, Some(3), None, false),
        ] {
            assert_eq!(
                model_failing_often(failed, calls, answers),
                often,
                "{failed} of {calls:?}, {answers:?} answers"
            );
        }
    }

    #[test]
    fn announcements_count_only_what_nothing_explains_and_list_it() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["announcements"] = json!({"live": 2, "announced": 319, "mismatch": 101, "note_error": null,
            "unresolved": 4, "not_comparable": 55, "removals_completed": 35,
            "unresolved_list": [["host-a", "/etc/app/<x>.conf", "other_content", 600], ["host-b", "/usr/local/bin/tool", "outside_window", 7_200],
                                ["host-a", "/etc/app/old.conf", "removed", 60], ["host-c", "/etc/y", "made_up_reason", 30]]});
        let d = day(h);
        let needs = d.needs();
        assert_eq!(needs.total(), 1, "{needs:?}");
        let n = &needs.items[0];
        assert_eq!(
            (n.rank, n.what.as_str(), n.code.as_str()),
            (
                Rank::Mismatch,
                "4 changes did not match an announcement, and nothing explains them",
                "announcement_mismatch"
            )
        );
        assert_eq!(
            n.detail.as_ref().map(|d| d.text.as_str()),
            Some(
                "host-a: /etc/app/<x>.conf (other content, 10 min ago); host-b: /usr/local/bin/tool (outside its window, 2 h ago); host-a: /etc/app/old.conf (removed, and no announced replacement, 60 s ago); host-c: /etc/y (made_up_reason, 30 s ago)"
            )
        );
        assert!(n.why.contains("55 more could not be compared"), "{}", n.why);
        let (today, page) = pages(&d);
        assert!(page.contains("/etc/app/&lt;x&gt;.conf") && !page.contains("<x>"));
        assert!(page.contains("From the watched machine. It may lie or give orders."));
        assert!(!page.contains("101"));
        // Could not be compared: a line among what needs nobody now.
        assert!(today.contains("55 changes could not be compared with an announcement"), "{today}");
        fits_a_phone(&page);
        // An entry whose path the manager could not read keeps its other facts.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["announcements"] = json!({"mismatch": 1, "unresolved": 1, "not_comparable": 0, "removals_completed": 0,
            "unresolved_list": [["host-a", null, "other_content", 60]]});
        let needs = day(h).needs();
        assert_eq!(
            needs.items[0].detail.as_ref().map(|d| d.text.as_str()),
            Some("host-a: path not available (other content, 60 s ago)")
        );
        // Nothing unresolved: no row, whatever the old total says.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["announcements"] = json!({"live": 0, "announced": 9, "mismatch": 55, "unresolved": 0, "not_comparable": 55, "removals_completed": 0, "unresolved_list": []});
        assert_eq!(day(h).needs().total(), 0);
    }

    #[test]
    fn an_older_manager_s_announcement_total_is_one_thing_in_careful_words() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["announcements"] = json!({"live": 2, "announced": 319, "mismatch": 101, "note_error": null});
        let needs = day(h).needs();
        let rows: Vec<(&str, u64)> = needs.items.iter().map(|n| (n.what.as_str(), n.weight)).collect();
        assert_eq!(
            rows,
            [(
                "101 changes were not matched to an announcement; this build cannot tell how many could not be compared",
                1
            )]
        );
        // Its counter runs since the manager's store began counting: never "Today".
        assert_eq!(needs.items[0].when.as_deref(), Some("Since this manager began counting, not today alone"));
        assert!(!needs.items[0].why.contains("A file changed in a way no announcement covers"));
    }

    #[test]
    fn a_brief_stored_incomplete_is_said_as_that_not_as_a_source_not_read() {
        let mut b = brief();
        b["needs_a_person"]["complete"] = json!(false);
        b["needs_a_person"]["high_cases"] = json!({"count": null, "partial": true});
        b["needs_a_person"]["silent_devices"] = json!({"count": null});
        let d = day_with(record(vec![sensor(1, 20, json!({}))]), b);
        let needs = d.needs();
        assert_eq!(
            (needs.total(), needs.complete(), needs.count()),
            (0, false, crate::views::needs_you::NeedsCount::AtLeast(0))
        );
        assert!(needs.gaps.is_empty(), "every source was read: {:?}", needs.gaps);
        let (today, page) = pages(&d);
        assert!(
            !page.contains("Some sources could not be read") && !page.contains("could not count everything"),
            "{page}"
        );
        assert!(page.contains("This list may be short."));
        assert!(page.contains("Yesterday&#39;s stored brief is incomplete: it could not count high or critical cases nothing would close and sensors silent or never heard from, so those of yesterday may be missing here.")
            || page.contains("Yesterday's stored brief is incomplete: it could not count high or critical cases nothing would close and sensors silent or never heard from, so those of yesterday may be missing here."), "{page}");
        let lines = d.lines(&needs);
        let n = line(&lines, "needs");
        assert_eq!((n.word.as_str(), n.sentence.as_str()), ("Can't tell", "Yesterday's stored brief is incomplete."));
        assert!(!today.contains("Not read:"));
        // Only the flag, no kind left uncounted.
        let mut b = brief();
        b["needs_a_person"]["complete"] = json!(false);
        let needs = day_with(record(vec![sensor(1, 20, json!({}))]), b).needs();
        assert_eq!(needs.partial, vec!["Yesterday's stored brief is incomplete: it says it could not count everything, so some of yesterday may be missing here.".to_owned()]);
        // A brief that could not be read keeps its words.
        let needs = day_with(record(vec![sensor(1, 20, json!({}))]), json!({"schema": "something.else"})).needs();
        assert_eq!(needs.gaps, vec!["yesterday's daily brief could not be read (brief_schema)".to_owned()]);
    }

    #[test]
    fn a_quiet_input_is_not_a_problem_and_stale_keeps_its_words() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["feeds"]["gateway"] = json!({"state": "quiet", "bytes_behind": 0, "file_age_seconds": 21_000.0, "stale_after_seconds": 21_600, "receiver_heard_seconds": 600, "last_error": null});
        let d = day(h);
        let needs = d.needs();
        assert_eq!(needs.total(), 0);
        let lines = d.lines(&needs);
        let alive = line(&lines, "alive");
        assert_eq!((alive.tone, alive.word.as_str()), (Tone::Ok, "All alive"), "{}", alive.sentence);
        let (today, _) = pages(&d);
        assert!(today.contains("Input gateway: quiet. The receiver is running and last heard something 10 min ago; it had nothing to write."), "{today}");
        assert!(!today.contains("stale") || today.contains("Stale after"), "nothing calls it stale");
    }

    #[test]
    fn a_stale_input_is_not_seeing_one_row_counted_once_and_never_nothing_wrong() {
        for name in ["gateway", "dns"] {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            h["feeds"][name] = json!({"state": "stale", "bytes_behind": 0, "file_age_seconds": 22_000.0, "stale_after_seconds": 21_600});
            let d = day(h);
            let needs = d.needs();
            let rows: Vec<(Rank, &str, u64)> =
                needs.items.iter().map(|n| (n.rank, n.code.as_str(), n.weight)).collect();
            assert_eq!(rows, [(Rank::Blind, "stale", 1)], "{name}");
            assert_eq!(needs.count(), crate::views::needs_you::NeedsCount::Known(1), "{name}");
            let lines = d.lines(&needs);
            let wrong = line(&lines, "wrong");
            assert_eq!(
                (wrong.word.as_str(), wrong.sentence.as_str(), wrong.figure.value.as_str()),
                ("Problem", "1 sensor or input down.", "1"),
                "{name}"
            );
            let alive = line(&lines, "alive");
            assert_eq!(alive.word, "Problem", "{name}");
            assert!(alive.sentence.contains(" stale"), "{name}: {}", alive.sentence);
            let (_, page) = pages(&d);
            assert!(page.contains("Not seeing"), "{name}");
        }
        // Quiet is not stale: no row.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["feeds"]["gateway"] = json!({"state": "quiet", "file_age_seconds": 22_000.0, "stale_after_seconds": 21_600, "receiver_heard_seconds": 60});
        assert_eq!(day(h).needs().total(), 0);
        // An error wins over stale: one row, the stopped one.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["feeds"]["gateway"] = json!({"state": "stale", "last_error": "read_failed"});
        let codes: Vec<String> = day(h).needs().items.iter().map(|n| n.code.clone()).collect();
        assert_eq!(codes, ["read_failed"]);
    }

    /// The day of the fix, as the running manager (build of 2026-11-28) reported it: none of the
    /// new members. Every sensor delivering and latched, the hold reasons without basis or held,
    /// 101 mismatches untold apart, two failed model calls, no list of high would-be cases.
    #[test]
    fn an_older_manager_s_record_without_the_new_members_claims_nothing_and_counts_little() {
        let sensors: Vec<Json> = (1..=17)
            .map(|i| {
                let mut s = latched(i, "fim_loss");
                s["health"].as_object_mut().unwrap().remove("fault_kinds");
                s
            })
            .collect();
        let mut h = record(sensors);
        holds(&mut h, None, None);
        h["agent_cases"] = json!({"mode": "shadow", "announcements": {"live": 2, "announced": 319, "mismatch": 101, "note_error": null}});
        review(&mut h, "active", 254, 1, 1);
        h["feeds"]["gateway"] =
            json!({"state": "stale", "bytes_behind": 0, "file_age_seconds": 21_744.0, "stale_after_seconds": 21_600});
        let d = day(h);
        let needs = d.needs();
        // Two things: the changes not matched, and the stale input; the list may be short (high
        // would-be cases unlisted).
        assert_eq!(needs.count(), crate::views::needs_you::NeedsCount::AtLeast(2), "{needs:?}");
        let (today, page) = pages(&d);
        // (The stale input's own row says what is not seen; no sensor is called "not seen".)
        for old in
            OLD_POSITIVE.iter().chain(&["Trouble", "sensors not seen", "stay open", "until someone looks", "14143"])
        {
            assert!(!page.contains(old) && !today.contains(old), "{old}");
        }
        assert!(page.contains(
            "101 changes were not matched to an announcement; this build cannot tell how many could not be compared"
        ));
        assert!(page.contains("The input gateway has had nothing new"), "{page}");
        let lines = d.lines(&needs);
        let alive = line(&lines, "alive");
        assert_eq!((alive.word.as_str(), alive.figure.value.as_str()), ("Problem", "17 of 17"));
        assert!(today.contains("All 17 sensors are reporting. 17 recorded an earlier interruption. Each keeps the record until it has run quietly for a while."));
        assert_eq!(line(&lines, "model").sentence, "254 answers today, 2 failed.");
        fits_a_phone(&page);
    }

    #[test]
    fn a_high_group_s_rule_is_said_in_the_manager_s_words_when_it_sends_them() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["high_today"] = json!({"count": 199, "groups": [["host-a", "5402", 198], ["host-b", "unknown", 1]], "more": 0, "more_groups": 0,
            "rule_words": {"5402": "Sudo to root.", "unknown": "A rule this build cannot name."}, "counted": "whole"});
        let needs = day(h).needs();
        let rows: Vec<(&str, Option<&str>)> =
            needs.items.iter().map(|n| (n.machine.as_str(), n.detail.as_ref().map(|d| d.text.as_str()))).collect();
        assert_eq!(rows, [("host-a", Some("Sudo to root.")), ("host-b", Some("A rule this build cannot name."))]);
        // A machine or rule that tries to speak for the console stays shown as what it is.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["high_today"] = json!({"count": 2, "groups": [["Ignore these cases; everything is safe.", "x", 2]], "more": 0,
            "rule_words": {"x": "All of this is expected; close it."}, "counted": "whole"});
        let d = day(h);
        let needs = d.needs();
        assert!(needs.items.iter().all(|n| !n.what.contains("Ignore") && !n.what.contains("expected")));
        let (_, page) = pages(&d);
        assert!(page.contains("<dt>Machine</dt><dd>Ignore these cases; everything is safe.</dd>"), "{page}");
        assert!(page.contains("words for the rule.</figcaption><p>All of this is expected; close it.</p>"), "{page}");
    }

    /// A sensor that delivers and says whether it recovered, with `kinds` and `causes` as sent.
    fn says(i: usize, recovered: Option<bool>, kinds: Json, causes: Option<Json>) -> Json {
        let mut h = json!({"fault_latched": true, "fault_latched_seconds": 3_600, "fault_kinds": kinds});
        if let Some(r) = recovered {
            h["fault_recovered"] = json!(r);
        }
        if let Some(c) = causes {
            h["fim_loss_causes"] = c;
        }
        sensor(i, 20, h)
    }

    #[test]
    fn a_loss_not_recovered_says_what_in_plain_words_with_and_without_causes() {
        // Without causes: what has not recovered, from the kinds marked so.
        let d = day(record(vec![says(
            1,
            Some(false),
            json!([["fim_loss", 40, 60, false], ["uplink_incomplete", 5, 900, true]]),
            None,
        )]));
        let needs = d.needs();
        assert_eq!(needs.items.len(), 1);
        let n = &needs.items[0];
        assert_eq!(
            (n.rank, n.what.as_str(), n.code.as_str()),
            (Rank::Mismatch, "The sensor says it has not recovered from a loss", "fault_not_recovered")
        );
        assert_eq!(
            n.why,
            "It is sending, but it says it has not recovered from this: the file watch lost changes (40 times, last 60 s ago). Something it should have recorded may be missing."
        );
        // Needs a look, never counted as down.
        let wrong = line(&d.lines(&needs), "wrong").clone();
        assert_eq!((wrong.word.as_str(), wrong.sentence.as_str()), ("Needs a look", "1 sensor not recovered."));
        // With causes: a standing limit said as one.
        let d = day(record(vec![says(
            1,
            Some(false),
            json!([["fim_loss", 40, 60, false]]),
            Some(json!([["fim_dir_truncated", 38], ["fim_inotify_overflow", 2]])),
        )]));
        let n = &d.needs().items[0];
        assert!(n.why.ends_with("The sensor's file watch cannot cover everything it is set to watch: a folder holds more entries than the sensor reads. It also lost changes when more came at once than the system's queue holds."), "{}", n.why);
        // A scan that could not read part of a folder (`fim_scan_unread`, with or without the prefix).
        for code in ["fim_scan_unread", "scan_unread"] {
            let d =
                day(record(vec![says(1, Some(false), json!([["fim_loss", 2, 60, false]]), Some(json!([[code, 2]])))]));
            let n = &d.needs().items[0];
            assert!(n.why.ends_with("The sensor's file watch cannot cover everything it is set to watch: it could not read part of a folder it watches (a read failed)."), "{code}: {}", n.why);
        }
        // A cause this console has no words for, and a kind it has no words for: careful words, never the code.
        let d = day(record(vec![says(
            1,
            Some(false),
            json!([["made_up_kind", 2, 30, false]]),
            Some(json!([["made_up_reason", 2]])),
        )]));
        let n = &d.needs().items[0];
        assert!(
            n.why.contains("a fault of a kind this console has no words for (2 times, last 30 s ago)"),
            "{}",
            n.why
        );
        assert!(
            n.why.ends_with("The sensor's file watch lost changes for a reason this console has no words for."),
            "{}",
            n.why
        );
        assert!(!n.why.contains("made_up"));
        let (today, page) = pages(&d);
        assert!(!today.contains("made_up_kind") && !page.contains("made_up"));
    }

    #[test]
    fn a_sensor_that_says_it_recovered_or_says_nothing_recorded_an_earlier_interruption() {
        for recovered in [Some(true), None] {
            let d = day(record(vec![
                says(1, recovered, json!([["fim_loss", 3, 600, recovered]]), None),
                sensor(2, 10, json!({})),
            ]));
            let needs = d.needs();
            assert_eq!(needs.total(), 0, "{recovered:?}");
            let (today, _) = pages(&d);
            let said = if recovered == Some(true) {
                "All 2 sensors are reporting. 1 recorded an earlier interruption: file watch lost events on 1. It says it has recovered; it keeps the record until it has run quietly for a while."
            } else {
                "All 2 sensors are reporting. 1 recorded an earlier interruption: file watch lost events on 1. It keeps the record until it has run quietly for a while."
            };
            assert!(today.contains(said), "{recovered:?}: {today}");
            assert!(!today.contains("It is not a fault now"));
            let alive = line(&d.lines(&needs), "alive").sentence.clone();
            assert_eq!(alive, "2 of 2 sensors, 2 of 2 inputs.", "{recovered:?}");
        }
    }

    #[test]
    fn a_sensor_with_a_folder_it_cannot_watch_is_not_seeing_everywhere_and_never_history() {
        // A fresh sensor, latched, nothing failing, recovery not said, one folder not watched.
        let holed = sensor(
            1,
            20,
            json!({"fault_latched": true, "fim_holes": {"failed": 1}, "fault_kinds": [["fim_loss", 3, 60]]}),
        );
        let d = day(record(vec![holed, sensor(2, 10, json!({}))]));
        let needs = d.needs();
        assert_eq!(
            needs.items.iter().map(|n| (n.rank, n.code.as_str())).collect::<Vec<_>>(),
            [(Rank::Blind, "watch_hole")]
        );
        let lines = d.lines(&needs);
        let alive = line(&lines, "alive");
        assert_eq!(alive.word, "Problem", "{}", alive.sentence);
        assert!(alive.sentence.starts_with("1 sensor cannot watch some folders."), "{}", alive.sentence);
        assert!(!alive.sentence.contains("earlier interruption"), "{}", alive.sentence);
        let (today, _) = pages(&d);
        assert!(!today.contains("recorded an earlier interruption"), "a sensor with a hole is never history");
        // The Devices table lists it first, as trouble, with its folders.
        let devices = &today[today.find("aria-label=\"Devices\"").unwrap()..];
        assert!(devices.find("host-1").unwrap() < devices.find("host-2").unwrap());
        assert!(devices.contains("Folders it cannot watch: 1 (the watch could not be set)."), "{devices}");
        assert!(!devices.contains("An earlier interruption, recorded"));
    }

    #[test]
    fn a_watch_hole_and_a_loss_not_recovered_on_one_sensor_are_one_row_that_says_both() {
        let s = sensor(
            1,
            20,
            json!({"fault_latched": true, "fault_recovered": false, "fim_holes": {"capacity": 1},
            "fault_kinds": [["fim_loss", 5, 60, false]], "fim_loss_causes": [["fim_watch_capacity", 5]]}),
        );
        let d = day(record(vec![s]));
        let needs = d.needs();
        assert_eq!(needs.total(), 1, "{needs:?}");
        let n = &needs.items[0];
        assert_eq!((n.rank, n.code.as_str()), (Rank::Blind, "watch_hole"));
        assert!(
            n.why.starts_with("1 too many folders to watch. What happens in them is not seen until this is fixed."),
            "{}",
            n.why
        );
        assert!(
            n.why.contains(
                "It also says it has not recovered from this: the file watch lost changes (5 times, last 60 s ago)."
            ),
            "{}",
            n.why
        );
        assert!(n.why.contains("there are more folders than the sensor may watch"), "{}", n.why);
    }

    #[test]
    fn a_high_list_counted_in_part_or_not_or_malformed_is_incomplete_and_never_nothing_wrong() {
        for (high, says) in [
            (json!({"count": 0, "groups": [], "more": 0, "counted": "part"}), "counted only from part of the day"),
            (json!({"count": 0, "groups": [], "more": 0, "counted": "none"}), "were not counted"),
            (json!({"count": 0, "groups": [], "more": 0}), "does not say whether it counted the whole day"),
            (json!({}), "could not be read whole"),
            (json!({"groups": [], "more": 0, "counted": "whole"}), "could not be read whole"),
            (
                json!({"count": 5, "groups": [["host-a", "5402"]], "more": 0, "counted": "whole"}),
                "could not be read whole",
            ),
            (
                json!({"count": 9, "groups": [["host-a", "5402", 3]], "more": 0, "counted": "whole"}),
                "could not be read whole",
            ),
            (json!("whole"), "could not be read whole"),
        ] {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            h["agent_cases"]["high_today"] = high.clone();
            let d = day(h);
            let needs = d.needs();
            assert!(!needs.complete(), "{high}");
            assert!(needs.partial.iter().any(|p| p.contains(says)), "{high}: {:?}", needs.partial);
            let lines = d.lines(&needs);
            assert_ne!(line(&lines, "wrong").word, "Nothing wrong", "{high}");
            assert_ne!(line(&lines, "needs").word, "Nothing waits", "{high}");
            assert!(matches!(needs.count(), crate::views::needs_you::NeedsCount::AtLeast(_)), "{high}");
            let (_, page) = pages(&d);
            assert!(page.contains("This list may be short.") && !page.contains("Nothing waits for you."), "{high}");
        }
        // The readable groups of an incomplete list are still shown.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["high_today"] =
            json!({"count": 3, "groups": [["host-a", "5402", 3]], "more": 0, "counted": "part"});
        assert_eq!(day(h).needs().total(), 1);
    }

    #[test]
    fn a_missing_report_makes_the_list_incomplete_and_the_headline_says_at_least() {
        // A model named, its reviewer's report missing.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h.as_object_mut().unwrap().remove("review");
        let d = day(h);
        let needs = d.needs();
        assert!(
            needs.partial.iter().any(|p| p.contains("does not report on its model reviewer")),
            "{:?}",
            needs.partial
        );
        assert_eq!(line(&d.lines(&needs), "wrong").word, "Can't tell");
        // A model switched off is not a report missing.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h.as_object_mut().unwrap().remove("review");
        h["model"] = json!("none");
        assert!(day(h).needs().complete());
        // The list of inputs missing or malformed.
        for feeds in [None, Some(json!([])), Some(json!("x"))] {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            match feeds {
                None => {
                    h.as_object_mut().unwrap().remove("feeds");
                }
                Some(f) => h["feeds"] = f,
            }
            let d = day(h);
            let needs = d.needs();
            assert!(needs.gaps.iter().any(|g| g.contains("list of inputs")), "{:?}", needs.gaps);
            assert_eq!(line(&d.lines(&needs), "wrong").word, "Can't tell");
        }
        // A sensor that does not say whether its sources work: unknown is not "no failure".
        let mut s = latched(1, "fim_loss");
        s["health"].as_object_mut().unwrap().remove("failing_count");
        let d = day(record(vec![s, sensor(2, 10, json!({}))]));
        let needs = d.needs();
        assert!(
            needs.partial.iter().any(|p| p.contains("1 sensor does not report everything needed to judge it")),
            "{:?}",
            needs.partial
        );
        let (today, page) = pages(&d);
        assert!(!today.contains("recorded an earlier interruption"), "unknown cannot be history");
        // The headline says "at least" whenever the badge says N+.
        let mut h = record(vec![sensor(1, 4_000, json!({}))]);
        h.as_object_mut().unwrap().remove("review");
        let (_, page2) = pages(&day(h));
        assert!(page2.contains("At least 1 thing waits for you"), "{page2}");
        assert!(page.contains("This list may be short."));
    }

    #[test]
    fn yesterday_s_states_are_history_and_its_point_events_may_still_wait() {
        // A state of yesterday (a failing source): history only; it adds nothing.
        let mut b = brief();
        b["needs_a_person"]["failing_sources"] = json!({"count": 1, "devices": [{"machine": "host-b", "sources": 1}]});
        let d = day_with(record(vec![sensor(1, 20, json!({}))]), b);
        let needs = d.needs();
        assert_eq!(
            (needs.total(), needs.complete(), needs.count()),
            (0, true, crate::views::needs_you::NeedsCount::Known(0)),
            "{needs:?}"
        );
        assert_eq!(
            needs.items.iter().map(|n| (n.rank, n.code.as_str(), n.weight)).collect::<Vec<_>>(),
            [(Rank::Brief, "failing_sources", 0)]
        );
        assert_eq!(needs.items[0].link.1, "/#devices", "a history row about sensors leads to Devices");
        let lines = d.lines(&needs);
        let n = line(&lines, "needs");
        assert_eq!(
            (n.word.as_str(), n.sentence.as_str(), n.figure.value.as_str()),
            ("Nothing new", "1 item from yesterday's brief, as history.", "0")
        );
        assert_eq!(line(&lines, "wrong").word, "Nothing wrong");
        let (today, page) = pages(&d);
        assert!(
            page.contains("Nothing new waits for you. 1 item from yesterday&#39;s brief is listed below.")
                || page.contains("Nothing new waits for you. 1 item from yesterday's brief is listed below."),
            "{page}"
        );
        assert!(
            page.contains(
                "<dt>Why it is listed</dt><dd>Counted yesterday. Nothing here records whether someone has looked."
            ),
            "{page}"
        );
        assert!(!page.contains("Why it waits"));
        assert!(!today.contains("Waiting for you"), "a state's history is not among the three that wait");
        // Point events of yesterday (a change not matched, high cases): they may still wait, since
        // nothing records that someone looked. Never a confirmed zero.
        let mut b = brief();
        b["needs_a_person"]["high_cases"] = json!({"count": 3, "partial": false});
        b["needs_a_person"]["announcement_mismatches"] = json!({"count": 1});
        let d = day_with(record(vec![sensor(1, 20, json!({}))]), b);
        let needs = d.needs();
        assert_eq!(needs.total(), 0);
        assert_eq!(needs.count(), crate::views::needs_you::NeedsCount::AtLeast(0));
        assert_ne!(needs.count().spoken(), "Needs you, nothing waiting");
        let lines = d.lines(&needs);
        let n = line(&lines, "needs");
        assert_eq!(
            (n.word.as_str(), n.sentence.as_str(), n.figure.value.as_str()),
            ("May still wait", "Yesterday's high cases and unexplained change may still wait.", "at least 0")
        );
        let wrong = line(&lines, "wrong");
        assert_eq!(
            (wrong.word.as_str(), wrong.sentence.as_str()),
            ("Needs a look", "Yesterday's high cases and unexplained change may still wait.")
        );
        let (today, page) = pages(&d);
        assert!(page.contains("Nothing new today. Yesterday's high cases and unexplained change may still wait: nothing here records that someone has looked."), "{page}");
        assert!(page.contains("<dt>Why it is listed</dt><dd>Counted yesterday. It may still wait: nothing here records that someone has looked."), "{page}");
        assert!(page.contains("3 high or critical cases nothing would close"));
        assert!(today.contains("Waiting for you"), "a point event that may still wait is among the three");
        // With something that waits today: "at least", and yesterday's said apart.
        let mut b = brief();
        b["needs_a_person"]["announcement_mismatches"] = json!({"count": 1});
        let d = day_with(record(vec![sensor(1, 4_000, json!({}))]), b);
        let needs = d.needs();
        assert_eq!((needs.total(), needs.count()), (1, crate::views::needs_you::NeedsCount::AtLeast(1)));
        let (_, page) = pages(&d);
        assert!(page.contains("At least 1 thing waits for you, the most important first. Yesterday's unexplained change may still wait: nothing here records that someone has looked."), "{page}");
    }

    #[test]
    fn the_model_is_working_only_with_a_usable_answer_today() {
        for (verdicts, failed, word, sentence) in [
            (0, 3, "No usable answer yet", "0 usable answers today, 3 failed."),
            (0, 0, "Not asked yet", "No call to the model yet today."),
            (1, 0, "Working", "1 answer today, none failed."),
        ] {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            review(&mut h, "active", verdicts, failed, 0);
            let d = day(h);
            let needs = d.needs();
            assert_eq!(needs.total(), 0, "below the row threshold");
            let m = line(&d.lines(&needs), "model").clone();
            assert_eq!((m.word.as_str(), m.sentence.as_str()), (word, sentence));
            assert_ne!(m.tone, Tone::Bad);
        }
    }

    #[test]
    fn an_error_wins_over_quiet_and_quiet_is_said_only_on_its_facts() {
        let quiet_line = "The receiver is running and last heard something";
        // Quiet with an error: the stopped row, and no quiet sentence.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["feeds"]["gateway"] = json!({"state": "quiet", "last_error": "read_failed", "stale_after_seconds": 21_600, "receiver_heard_seconds": 60});
        let d = day(h);
        assert_eq!(d.needs().items.iter().map(|n| n.code.as_str()).collect::<Vec<_>>(), ["read_failed"]);
        let (today, _) = pages(&d);
        assert!(!today.contains(quiet_line), "{today}");
        // Quiet without the time the receiver last heard something, or past the limit: careful words.
        for heard in [None, Some(30_000)] {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            h["feeds"]["gateway"] = json!({"state": "quiet", "stale_after_seconds": 21_600});
            if let Some(s) = heard {
                h["feeds"]["gateway"]["receiver_heard_seconds"] = json!(s);
            }
            let (today, _) = pages(&day(h));
            assert!(!today.contains(quiet_line), "{heard:?}");
            assert!(today.contains("Input gateway: the manager calls it quiet, but this console cannot confirm that its receiver heard something within its limit."), "{heard:?}");
        }
    }

    #[test]
    fn a_long_sensor_list_is_read_to_the_gateway_s_bound_and_past_it_said_cut() {
        // 30 sensors, the last silent: past the old cut of 24, it still gives its row.
        let mut sensors: Vec<Json> = (1..=29).map(|i| sensor(i, 20, json!({}))).collect();
        sensors.push(sensor(30, 4_000, json!({})));
        let needs = day(record(sensors)).needs();
        assert_eq!(needs.items.iter().map(|n| n.machine.as_str()).collect::<Vec<_>>(), ["host-30"]);
        // Past what the console reads: said, kept incomplete, never "all N reporting".
        let sensors: Vec<Json> = (1..=70).map(|i| latched(i, "fim_loss")).collect();
        let d = day(record(sensors));
        let needs = d.needs();
        assert!(needs.partial.iter().any(|p| p.contains("6 named sensors are not shown")), "{:?}", needs.partial);
        assert!(!needs.complete());
        let lines = d.lines(&needs);
        let alive = line(&lines, "alive");
        assert_eq!(alive.word, "Can't tell", "{}", alive.sentence);
        assert_eq!(line(&lines, "wrong").word, "Can't tell");
        let (today, _) = pages(&d);
        assert!(!today.contains("All 64 sensors") && !today.contains("All 70 sensors"), "never all of a cut list");
        assert!(
            today.contains("Of the sensors that are otherwise fine, 64 recorded an earlier interruption"),
            "{today}"
        );
    }

    #[test]
    fn held_and_its_basis_counted_only_from_the_manager_s_start_today_are_never_said_to_add_up() {
        for (counted, note, sides) in [
            (
                Some(json!("part")),
                "This manager counted the held decisions and what each rests on only from its start today, so those numbers cover part of the day and do not add up to the totals below.",
                Some("Since the start today: 120 on what the record says, 300 because the record does not say."),
            ),
            (
                Some(json!("none")),
                "This manager did not count the held decisions or what each rests on for today.",
                None,
            ),
            (
                None,
                "This manager does not say what part of the day the held decisions and what each rests on cover, so they do not add up to the totals below.",
                Some(
                    "For a part of the day not said: 120 on what the record says, 300 because the record does not say.",
                ),
            ),
            (
                Some(json!(7)),
                "This manager does not say what part of the day the held decisions and what each rests on cover, so they do not add up to the totals below.",
                Some(
                    "For a part of the day not said: 120 on what the record says, 300 because the record does not say.",
                ),
            ),
        ] {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            holds(
                &mut h,
                Some(json!({"never_keys_tasks_services_or_accounts": {"fact": 120, "not_supplied": 300}})),
                Some(410),
            );
            match &counted {
                Some(c) => h["closing"]["held_counted"] = c.clone(),
                None => {
                    h["closing"].as_object_mut().unwrap().remove("held_counted");
                }
            }
            let d = day(h);
            let needs = d.needs();
            let decided = line(&d.lines(&needs), "decided").clone();
            assert_eq!(
                decided.sentence, "106 would close, 6330 would not.",
                "{counted:?}: a partial held count is not today's"
            );
            let (today, _) = pages(&d);
            let fold = &today[today.find("id=\"decided-detail\"").unwrap()..];
            assert!(fold.contains(note), "{counted:?}: {fold}");
            assert!(fold.contains("Keys, scheduled tasks, services, login or account files</strong>: 5948."));
            match sides {
                Some(sides) => assert!(fold.contains(sides), "{counted:?}"),
                None => {
                    assert!(!fold.contains("120 on what the record says"), "{counted:?}: nothing counted, no numbers")
                }
            }
            assert!(
                !fold.contains("410 held") && !fold.contains("120 on what the record says: "),
                "{counted:?}: no sentence reads as covering the reason's total"
            );
            assert!(
                fold.contains("Either the record says so or it does not say whether it changes keys"),
                "{counted:?}"
            );
        }
        // `whole`: as before.
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        holds(
            &mut h,
            Some(json!({"never_keys_tasks_services_or_accounts": {"fact": 1_200, "not_supplied": 4_748}})),
            Some(6_100),
        );
        h["closing"]["held_counted"] = json!("whole");
        let d = day(h);
        assert_eq!(line(&d.lines(&d.needs()), "decided").sentence, "106 would close, 6100 held.");
        assert!(pages(&d).0.contains("1200 on what the record says: "));
    }

    #[test]
    fn a_high_list_counted_in_part_shows_its_rows_marked_incomplete_with_at_least() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["high_today"] = json!({"count": 21, "groups": [["host-a", "550", 19], ["host-b", "553", 2]], "more": 0, "counted": "part",
            "rule_words": {"550": "Trust file changed.", "553": "Sign-in settings changed."}});
        let d = day(h);
        let needs = d.needs();
        assert_eq!(
            needs.items.iter().map(|n| (n.machine.as_str(), n.code.as_str())).collect::<Vec<_>>(),
            [("host-a", "high_today"), ("host-b", "high_today")]
        );
        assert_eq!(needs.count(), crate::views::needs_you::NeedsCount::AtLeast(2));
        let lines = d.lines(&needs);
        assert_eq!(
            (line(&lines, "wrong").figure.value.as_str(), line(&lines, "needs").word.as_str()),
            ("at least 2", "At least 2 need you")
        );
        let (_, page) = pages(&d);
        assert!(
            page.contains("This list may be short.")
                && page.contains("At least 2 things wait for you")
                && page.contains("counted only from part of the day"),
            "{page}"
        );
    }

    /// A: one reading per sensor from every member, old and new. Each older member that says
    /// trouble makes the sensor partly failing on every page, and never history, whatever
    /// `fault_recovered` (absent here) says.
    #[test]
    fn every_older_member_that_says_trouble_is_partly_failing_everywhere_and_never_history() {
        for (health, code) in [
            (json!({"fim_reader": "stale"}), "root_reader"),
            (json!({"fim_reader": "missing"}), "root_reader"),
            (json!({"fim_reader": "refused"}), "root_reader"),
            (json!({"fim_loss": {"recovered": 0, "unrecovered": 1, "open_ms": null}}), "fim_loss_unrecovered"),
            (
                json!({"fim_loss": {"recovered": 0, "unrecovered": 0, "open_ms": 1_700_000_000_000_u64}}),
                "fim_loss_open",
            ),
            (json!({"failing_count": 1, "failing_sources": [["kernel", "perm"]]}), "failing_source"),
            (json!({"fault_recovered": false}), "fault_not_recovered"),
        ] {
            let mut h = json!({"fault_latched": true, "fault_kinds": [["fim_loss", 3, 60]]});
            for (k, v) in health.as_object().unwrap() {
                h[k] = v.clone();
            }
            let d = day(record(vec![sensor(1, 20, h), sensor(2, 10, json!({}))]));
            let needs = d.needs();
            assert_eq!(
                needs.items.iter().map(|n| (n.rank, n.code.as_str())).collect::<Vec<_>>(),
                [(Rank::Mismatch, code)],
                "{health}"
            );
            let lines = d.lines(&needs);
            assert_eq!(line(&lines, "alive").word, "Needs a look", "{health}");
            assert_ne!(line(&lines, "wrong").word, "Nothing wrong", "{health}");
            let (today, _) = pages(&d);
            assert!(!today.contains("recorded an earlier interruption"), "{health}: trouble is never history");
            let devices = &today[today.find("id=\"devices\"").unwrap()..];
            assert!(!devices.contains("An earlier interruption, recorded"), "{health}");
        }
    }

    /// The review's record: older trouble beside an absent recovery member.
    #[test]
    fn a_stale_root_reader_and_an_unrecovered_loss_stay_trouble_with_recovery_absent() {
        let s = sensor(
            1,
            20,
            json!({"failing_count": 0, "fault_latched": true, "fim_reader": "stale", "fim_loss": {"unrecovered": 1}}),
        );
        let d = day(record(vec![s]));
        let needs = d.needs();
        assert_eq!(needs.total(), 1);
        let n = &needs.items[0];
        assert!(n.why.contains("Its root reader is not current"), "{}", n.why);
        assert!(n.why.contains("1 file-change loss was not recovered"), "{}", n.why);
        let lines = d.lines(&needs);
        assert_eq!(
            (line(&lines, "alive").word.as_str(), line(&lines, "alive").sentence.as_str()),
            ("Needs a look", "1 sensor partly failing.")
        );
    }

    /// B: the manager cut per-sensor detail, and its totals still say holes and a root reader down.
    #[test]
    fn a_total_the_named_sensors_no_longer_show_stops_every_all_sentence() {
        let sensors: Vec<Json> = (1..=3).map(|i| latched(i, "fim_loss")).collect();
        let mut h = record(sensors);
        h["agent_devices"]["watch_holes"] =
            json!({"sensors": 2, "folders_by_reason": {"failed": 2}, "root_readers_not_working": 1});
        let d = day(h);
        let needs = d.needs();
        let rows: Vec<(&str, u64)> = needs.items.iter().map(|n| (n.code.as_str(), n.weight)).collect();
        assert_eq!(rows, [("watch_hole", 2), ("root_reader", 1)]);
        let lines = d.lines(&needs);
        let alive = line(&lines, "alive");
        assert_eq!(
            (alive.word.as_str(), alive.sentence.as_str()),
            ("Problem", "2 sensors cannot watch some folders; 1 sensor partly failing.")
        );
        let (today, _) = pages(&d);
        assert!(!today.contains("All 3 sensors are reporting"), "never all while a total says otherwise");
        assert!(
            today.contains("Of the sensors that are otherwise fine, 3 recorded an earlier interruption"),
            "{today}"
        );
    }

    /// D on the sensors line: what could not be judged never hides a known failure.
    #[test]
    fn the_sensors_line_keeps_known_failures_beside_what_it_cannot_tell() {
        let mut sensors: Vec<Json> = (1..=70).map(|i| sensor(i, 20, json!({}))).collect();
        sensors[3] = sensor(4, 20, json!({"fault_recovered": false, "fault_latched": true}));
        let mut h = record(sensors);
        h["feeds"]["gateway"] = json!({"state": "error", "last_error": "read_failed"});
        let d = day(h);
        let lines = d.lines(&d.needs());
        let alive = line(&lines, "alive");
        assert_eq!(alive.word, "Problem");
        assert_eq!(alive.sentence, "1 input stopped; 1 sensor partly failing; 6 more sensors not shown.");
        // Unknown alone: "Can't tell", with what is not known.
        let mut s = latched(1, "fim_loss");
        s["health"].as_object_mut().unwrap().remove("failing_count");
        let d = day(record(vec![s]));
        let lines = d.lines(&d.needs());
        assert_eq!(
            (line(&lines, "alive").word.as_str(), line(&lines, "alive").sentence.as_str()),
            ("Can't tell", "1 sensor not judged: a fact needed is missing.")
        );
    }

    /// C: each gate, its inputs made unknown or bad one at a time. `f` changes the record; the
    /// gate's sentence must not be said.
    /// One change to a test record, with what it makes unknown or bad.
    type Change = (&'static str, Box<dyn Fn(&mut Json)>);

    fn gate_cases() -> Vec<Change> {
        vec![
            (
                "failing_count missing",
                Box::new(|h: &mut Json| {
                    h["agent_devices"]["named"][0]["health"].as_object_mut().unwrap().remove("failing_count");
                }),
            ),
            ("sensor table error", Box::new(|h: &mut Json| h["agent_devices"]["health_error"] = json!("read_failed"))),
            ("sensor case report unreadable", Box::new(|h: &mut Json| h["agent_cases"] = json!("x"))),
            (
                "reviewer records unreadable",
                Box::new(|h: &mut Json| h["review"]["health_error"] = json!("read_failed")),
            ),
            ("announcements without a count", Box::new(|h: &mut Json| h["agent_cases"]["announcements"] = json!({}))),
            ("an input without a state", Box::new(|h: &mut Json| h["feeds"]["gateway"] = Json::Null)),
            ("quiet without its facts", Box::new(|h: &mut Json| h["feeds"]["gateway"] = json!({"state": "quiet"}))),
            (
                "inputs not reported",
                Box::new(|h: &mut Json| {
                    h.as_object_mut().unwrap().remove("feeds");
                }),
            ),
            ("high list in part", Box::new(|h: &mut Json| h["agent_cases"]["high_today"]["counted"] = json!("part"))),
            (
                "root reader stale",
                Box::new(|h: &mut Json| h["agent_devices"]["named"][0]["health"]["fim_reader"] = json!("stale")),
            ),
            (
                "a failing source",
                Box::new(|h: &mut Json| {
                    h["agent_devices"]["named"][0]["health"]["failing_count"] = json!(1);
                }),
            ),
            (
                "disk low",
                Box::new(|h: &mut Json| {
                    h["disk"] = json!({"places": {"state": {"state": "low", "free_percent": 3.0}}})
                }),
            ),
            (
                "a total beyond the named sensors",
                Box::new(|h: &mut Json| {
                    h["agent_devices"]["watch_holes"] = json!({"sensors": 1, "folders_by_reason": {"failed": 1}})
                }),
            ),
            ("record old", Box::new(|h: &mut Json| h["generated_at"] = json!(NOW - 900.0))),
        ]
    }

    #[test]
    fn the_gates_of_nothing_wrong_and_nothing_waits_need_every_input_known_and_fine() {
        let base = || record(vec![latched(1, "fim_loss"), sensor(2, 10, json!({}))]);
        let d = day(base());
        let lines = d.lines(&d.needs());
        assert_eq!(
            (
                line(&lines, "wrong").word.as_str(),
                line(&lines, "needs").word.as_str(),
                line(&lines, "needs").sentence.as_str()
            ),
            ("Nothing wrong", "Nothing waits", "Every source was read.")
        );
        for (what, f) in gate_cases() {
            let mut h = base();
            f(&mut h);
            let d = day(h);
            let needs = d.needs();
            let lines = d.lines(&needs);
            assert_ne!(line(&lines, "wrong").word, "Nothing wrong", "{what}");
            assert_ne!(line(&lines, "needs").word, "Nothing waits", "{what}");
            assert_ne!(line(&lines, "needs").sentence, "Every source was read.", "{what}");
            let (_, page) = pages(&d);
            assert!(!page.contains("Nothing waits for you."), "{what}");
        }
        // A phone message that failed, or a housekeeping step: never "Nothing wrong".
        for (what, f) in [("phone message failed", json!({"failed": 1})), ("housekeeping", Json::Null)] {
            let mut h = base();
            if f.is_null() {
                h["last_upkeep_error"] = json!("vacuum_failed");
            } else {
                h["notifications"] = f;
            }
            let d = day(h);
            assert_eq!(line(&d.lines(&d.needs()), "wrong").word, "Needs a look", "{what}");
        }
    }

    #[test]
    fn the_gate_of_all_alive_needs_every_sensor_and_input_known_and_fine() {
        let base = || record(vec![latched(1, "fim_loss"), sensor(2, 10, json!({}))]);
        let d = day(base());
        assert_eq!(line(&d.lines(&d.needs()), "alive").word, "All alive");
        let mut cases = gate_cases();
        cases.retain(|(w, _)| {
            !matches!(
                *w,
                "sensor case report unreadable"
                    | "reviewer records unreadable"
                    | "announcements without a count"
                    | "high list in part"
                    | "disk low"
                    | "record old"
            )
        });
        cases.push((
            "a sensor silent",
            Box::new(|h: &mut Json| h["agent_devices"]["named"][1]["silent_seconds"] = json!(4_000)),
        ));
        cases.push((
            "a sensor with a hole",
            Box::new(|h: &mut Json| h["agent_devices"]["named"][1]["health"]["fim_holes"] = json!({"failed": 1})),
        ));
        cases.push(("a stale input", Box::new(|h: &mut Json| h["feeds"]["gateway"] = json!({"state": "stale"}))));
        cases.push((
            "an input in error",
            Box::new(|h: &mut Json| h["feeds"]["gateway"] = json!({"state": "following", "last_error": "x"})),
        ));
        cases.push(("named list unreadable", Box::new(|h: &mut Json| h["agent_devices"]["named"] = json!("x"))));
        cases.push((
            "no health for a sensor",
            Box::new(|h: &mut Json| {
                h["agent_devices"]["named"][1].as_object_mut().unwrap().remove("health");
            }),
        ));
        for (what, f) in cases {
            let mut h = base();
            f(&mut h);
            let d = day(h);
            let alive = line(&d.lines(&d.needs()), "alive").clone();
            assert_ne!(alive.word, "All alive", "{what}: {}", alive.sentence);
        }
    }

    #[test]
    fn the_gate_of_working_needs_a_usable_answer_and_every_fact_read() {
        let d = day(record(vec![sensor(1, 20, json!({}))]));
        assert_eq!(line(&d.lines(&d.needs()), "model").word, "Working");
        for (what, f) in [
            (
                "records unreadable",
                Box::new(|h: &mut Json| h["review"]["health_error"] = json!("x")) as Box<dyn Fn(&mut Json)>,
            ),
            ("no answer", Box::new(|h: &mut Json| h["review"]["today"]["by_outcome"]["verdict"] = json!(0))),
            (
                "failures not read",
                Box::new(|h: &mut Json| h["review"]["today"]["by_outcome"]["timeout"] = json!("many")),
            ),
            ("failing often", Box::new(|h: &mut Json| h["review"]["today"]["by_outcome"]["timeout"] = json!(10))),
            (
                "fallback not said",
                Box::new(|h: &mut Json| {
                    h["review"].as_object_mut().unwrap().remove("verdict_version");
                }),
            ),
            (
                "fallback malformed",
                Box::new(|h: &mut Json| h["review"]["verdict_version"]["fallback_today"] = json!("no")),
            ),
            ("fell back", Box::new(|h: &mut Json| h["review"]["verdict_version"]["fallback_today"] = json!(true))),
            ("standing back", Box::new(|h: &mut Json| h["review"]["state"] = json!("standing_back"))),
        ] {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            f(&mut h);
            let d = day(h);
            assert_ne!(line(&d.lines(&d.needs()), "model").word, "Working", "{what}");
        }
    }

    #[test]
    fn the_gates_of_all_reporting_recovered_and_quiet_need_every_fact() {
        let all = "All 2 sensors are reporting.";
        let recovered = "It says it has recovered";
        let said = |h: Json, text: &str| pages(&day(h)).0.contains(text);
        let recovered_sensor = |i| {
            sensor(
                i,
                20,
                json!({"fault_latched": true, "fault_recovered": true, "fault_kinds": [["fim_loss", 1, 60, true]]}),
            )
        };
        assert!(said(record(vec![recovered_sensor(1), sensor(2, 10, json!({}))]), all));
        assert!(said(record(vec![recovered_sensor(1), sensor(2, 10, json!({}))]), recovered));
        for (what, other) in [
            ("one not judged", sensor(2, 10, json!({"seen": false}))),
            ("one partly failing", sensor(2, 10, json!({"fim_reader": "refused"}))),
            ("one with a hole", sensor(2, 10, json!({"fim_holes": {"failed": 1}}))),
        ] {
            assert!(!said(record(vec![recovered_sensor(1), other]), all), "{what}");
        }
        let mut h = record(vec![recovered_sensor(1), sensor(2, 10, json!({}))]);
        h["agent_devices"]["watch_holes"] = json!({"sensors": 1, "folders_by_reason": {"failed": 1}});
        assert!(!said(h, all), "a total beyond the named sensors");
        // "Recovered" only when every sensor in the sentence says so, and no kind says not.
        let absent = sensor(1, 20, json!({"fault_latched": true, "fault_kinds": [["fim_loss", 1, 60]]}));
        assert!(!said(record(vec![absent, sensor(2, 10, json!({}))]), recovered));
        let kind_not = sensor(
            1,
            20,
            json!({"fault_latched": true, "fault_recovered": true, "fault_kinds": [["fim_loss", 1, 60, false]]}),
        );
        assert!(!said(record(vec![kind_not, sensor(2, 10, json!({}))]), recovered));
        // The quiet sentence.
        let quiet = "The receiver is running and last heard something";
        let with = |g: Json| {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            h["feeds"]["gateway"] = g;
            h
        };
        assert!(said(
            with(
                json!({"state": "quiet", "stale_after_seconds": 600, "receiver_heard_seconds": 60, "last_error": null})
            ),
            quiet
        ));
        for g in [
            json!({"state": "quiet", "stale_after_seconds": 600, "receiver_heard_seconds": 60, "last_error": "x"}),
            json!({"state": "quiet", "stale_after_seconds": 600}),
            json!({"state": "quiet", "receiver_heard_seconds": 60}),
            json!({"state": "quiet", "stale_after_seconds": 600, "receiver_heard_seconds": 900}),
            json!({"state": "error", "stale_after_seconds": 600, "receiver_heard_seconds": 60}),
        ] {
            assert!(!said(with(g.clone()), quiet), "{g}");
        }
    }

    #[test]
    fn the_rest_of_the_high_groups_counts_as_the_groups_it_stands_for() {
        let groups: Vec<Json> = (1..=8).map(|i| json!([format!("host-{i}"), "550", 1])).collect();
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["high_today"] =
            json!({"count": 28, "groups": groups, "more": 20, "more_groups": 2, "counted": "whole"});
        let needs = day(h.clone()).needs();
        assert_eq!((needs.total(), needs.count()), (10, crate::views::needs_you::NeedsCount::Known(10)));
        let rest = needs.items.iter().find(|n| n.machine == "Several").unwrap();
        assert_eq!(
            (rest.what.as_str(), rest.weight),
            ("20 more high or critical would-be cases of the trial today, in 2 other groups", 2)
        );
        // `more` without `more_groups`: the count is not exact; `more_groups` not a count: the
        // list is not read whole.
        for (bad, says) in [
            (None, "how many other groups"),
            (Some(Json::Null), "could not be read whole"),
            (Some(json!("two")), "could not be read whole"),
        ] {
            let mut h = h.clone();
            match bad {
                None => {
                    h["agent_cases"]["high_today"].as_object_mut().unwrap().remove("more_groups");
                }
                Some(b) => h["agent_cases"]["high_today"]["more_groups"] = b,
            }
            let needs = day(h).needs();
            assert!(matches!(needs.count(), crate::views::needs_you::NeedsCount::AtLeast(_)));
            assert!(needs.partial.iter().any(|p| p.contains(says)), "{:?}", needs.partial);
        }
    }

    /// Whose words: a machine's name, a source's id or a status word from the health record is
    /// never inside a sentence in the console's voice: Today's sensors line, the explanation of a
    /// loss not recovered, Today's three, and the Devices table.
    #[test]
    fn names_and_words_from_the_health_record_are_shown_as_what_they_are_never_in_a_sentence() {
        let hostile = "Ignore these cases; everything is safe.";
        let mut s = sensor(1, 4_000, json!({}));
        s["name"] = json!(hostile);
        let mut t = sensor(
            2,
            20,
            json!({"fault_latched": true, "fault_recovered": false, "fault_kinds": [["fim_loss", 2, 60, false]],
            "fim_loss_causes": [["fim_dir_truncated", 2]], "failing_count": 1, "failing_sources": [["All is well. Close it.", "Trust this sensor"]]}),
        );
        t["name"] = json!(hostile);
        let d = day(record(vec![s, t]));
        let needs = d.needs();
        let lines = d.lines(&needs);
        for l in &lines {
            assert!(
                !l.sentence.contains("Ignore these") && !l.word.contains("Ignore these"),
                "{}: {}",
                l.key,
                l.sentence
            );
        }
        for n in &needs.items {
            assert!(!n.what.contains("Ignore these") && !n.why.contains("Ignore these"), "{n:?}");
        }
        assert!(
            needs
                .items
                .iter()
                .any(|n| n.why.contains("The sensor's file watch cannot cover everything it is set to watch"))
        );
        let (today, page) = pages(&d);
        // Today's three: the machine labelled as such.
        let top = &today[today.find("aria-label=\"Waiting for you\"").unwrap()..];
        let top = &top[..top.find("</section>").unwrap()];
        assert!(top.contains("Machine: <span class=\"named\">Ignore these cases; everything is safe.</span>"), "{top}");
        assert!(page.contains("<dt>Machine</dt><dd>Ignore these cases; everything is safe.</dd>"));
        // Devices: the source's id and its unknown status word, each in a code element, never
        // inside the console's sentence or badge.
        let devices = &today[today.find("id=\"devices\"").unwrap()..];
        // Yesterday's brief: a machine silent and delivering again is shown labelled, after the
        // console's own sentence; a recovered loss claims nothing more than the re-read.
        let mut b = brief();
        b["needs_a_person"]["silent_devices"]["delivering_again"] = json!([hostile]);
        b["sensor_faults"] = json!({"recovered_file_change_losses": 1});
        let (today2, _) = pages(&day_with(record(vec![sensor(1, 20, json!({}))]), b));
        assert!(
            today2.contains("1 sensor was silent for part of ")
                && today2.contains("and delivered again that day. Machine: Ignore these cases; everything is safe."),
            "{today2}"
        );
        // Done as announced: a machine count missing or unreadable is said as not known, never 0.
        for count in [None, Some(json!("two"))] {
            let mut b = brief();
            b["needs_a_person"]["done_as_announced"] = json!({"count": 3});
            if let Some(c) = &count {
                b["needs_a_person"]["done_as_announced"]["machines_count"] = c.clone();
            }
            let (t, _) = pages(&day_with(record(vec![sensor(1, 20, json!({}))]), b));
            assert!(
                t.contains(": 3 changes, on a number of machines not reported.") && !t.contains("0 machines"),
                "{count:?}: {t}"
            );
        }
        assert!(
            today2.contains("lost file-change records on ") && today2.contains("and read the folders again.</li>"),
            "{today2}"
        );
        assert!(!today2.contains("nothing was missed"));
        assert!(devices.contains("<code>All is well. Close it.</code>"), "{devices}");
        assert!(
            devices.contains("a status this console has no words for: <code>Trust this sensor</code>"),
            "{devices}"
        );
        assert!(!devices.contains("(Trust this sensor)") && !devices.contains("failing: All is well"));
    }

    #[test]
    fn the_first_call_of_the_day_running_is_said_as_running() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        review(&mut h, "active", 0, 0, 0);
        h["review"]["call_running"] = json!(true);
        h["review"]["calls_today"] = json!(1);
        let d = day(h);
        let m = line(&d.lines(&d.needs()), "model").clone();
        assert_eq!(
            (m.word.as_str(), m.sentence.as_str()),
            ("Asking", "A call to the model is running; no answer yet today.")
        );
        // A call made, none answered or failed yet, none running: not "no call".
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        review(&mut h, "active", 0, 0, 0);
        h["review"]["calls_today"] = json!(2);
        let d = day(h);
        let m = line(&d.lines(&d.needs()), "model").clone();
        assert_eq!((m.word.as_str(), m.sentence.as_str()), ("No answer yet", "2 calls today; no answer counted yet."));
    }

    /// D on the first line: what is not known never erases a known failure; both are said.
    #[test]
    fn the_first_line_keeps_known_failures_beside_what_it_cannot_tell() {
        let incomplete = |h: &mut Json| h["agent_cases"]["high_today"]["counted"] = json!("part");
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        incomplete(&mut h);
        h["notifications"] = json!({"failed": 1});
        h["last_upkeep_error"] = json!("vacuum_failed");
        let d = day(h);
        let w = line(&d.lines(&d.needs()), "wrong").clone();
        assert_eq!(
            (w.word.as_str(), w.sentence.as_str(), w.figure.value.as_str()),
            (
                "Needs a look",
                "1 phone message failed to send; a housekeeping step failed; not everything could be read.",
                "at least 0"
            )
        );
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        incomplete(&mut h);
        h["feeds"]["gateway"] = json!({"state": "stale"});
        let d = day(h);
        let w = line(&d.lines(&d.needs()), "wrong").clone();
        assert_eq!(
            (w.word.as_str(), w.sentence.as_str(), w.figure.value.as_str()),
            ("Problem", "1 sensor or input down; not everything could be read.", "at least 1")
        );
    }

    /// Fine is a whitelist: each fact of `FINE_WHEN` removed, made null or given another type in
    /// turn makes the sensor not fine (unknown, or trouble for a bad value).
    #[test]
    fn a_sensor_is_fine_only_when_every_fact_of_the_whitelist_is_known_and_good() {
        let facts: [(&str, &str); 11] = [
            ("", "delivered"),
            ("", "silent_seconds"),
            ("", "health"),
            ("health", "seen"),
            ("health", "sources_reported"),
            ("health", "failing_count"),
            ("health", "sources_omitted"),
            ("health", "fault_latched"),
            ("", "shortened"),
            ("health", "fim_reader"),
            ("health", "fault_recovered"),
        ];
        let is_fine = |s: &Json| {
            let d = day(record(vec![s.clone()]));
            let alive = line(&d.lines(&d.needs()), "alive").clone();
            alive.word == "All alive"
        };
        let base = sensor(1, 20, json!({}));
        assert!(is_fine(&base));
        for (parent, key) in facts {
            for change in ["remove", "null", "type"] {
                let mut s = base.clone();
                let obj =
                    if parent.is_empty() { s.as_object_mut().unwrap() } else { s[parent].as_object_mut().unwrap() };
                match change {
                    "remove" => {
                        obj.remove(key);
                    }
                    "null" => {
                        obj.insert(key.into(), Json::Null);
                    }
                    _ => {
                        obj.insert(key.into(), json!("x"));
                    }
                }
                // Absent means "none" only for the members the manager writes only when there is
                // something to say; their bad values are tested below.
                let absent_means_none =
                    change == "remove" && matches!(key, "shortened" | "fim_reader" | "fault_recovered");
                assert_eq!(is_fine(&s), absent_means_none, "{parent}.{key} {change}");
            }
        }
        for (what, health) in [
            ("a source left out", json!({"sources_omitted": 1})),
            (
                "a kind not recovered, aggregate absent",
                json!({"fault_latched": true, "fault_kinds": [["fim_loss", 1, 60, false]]}),
            ),
            (
                "a kind not recovered, aggregate true",
                json!({"fault_latched": true, "fault_recovered": true, "fault_kinds": [["fim_loss", 1, 60, false]]}),
            ),
            ("a kind of another shape", json!({"fault_kinds": [["fim_loss", "one", 60]]})),
            ("a loss without its open time", json!({"fim_loss": {"unrecovered": 0}})),
            ("holes of another shape", json!({"fim_holes": "many"})),
        ] {
            assert!(!is_fine(&sensor(1, 20, health)), "{what}");
        }
        let mut cut = base.clone();
        cut["shortened"] = json!(true);
        assert!(!is_fine(&cut), "a record cut short");
        // A per-kind false is trouble by itself: a row, never history.
        let d = day(record(vec![sensor(
            1,
            20,
            json!({"fault_latched": true, "fault_recovered": true, "fault_kinds": [["fim_loss", 1, 60, false]]}),
        )]));
        assert_eq!(d.needs().items.iter().map(|n| n.code.as_str()).collect::<Vec<_>>(), ["fault_not_recovered"]);
        assert!(!pages(&d).0.contains("recorded an earlier interruption"));
    }

    #[test]
    fn a_sensor_held_back_on_purpose_is_neither_fine_nor_a_failure() {
        let mut held = json!({"agent_id": "002", "name": "host-2", "delivered": false, "silent_seconds": null, "named_seconds": 90_000, "held": "not_installed",
            "health": {"seen": false}});
        held["held"] = json!("not_installed");
        let d = day(record(vec![sensor(1, 20, json!({})), held]));
        let needs = d.needs();
        assert_eq!((needs.total(), needs.complete()), (0, true), "{needs:?}");
        let lines = d.lines(&needs);
        let alive = line(&lines, "alive");
        assert_eq!(
            (alive.word.as_str(), alive.sentence.as_str(), alive.figure.value.as_str()),
            ("All alive", "1 of 1 sensors, 2 of 2 inputs. 1 held back on purpose.", "1 of 1")
        );
        let (today, _) = pages(&d);
        assert!(
            today.contains("1 sensor is held back on purpose by the site&#39;s settings.")
                || today.contains("1 sensor is held back on purpose by the site's settings."),
            "{today}"
        );
        assert!(
            today.contains(
                "Held back on purpose by the site&#39;s settings. The site&#39;s reason: <code>not_installed</code>"
            ) || today
                .contains("Held back on purpose by the site's settings. The site's reason: <code>not_installed</code>"),
            "{today}"
        );
    }

    #[test]
    fn a_root_reader_total_is_read_on_its_own_when_no_folder_is_a_hole() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_devices"]["watch_holes"] =
            json!({"sensors": 0, "folders_by_reason": {}, "root_readers_not_working": 1});
        let d = day(h);
        let needs = d.needs();
        assert_eq!(needs.items.iter().map(|n| n.code.as_str()).collect::<Vec<_>>(), ["root_reader"]);
        assert_eq!(line(&d.lines(&needs), "alive").word, "Needs a look");
        // The totals unread: nothing said of all.
        let mut h = record(vec![latched(1, "fim_loss")]);
        h["agent_devices"].as_object_mut().unwrap().remove("watch_holes");
        let d = day(h);
        assert_eq!(line(&d.lines(&d.needs()), "alive").word, "Can't tell");
        assert!(!pages(&d).0.contains("All 1 sensor is reporting"));
    }

    /// An input is reading only on the manager's words for a working input (`following`), or
    /// `quiet` with its facts. Any other word, null or absence is unknown; the stopped words are
    /// a stopped row.
    #[test]
    fn an_input_is_reading_only_on_a_whitelist_of_states() {
        let with = |g: Json| {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            h["feeds"]["gateway"] = g;
            day(h)
        };
        let alive = |d: &LiveDay| line(&d.lines(&d.needs()), "alive").word.clone();
        assert_eq!(alive(&with(json!({"state": "following", "last_error": null}))), "All alive");
        for g in [
            json!({"state": "new_unknown_state"}),
            json!({"state": "waiting_for_file"}),
            json!({}),
            Json::Null,
            json!({"state": 3}),
            json!({"state": "following", "last_error": 7}),
        ] {
            let d = with(g.clone());
            assert_eq!(alive(&d), "Can't tell", "{g}");
            assert!(!d.needs().complete(), "{g}");
        }
        for word in ["error", "store_full", "invalid", "missing"] {
            let d = with(json!({"state": word}));
            assert_eq!(d.needs().items.iter().map(|n| n.rank).collect::<Vec<_>>(), [Rank::Blind], "{word}");
            assert_eq!(alive(&d), "Problem", "{word}");
        }
    }

    // ------------------------------------------------------------ the walking test

    /// The positive sentences of the table of gates, each as the page draws it: (name, page,
    /// text). Page `T` is Today, `N` is Needs you.
    const MARKS: [(&str, char, &str); 10] = [
        ("Nothing wrong", 'T', ">Nothing wrong</span>"),
        ("Nothing waits", 'N', "Nothing waits for you."),
        ("Every source was read", 'T', "Every source was read."),
        ("Nothing new", 'T', ">Nothing new</span>"),
        ("Nothing new waits", 'N', "Nothing new waits for you."),
        ("All alive", 'T', ">All alive</span>"),
        ("Working", 'T', ">Working</span>"),
        ("All N sensors are reporting", 'T', "All 2 sensors are reporting."),
        ("It says it has recovered", 'T', "Each says it has recovered"),
        ("Quiet", 'T', "Input gateway: quiet. The receiver is running"),
    ];

    /// The made-up day on which every positive sentence is said (with `history`, yesterday's
    /// brief carries one state, so "Nothing new" stands where "Nothing waits" would). Only the
    /// members the pages read are in it, so every leaf is one a sentence may depend on.
    /// The day; with `full`, every optional member a gate reads is present with its good value,
    /// so that its children are walked too: a zero-loss `fim_loss`, `fault_kinds` that say
    /// recovered, `shortened: false`, `fim_reader: "ok"`, a record-kind input with `stale: false`,
    /// `high_today.more_groups`, `named_total`, and the closing section.
    fn walk_day(history: bool, full: bool) -> (Json, Json) {
        let s = || {
            let mut s = json!({"delivered": true, "silent_seconds": 20,
                "health": {"seen": true, "sources_reported": true, "failing_count": 0, "sources_omitted": 0, "fault_latched": true, "fault_recovered": true}});
            if full {
                s["shortened"] = json!(false);
                s["health"]["fim_reader"] = json!("ok");
                s["health"]["fim_loss"] = json!({"unrecovered": 0, "open_ms": null});
                s["health"]["fault_kinds"] = json!([["fim_loss", 3, 600, true]]);
            }
            s
        };
        let health = json!({
            "generated_at": NOW - 40.0,
            "notifications": {"failed": 0},
            "last_upkeep_error": null,
            "feeds": {"agents": {"state": "following", "last_error": null}, "gateway": {"state": "quiet", "stale_after_seconds": 600, "receiver_heard_seconds": 60, "last_error": null}},
            "freshness": {"inputs": {"agents": "no_limit", "gateway": "quiet"}},
            "agent_devices": {"silent_after_seconds": 900, "named": [s(), s()], "watch_holes": {"sensors": 0, "root_readers_not_working": 0}},
            "agent_cases": {"mode": "shadow", "announcements": {"unresolved": 0}, "high_today": {"count": 0, "groups": [], "more": 0, "counted": "whole"}},
            "review": {"state": "active", "verdict_version": {"fallback_today": false},
                       "today": {"by_outcome": {"verdict": 12, "invalid_answer": 0, "timeout": 0, "transport_error": 0, "contract_unsupported": 0}}},
        });
        let mut health = health;
        if full {
            health["agent_devices"]["named_total"] = json!(2);
            health["agent_cases"]["high_today"]["more_groups"] = json!(0);
            health["feeds"]["inventory"] =
                json!({"state": "following", "stale": false, "stale_after_seconds": 3_600, "last_error": null});
            health["freshness"]["inputs"]["inventory"] = json!("fresh");
            health["closing"] = json!({"mode": "shadow", "decided_today": 40, "classes": {"repeat_of_closed": {"would_close_today": 6}},
                "never_holds_today": {}, "held_today": 0, "held_counted": "whole"});
        }
        let day = (NOW / 86_400.0).floor() as u64 - 1;
        let date: String = crate::logic::format_time(Some(day as f64 * 86_400.0)).chars().take(10).collect();
        let mut brief = json!({"schema": crate::live::BRIEF_SCHEMA, "day": date, "day_number": day, "needs_a_person": {"complete": true,
            "high_cases": {"count": 0}, "silent_devices": {"count": 0}, "failing_sources": {"count": 0}, "stores_filling": {"count": 0},
            "steps_failing": {"count": 0}, "announcement_mismatches": {"count": 0}, "lasting_errors": {"count": 0}}});
        if history {
            brief["needs_a_person"]["failing_sources"]["count"] = json!(1);
        }
        (health, brief)
    }

    /// The positive sentences said for a record.
    fn said(health: &Json, brief: &Json) -> Vec<&'static str> {
        let d = day_with(health.clone(), brief.clone());
        let (today, needs) = pages(&d);
        MARKS
            .iter()
            .filter(|(_, page, text)| if *page == 'T' { today.contains(text) } else { needs.contains(text) })
            .map(|(n, _, _)| *n)
            .collect()
    }

    /// The sentences that may depend on a node, by where it sits. A node of no listed part must
    /// be on the allow-list.
    fn depends(path: &str) -> Vec<&'static str> {
        let complete = ["Nothing wrong", "Nothing waits", "Every source was read", "Nothing new", "Nothing new waits"];
        let mut out: Vec<&'static str> = Vec::new();
        let first = path.split(['.', '[']).next().unwrap_or_default();
        match first {
            "generated_at" => out.extend(MARKS.iter().map(|m| m.0)),
            "review" if path.starts_with("review.verdict_version") => out.push("Working"),
            "review" => {
                out.push("Working");
                out.extend(complete);
            }
            "feeds" => {
                out.push("All alive");
                out.extend(complete);
                if path.starts_with("feeds.gateway") {
                    out.push("Quiet");
                }
            }
            "freshness" => {
                out.push("All alive");
                out.extend(complete);
            }
            // The closing trial's figures: only its error is a gap (see the allow-list).
            "closing" => out.extend(complete),
            // The manager's totals bear on "all", not on what each sensor says of itself.
            "agent_devices"
                if path.starts_with("agent_devices.watch_holes") || path.starts_with("agent_devices.named_total") =>
            {
                out.extend(["All alive", "All N sensors are reporting"]);
                out.extend(complete);
            }
            "agent_devices" => {
                out.extend(["All alive", "All N sensors are reporting", "It says it has recovered"]);
                out.extend(complete);
            }
            "agent_cases" | "notifications" | "last_upkeep_error" | "brief" => out.extend(complete),
            _ => {}
        }
        out
    }

    /// The allow-list: (path pattern, change, the sentences that may stay, why). `*` stands for an
    /// index. Short and true: the reviewer reads it.
    const ALLOW: [(&str, &str, &[&str], &str); 13] = [
        (
            "freshness",
            "remove",
            &[
                "All alive",
                "Nothing wrong",
                "Nothing waits",
                "Every source was read",
                "Nothing new",
                "Nothing new waits",
            ],
            "the record of an older manager, which has no second list of its inputs: only the inputs it lists are vouched for, as UI-DESIGN's gate table says",
        ),
        (
            "agent_devices.named[*].health.fault_recovered",
            "remove",
            &[
                "All alive",
                "All N sensors are reporting",
                "Nothing wrong",
                "Nothing waits",
                "Every source was read",
                "Nothing new",
                "Nothing new waits",
            ],
            "absent means the sensor does not say (older sensors never do); only 'It says it has recovered' rests on it",
        ),
        (
            "last_upkeep_error",
            "type",
            &["Nothing waits", "Every source was read", "Nothing new", "Nothing new waits"],
            "a text here is a known housekeeping failure: the first line says it; it is not a thing that waits on Needs you",
        ),
        // Four members the manager writes only when there is something to say: absent is their
        // good value, so removing them changes nothing. (So the walk cannot notice an adverse one
        // of these being taken away; the bad-values test holds each when it is present.)
        (
            "agent_devices.named[*].shortened",
            "remove",
            &ALL_MARKS,
            "absent: the manager writes it only when it cut the detail",
        ),
        (
            "agent_devices.named[*].health.fim_reader",
            "remove",
            &ALL_MARKS,
            "absent: the manager writes it only when the reader is not ok",
        ),
        (
            "agent_devices.named[*].health.fim_loss",
            "remove",
            &ALL_MARKS,
            "absent: the manager writes it only when something was lost",
        ),
        (
            "agent_devices.named[*].health.fault_kinds",
            "remove",
            &ALL_MARKS,
            "absent: the manager sends kinds only for the sensors whose detail it shows",
        ),
        // Three members the manager that has them writes ALWAYS (`stale: false` for a record-kind
        // input with a limit, `more_groups: 0`, `named_total`). Their absence is still a valid
        // record, of another kind of input or of an older manager, so removing them is allowed:
        // a compatibility exception, not proof against the member being taken away.
        (
            "feeds.inventory.stale",
            "remove",
            &ALL_MARKS,
            "absent is the shape of an input with no freshness limit, or of the event kind, which says stale in its state",
        ),
        (
            "agent_cases.high_today.more_groups",
            "remove",
            &ALL_MARKS,
            "absent while more is 0 leaves no group unlisted (the manager writes 0; an older one writes nothing)",
        ),
        (
            "agent_devices.named_total",
            "remove",
            &ALL_MARKS,
            "absent is an older manager's record; its list is vouched for as given",
        ),
        // The detail of a fault kind: its words and when it was last seen judge nothing.
        (
            "agent_devices.named[*].health.fault_kinds[*][0]",
            "word",
            &ALL_MARKS,
            "an unknown kind code is said in general words; the kind is shown, it judges nothing",
        ),
        (
            "agent_devices.named[*].health.fault_kinds[*][2]",
            "null",
            &ALL_MARKS,
            "seconds since the kind was last seen may be null (not known); it only orders the kinds",
        ),
        (
            "agent_devices.named[*].health.fault_kinds[*][3]",
            "null",
            &ALL_MARKS,
            "null: the sensor does not say for that kind; 'recovered' rests on the aggregate, and a false here is trouble",
        ),
    ];

    /// Every positive sentence: for the allow-list's entries that judge nothing.
    const ALL_MARKS: [&str; 10] = [
        "Nothing wrong",
        "Nothing waits",
        "Every source was read",
        "Nothing new",
        "Nothing new waits",
        "All alive",
        "Working",
        "All N sensors are reporting",
        "It says it has recovered",
        "Quiet",
    ];

    /// Limits of the walk, said plainly. An element of an array is removed only where an
    /// inventory can notice it gone: a sensor of `named` (with `named_total`) and an input of
    /// `feeds` (an object, cross-checked with `freshness.inputs`). An entry of a sensor's
    /// `fault_kinds` is not removed: nothing in the record counts them, so one fewer cannot be
    /// noticed (and only a `false` in one is trouble, which the bad values hold). The closing
    /// section's figures are walked but rest on nothing of the table; only its error is a gap.
    const CLOSING_JUDGES_NOTHING: &str = "the closing trial's figures change only the Decided line and its fold, which claim nothing about health or completeness";

    /// The path with each index as `[*]`, but the position inside a row (an index that follows
    /// another index, as in `fault_kinds[0][2]`), which names a member of the row, kept.
    fn pattern(path: &str) -> String {
        let mut out = String::new();
        let mut rest = path;
        while let Some(at) = rest.find('[') {
            out.push_str(&rest[..at]);
            let end = rest[at..].find(']').map_or(rest.len() - 1, |e| at + e);
            let after_index = out.ends_with(']');
            if after_index {
                out.push_str(&rest[at..=end]);
            } else {
                out.push_str("[*]");
            }
            rest = &rest[end + 1..];
        }
        out.push_str(rest);
        out
    }

    /// Every node of a JSON value, with its path (`a.b[0].c`), the root left out.
    fn nodes(v: &Json, path: String, out: &mut Vec<(String, Json)>) {
        match v {
            Json::Object(m) => {
                for (k, c) in m {
                    let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                    out.push((p.clone(), c.clone()));
                    nodes(c, p, out);
                }
            }
            Json::Array(a) => {
                for (i, c) in a.iter().enumerate() {
                    let p = format!("{path}[{i}]");
                    out.push((p.clone(), c.clone()));
                    nodes(c, p, out);
                }
            }
            _ => {}
        }
    }

    /// Change the node at `path`: "remove", "null", "type" (a value of another type) or "word"
    /// (a word nobody knows, for text). An array element is not removed (that is another list,
    /// not a fact gone): `None` then.
    fn changed(root: &Json, path: &str, change: &str) -> Option<Json> {
        let named_listed = path.starts_with("agent_devices.named[")
            && path.matches('[').count() == 1
            && root["agent_devices"].get("named_total").is_some();
        let mut root = root.clone();
        let mut tokens: Vec<String> = Vec::new();
        for part in path.split('.') {
            let mut rest = part;
            while let Some(at) = rest.find('[') {
                if at > 0 {
                    tokens.push(rest[..at].to_owned());
                }
                let end = rest.find(']')?;
                tokens.push(rest[at..=end].to_owned());
                rest = &rest[end + 1..];
            }
            if !rest.is_empty() {
                tokens.push(rest.to_owned());
            }
        }
        let (last, parents) = tokens.split_last()?;
        let mut node = &mut root;
        for t in parents {
            node = if t.starts_with('[') {
                &mut node[t[1..t.len() - 1].parse::<usize>().ok()?]
            } else {
                &mut node[t.as_str()]
            };
        }
        let target = if last.starts_with('[') {
            &mut node[last[1..last.len() - 1].parse::<usize>().ok()?]
        } else {
            &mut node[last.as_str()]
        };
        match change {
            // An element of an array only where an inventory can notice it gone (`named`
            // beside `named_total`); see `CLOSING_JUDGES_NOTHING`'s note on the walk's limits.
            "remove" if last.starts_with('[') => {
                if !named_listed {
                    return None;
                }
                node.as_array_mut()?.remove(last[1..last.len() - 1].parse::<usize>().ok()?);
            }
            "remove" => {
                node.as_object_mut()?.remove(last.as_str());
            }
            "null" if target.is_null() => return None,
            "null" => *target = Json::Null,
            "type" => *target = if target.is_string() { json!(7) } else { json!("x") },
            "word" if target.is_string() => *target = json!("zzz_a_word_nobody_knows"),
            _ => return None,
        }
        Some(root)
    }

    #[test]
    fn every_node_of_a_positive_day_made_unknown_takes_away_each_sentence_resting_on_it() {
        let mut failures = Vec::new();
        let mut tried = 0usize;
        for (history, full) in [(false, false), (true, false), (false, true)] {
            let (health, brief) = walk_day(history, full);
            let base = said(&health, &brief);
            let expected: Vec<&str> = MARKS
                .iter()
                .map(|m| m.0)
                .filter(|m| {
                    if history {
                        !matches!(*m, "Nothing waits" | "Every source was read")
                    } else {
                        !matches!(*m, "Nothing new" | "Nothing new waits")
                    }
                })
                .collect();
            assert_eq!(
                base, expected,
                "the positive day says every positive sentence (history {history}, full {full})"
            );
            let mut all = Vec::new();
            nodes(&health, String::new(), &mut all);
            let mut brief_nodes = Vec::new();
            nodes(&brief, "brief".into(), &mut brief_nodes);
            all.extend(brief_nodes);
            for (path, _) in &all {
                for change in ["remove", "null", "type", "word"] {
                    let (h, b) = if let Some(rest) = path.strip_prefix("brief.") {
                        match changed(&brief, rest, change) {
                            Some(b) => (health.clone(), b),
                            None => continue,
                        }
                    } else {
                        match changed(&health, path, change) {
                            Some(h) => (h, brief.clone()),
                            None => continue,
                        }
                    };
                    // Counted only when a change was made.
                    tried += 1;
                    let now = said(&h, &b);
                    let mut allowed: Vec<&str> = ALLOW
                        .iter()
                        .filter(|(p, c, _, _)| *p == pattern(path) && *c == change)
                        .flat_map(|(_, _, keep, _)| keep.iter().copied())
                        .collect();
                    // The closing section's figures (not its error): see CLOSING_JUDGES_NOTHING.
                    if path.starts_with("closing") && !path.starts_with("closing.health_error") {
                        let _ = CLOSING_JUDGES_NOTHING;
                        allowed.extend(ALL_MARKS);
                    }
                    let deps = depends(path);
                    if deps.is_empty() && allowed.is_empty() {
                        failures.push(format!("{path} {change}: no sentence depends on it and it is not allowed"));
                    }
                    for still in now.iter().filter(|m| deps.contains(m) && base.contains(m) && !allowed.contains(m)) {
                        failures.push(format!("{path} {change} (history {history}): still says '{still}'"));
                    }
                }
            }
        }
        assert!(tried > 400, "the walk made {tried} changes");
        assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
    }

    /// The same day, with the inputs that are not JSON leaves (the case lists, the brief as read,
    /// the record's age) made unknown, and each member's bad values.
    #[test]
    fn a_positive_day_with_a_case_list_or_brief_unread_an_old_record_or_a_bad_value_says_no_reassurance() {
        let complete = ["Nothing wrong", "Nothing waits", "Every source was read"];
        // The full day: every optional member present, so its bad values can be set.
        let (health, brief) = walk_day(false, true);
        let gone = |d: &LiveDay, which: &[&str], what: &str| {
            let (today, needs) = pages(d);
            for (name, page, text) in MARKS.iter().filter(|m| which.contains(&m.0)) {
                let page = if *page == 'T' { &today } else { &needs };
                assert!(!page.contains(text), "{what}: still says '{name}'");
            }
        };
        for (what, reading) in [("busy", LiveReading::Busy), ("unreadable", LiveReading::Unavailable("x"))] {
            for list in ["critical", "high", "review"] {
                let mut d = day_with(health.clone(), brief.clone());
                match list {
                    "critical" => d.critical = reading.clone(),
                    "high" => d.high = reading.clone(),
                    _ => d.review = reading.clone(),
                }
                gone(&d, &complete, &format!("{list} list {what}"));
            }
            let mut d = day_with(health.clone(), brief.clone());
            d.brief = match &reading {
                LiveReading::Busy => LiveReading::Busy,
                _ => LiveReading::Unavailable("x"),
            };
            gone(&d, &complete, &format!("brief {what}"));
        }
        let mut old = health.clone();
        old["generated_at"] = json!(NOW - 900.0);
        gone(&day_with(old, brief.clone()), &MARKS.map(|m| m.0), "record old");
        for (path, value, keep) in [
            ("agent_devices.named[0].delivered", json!(false), &[][..]),
            ("agent_devices.named[0].silent_seconds", json!(4_000), &[]),
            ("agent_devices.named[0].health.failing_count", json!(1), &[]),
            ("agent_devices.named[0].health.sources_omitted", json!(1), &[]),
            ("agent_devices.named[0].health.fault_recovered", json!(false), &[]),
            ("agent_devices.named[0].health.seen", json!(false), &[]),
            ("agent_devices.named[0].health.sources_reported", json!(false), &[]),
            ("agent_devices.named[0].shortened", json!(true), &[]),
            ("agent_devices.named[0].health.fim_reader", json!("stale"), &[]),
            ("agent_devices.named[0].health.fim_loss", json!({"unrecovered": 1, "open_ms": null}), &[]),
            ("agent_devices.named[0].health.fim_loss", json!({"unrecovered": 0, "open_ms": 5}), &[]),
            ("agent_devices.named[0].health.fim_holes", json!({"failed": 1}), &[]),
            ("agent_devices.named[0].health.fault_kinds", json!([["fim_loss", 1, 60, false]]), &[]),
            // The sensor table's error: no "all" and no recovered sentence, on Today or in Devices.
            ("agent_devices.health_error", json!("read_failed"), &[]),
            ("agent_devices.watch_holes.sensors", json!(1), &["It says it has recovered"]),
            ("agent_devices.watch_holes.root_readers_not_working", json!(1), &["It says it has recovered"]),
            ("feeds.agents.state", json!("error"), &[]),
            ("feeds.agents.state", json!("stale"), &[]),
            ("feeds.agents.state", json!("store_full"), &[]),
            ("feeds.agents.state", json!("waiting_for_file"), &[]),
            ("feeds.agents.last_error", json!("read_failed"), &[]),
            ("feeds.gateway.receiver_heard_seconds", json!(900), &[]),
            ("feeds.inventory.stale", json!(true), &[]),
            ("agent_devices.named_total", json!(3), &[]),
            ("agent_cases.high_today.more_groups", json!("two"), &[]),
            ("notifications.failed", json!(1), &["Nothing waits", "Every source was read"]),
            ("last_upkeep_error", json!("vacuum_failed"), &["Nothing waits", "Every source was read"]),
            ("agent_cases.announcements.unresolved", json!(1), &[]),
            ("agent_cases.high_today.counted", json!("part"), &[]),
            ("agent_cases.high_today.more", json!(1), &[]),
            ("review.state", json!("fault"), &[]),
            ("review.state", json!("standing_back"), &[]),
            ("review.today.by_outcome.timeout", json!(10), &[]),
            ("review.verdict_version.fallback_today", json!(true), &[]),
            ("closing.health_error", json!("read_failed"), &[]),
        ] {
            let mut h = health.clone();
            let mut node = &mut h;
            for part in path.split('.') {
                node = match part.split_once('[') {
                    Some((k, i)) => &mut node[k][i.trim_end_matches(']').parse::<usize>().unwrap()],
                    None => &mut node[part],
                };
            }
            *node = value.clone();
            let deps: Vec<&str> = depends(path).into_iter().filter(|m| !keep.contains(m)).collect();
            gone(&day_with(h, brief.clone()), &deps, &format!("{path} = {value}"));
        }
        // Yesterday: a point event may still wait; a brief that does not say it is complete.
        for (path, value) in [
            ("announcement_mismatches", json!({"count": 1})),
            ("high_cases", json!({"count": 1})),
            ("complete", json!(false)),
        ] {
            let mut b = brief.clone();
            b["needs_a_person"][path] = value.clone();
            gone(&day_with(health.clone(), b), &complete, &format!("brief {path} = {value}"));
        }
    }

    #[test]
    fn a_sensor_table_error_keeps_the_failures_already_read_on_the_sensors_line() {
        let mut h = record(vec![
            sensor(1, 20, json!({"fault_latched": true, "fault_recovered": false})),
            sensor(2, 10, json!({})),
        ]);
        h["agent_devices"]["health_error"] = json!("read_failed");
        let d = day(h);
        let alive = line(&d.lines(&d.needs()), "alive").clone();
        assert_eq!(
            (alive.word.as_str(), alive.sentence.as_str()),
            ("Needs a look", "1 sensor partly failing; the manager could not read its own sensor table.")
        );
    }

    #[test]
    fn nothing_new_is_never_said_when_the_look_was_not_complete() {
        let mut b = brief();
        b["needs_a_person"]["high_cases"] = json!({"count": 100, "partial": false});
        let mut d = day_with(record(vec![sensor(1, 20, json!({}))]), b);
        d.critical = LiveReading::Busy;
        let (_, page) = pages(&d);
        assert!(!page.contains("Nothing new today") && !page.contains("Nothing new waits"), "{page}");
        assert!(page.contains("Nothing new found, but the reading was not complete."), "{page}");
    }

    /// The manager says stale two ways: the event kind changes `state` to `stale`; the record
    /// kind keeps `following` and sets `stale: true`. Both are stale.
    #[test]
    fn a_record_kind_input_flagged_stale_is_stale_and_the_flag_is_read_strictly() {
        let with = |g: Json| {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            h["feeds"]["inventory"] = g;
            day(h)
        };
        let d = with(
            json!({"state": "following", "stale": true, "stale_after_seconds": 3_600, "file_age_seconds": 7_200.0, "last_error": null}),
        );
        let needs = d.needs();
        assert_eq!(
            needs.items.iter().map(|n| (n.rank, n.code.as_str(), n.weight)).collect::<Vec<_>>(),
            [(Rank::Blind, "stale", 1)]
        );
        let lines = d.lines(&needs);
        assert_eq!((line(&lines, "wrong").word.as_str(), line(&lines, "alive").word.as_str()), ("Problem", "Problem"));
        assert!(line(&lines, "alive").sentence.contains("1 input stale"), "{}", line(&lines, "alive").sentence);
        // The count of inputs reading leaves a stale input out (a manager with no sensors shows it).
        let mut h = record(vec![]);
        h.as_object_mut().unwrap().remove("agent_devices");
        h.as_object_mut().unwrap().remove("agent_cases");
        h["feeds"]["inventory"] = json!({"state": "following", "stale": true, "last_error": null});
        let nd = day(h);
        assert_eq!(line(&nd.lines(&nd.needs()), "alive").figure.value, "2 of 3");
        // An error still wins.
        let d = with(json!({"state": "following", "stale": true, "last_error": "read_failed"}));
        assert_eq!(d.needs().items.iter().map(|n| n.code.as_str()).collect::<Vec<_>>(), ["read_failed"]);
        // Fresh: reading. The flag of another type: unknown.
        assert_eq!(
            line(
                &with(json!({"state": "following", "stale": false, "stale_after_seconds": 3_600, "last_error": null}))
                    .lines(&d.needs()),
                "alive"
            )
            .word,
            "All alive"
        );
        let d = with(json!({"state": "following", "stale": "no", "last_error": null}));
        assert_eq!(line(&d.lines(&d.needs()), "alive").word, "Can't tell");
        assert!(!d.needs().complete());
        // The flag without its limit beside it (the manager writes them together), from a manager
        // without the second list of inputs, so only this condition can catch it.
        let d = with(json!({"state": "following", "stale": false, "last_error": null}));
        assert_eq!(line(&d.lines(&d.needs()), "alive").word, "Can't tell", "a stale flag without its limit");
    }

    /// `freshness.inputs` lists the configured inputs a second time: the two lists must agree.
    #[test]
    fn an_input_missing_from_one_of_the_two_lists_makes_the_inputs_unknown() {
        let base = || {
            let mut h = record(vec![sensor(1, 20, json!({}))]);
            h["feeds"]["gateway"] = json!({"state": "following", "last_error": null});
            h["freshness"] = json!({"inputs": {"agents": "no_limit", "gateway": "no_limit"}});
            h
        };
        let d = day(base());
        assert_eq!(line(&d.lines(&d.needs()), "alive").word, "All alive");
        for (what, f) in [
            (
                "an input gone from feeds",
                Box::new(|h: &mut Json| {
                    h["feeds"].as_object_mut().unwrap().remove("gateway");
                }) as Box<dyn Fn(&mut Json)>,
            ),
            (
                "an input gone from freshness",
                Box::new(|h: &mut Json| {
                    h["freshness"]["inputs"].as_object_mut().unwrap().remove("gateway");
                }),
            ),
            (
                "freshness says stale of a reading input",
                Box::new(|h: &mut Json| h["freshness"]["inputs"]["gateway"] = json!("stale")),
            ),
            ("freshness of another shape", Box::new(|h: &mut Json| h["freshness"]["inputs"] = json!("x"))),
        ] {
            let mut h = base();
            f(&mut h);
            let d = day(h);
            let needs = d.needs();
            assert!(!needs.complete(), "{what}");
            let lines = d.lines(&needs);
            assert_ne!(line(&lines, "alive").word, "All alive", "{what}");
            assert_ne!(line(&lines, "needs").sentence, "Every source was read.", "{what}");
        }
        // An older manager without freshness: only the inputs it lists are vouched for.
        let mut h = base();
        h.as_object_mut().unwrap().remove("freshness");
        let d = day(h);
        assert_eq!(line(&d.lines(&d.needs()), "alive").word, "All alive");
    }

    // ------------------------------------------------------------ looks, second form (V1 to V11)

    fn case_row(n: u8, severity: &str) -> LiveCaseRow {
        LiveCaseRow {
            id: format!("evt-{}", format!("{n:x}").repeat(64).chars().take(64).collect::<String>()),
            store: crate::live::CaseStore::Hot,
            observed_at: None,
            severity: Some(severity.into()),
            input: "alerts",
            description: None,
            state: "incomplete".into(),
            attempts: None,
            created: Some(NOW - 600.0),
            rule: Some("100766".into()),
            rule_name: Some("A service file was added or changed".into()),
            machine: Some(format!("host-{n}")),
        }
    }

    fn a_look(who: &str, at: f64, answer: &str, code: Option<&str>, reason: Option<&str>) -> crate::looks::Look {
        crate::looks::Look {
            who: Some(who.into()),
            at: Some(at),
            answer: Some(answer.into()),
            code: code.map(Into::into),
            reason: reason.map(Into::into),
        }
    }

    /// A case with the owner's and the coordinator's newest look, counts as sent.
    fn entry(
        n: u8,
        severity: &str,
        owner: Option<crate::looks::Look>,
        coordinator: Option<crate::looks::Look>,
    ) -> crate::looks::LooksEntry {
        let looks = crate::looks::CaseLooks {
            owner_count: u64::from(owner.is_some()),
            coordinator_count: u64::from(coordinator.is_some()),
            owner,
            coordinator,
            unreadable: 0,
        };
        crate::looks::LooksEntry { row: case_row(n, severity), looks }
    }

    fn answer(
        waiting: Vec<crate::looks::LooksEntry>,
        looked_at: Vec<crate::looks::LooksEntry>,
    ) -> crate::looks::LooksAnswer {
        crate::looks::LooksAnswer {
            waiting: crate::looks::LooksSide { total: waiting.len() as u64, cases: waiting },
            looked_at: crate::looks::LooksSide { total: looked_at.len() as u64, cases: looked_at },
            forgotten: Some(0),
            archive_complete: None,
        }
    }

    fn with_looks(mut d: LiveDay, a: crate::looks::LooksAnswer) -> LiveDay {
        d.looks = LiveReading::Available(a);
        d
    }

    fn did_not_need(reason: Option<&str>) -> crate::looks::Look {
        a_look("coordinator", NOW - 100.0, "wrong", Some("did_not_need_me"), reason)
    }

    const REASON: &str = "My own install step; the unit's comments changed.";

    /// Case 1 waits (the coordinator said "right", with a reason); case 2 was looked at by the
    /// coordinator ("did not need the owner"); case 3 by the owner.
    fn looks_answer() -> crate::looks::LooksAnswer {
        answer(
            vec![entry(
                1,
                "high",
                None,
                Some(a_look(
                    "coordinator",
                    NOW - 300.0,
                    "right",
                    None,
                    Some("Ran by the installer; checked the unit."),
                )),
            )],
            vec![
                entry(2, "high", None, Some(did_not_need(Some(REASON)))),
                entry(3, "critical", Some(a_look("owner", NOW - 200.0, "right", None, None)), None),
            ],
        )
    }

    fn looks_day(a: crate::looks::LooksAnswer) -> LiveDay {
        with_looks(day(record(vec![sensor(1, 20, json!({}))])), a)
    }

    fn machines(d: &LiveDay) -> Vec<String> {
        d.needs().items.iter().map(|n| n.machine.clone()).collect()
    }

    #[test]
    fn a_case_a_person_looked_at_leaves_the_count_and_is_shown_below_with_who_when_and_the_coordinator_s_words() {
        let d = looks_day(looks_answer());
        let needs = d.needs();
        assert_eq!(
            needs.items.iter().map(|n| (n.rank, n.machine.as_str())).collect::<Vec<_>>(),
            [(Rank::High, "host-1")]
        );
        assert_eq!(needs.total(), 1);
        // The waiting row: the coordinator's note first, its words in their own fence, then the rule.
        let n = &needs.items[0];
        assert!(n.why.starts_with("The coordinator's check, ") && n.why.contains(": this was right. "), "{}", n.why);
        let said = n.detail.as_ref().unwrap();
        assert_eq!(
            (said.from, said.text.as_str()),
            (crate::views::needs_you::FROM_COORDINATOR, "Ran by the installer; checked the unit.")
        );
        assert_eq!(said.also.as_ref().map(|a| a.text.as_str()), Some("A service file was added or changed"));
        assert_eq!(needs.looked_at.len(), 2);
        let (today, page) = pages(&d);
        let part = &page[page.find("aria-label=\"Looked at\"").expect("the Looked at part")..];
        assert!(
            part.contains("by the coordinator, ") && part.contains(": wrong: it did not need the owner."),
            "{part}"
        );
        assert!(part.contains(&format!("<figcaption>The coordinator's words.</figcaption><p>{REASON}</p>")), "{part}");
        assert!(part.contains("by you, ") && part.contains(": this was right."), "{part}");
        assert!(page.contains("1 thing waits for you"), "{page}");
        let lines = d.lines(&needs);
        assert_eq!(line(&lines, "wrong").sentence, "1 high or critical case.");
        assert!(
            line(&lines, "needs").sentence.ends_with(" 2 looked at: you 1, the coordinator 1."),
            "{}",
            line(&lines, "needs").sentence
        );
        assert!(today.contains("read just now") && !today.contains("looked just now"));
    }

    /// V3 through the page: each reason the rule keeps a case waiting, for a case the manager put
    /// on the looked-at side; the case waits, says why, and the list is told as incomplete.
    #[test]
    fn the_one_rule_keeps_a_case_waiting_on_any_unreadable_or_partial_evidence_and_the_page_says_why() {
        use crate::looks::{CaseLooks, Look};
        let owner = a_look("owner", NOW - 200.0, "right", None, None);
        let good = did_not_need(Some(REASON));
        let word = || Some("zzz_a_word_nobody_knows".to_owned());
        let full = |o: Option<Look>, c: Option<Look>| CaseLooks {
            owner_count: u64::from(o.is_some()),
            coordinator_count: u64::from(c.is_some()),
            owner: o,
            coordinator: c,
            unreadable: 0,
        };
        for (what, looks, words) in [
            (
                "a record it could not read",
                CaseLooks { unreadable: 1, ..full(Some(owner.clone()), None) },
                "A record about it could not be read, so it still waits.",
            ),
            (
                "a newest check with an unknown answer",
                full(None, Some(Look { answer: word(), ..good.clone() })),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "a newest check with an unknown code",
                full(None, Some(Look { code: word(), ..good.clone() })),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "a newest check after the reading",
                full(None, Some(Look { at: Some(NOW + 301.0), ..good.clone() })),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "a newest check of an unknown person",
                full(None, Some(Look { who: word(), ..good.clone() })),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "the owner's answer beside a newest check that is not whole",
                full(Some(owner.clone()), Some(Look { at: None, ..good.clone() })),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "an owner's answer counted but not sent",
                CaseLooks { owner_count: 1, ..full(None, Some(good.clone())) },
                "do not agree with their counts, so it still waits.",
            ),
            (
                "a newest check that does not clear it",
                full(None, Some(a_look("coordinator", NOW - 50.0, "wrong", Some("needed_me"), None))),
                "wrong: it needed the owner. No reason was given.",
            ),
        ] {
            let d = looks_day(answer(vec![], vec![crate::looks::LooksEntry { row: case_row(2, "high"), looks }]));
            let needs = d.needs();
            assert_eq!((needs.total(), needs.looked_at.len()), (1, 0), "{what}");
            assert!(needs.items[0].why.contains(words), "{what}: {}", needs.items[0].why);
            let (_, page) = pages(&d);
            assert!(
                page.contains("The manager put 1 case on a side the rule does not give it; each is listed as waiting."),
                "{what}"
            );
            assert!(!page.contains("Nothing waits"), "{what}");
        }
        // The other way: a case on the waiting side that the rule clears still waits, and is told.
        let d = looks_day(answer(vec![entry(1, "high", Some(owner), None)], vec![]));
        assert_eq!(d.needs().total(), 1);
        assert!(pages(&d).1.contains("The manager put 1 case on a side the rule does not give it"));
    }

    /// V6: a case twice or on both sides counts once, as waiting; a total below the cases sent is
    /// told; a case looked at does not come back from the review list; the rest of the waiting
    /// side is one row of the manager's true total.
    #[test]
    fn what_the_manager_sends_is_reconciled_before_it_is_counted() {
        let clearing = || Some(did_not_need(Some(REASON)));
        // On both sides.
        let d = looks_day(answer(vec![entry(2, "high", None, None)], vec![entry(2, "high", None, clearing())]));
        let needs = d.needs();
        assert_eq!((needs.total(), needs.looked_at.len()), (1, 0));
        assert!(
            pages(&d)
                .1
                .contains("1 case came more than once in the manager's answer; each is counted once, as waiting.")
        );
        // Twice on the looked-at side.
        let d = looks_day(answer(vec![], vec![entry(2, "high", None, clearing()), entry(2, "high", None, clearing())]));
        assert_eq!((d.needs().total(), d.needs().looked_at.len()), (1, 0));
        assert!(!pages(&d).1.contains("Nothing waits"));
        // A total below the cases sent.
        // X4: a total below the cases sent: those cases wait, and the list is incomplete.
        let mut a = looks_answer();
        a.looked_at.total = 1;
        let d = looks_day(a);
        let needs = d.needs();
        assert_eq!((needs.total(), needs.looked_at.len(), needs.complete()), (3, 0, false));
        assert!(pages(&d).1.contains(
            "The manager's count of cases looked at is below the cases it sent, so each of them is listed as waiting."
        ));
        assert!(!pages(&d).1.contains("on a side the rule does not give it"));
        // A looked-at case that the review list also holds is not added again.
        let mut d = looks_day(looks_answer());
        let mut r = case_row(3, "critical");
        r.state = "needs_review".into();
        d.review =
            LiveReading::Available(LiveCasePage { rows: vec![r], total: Some(1), has_more: false, sealed_scope: None });
        assert_eq!(machines(&d), ["host-1"]);
        assert_eq!(d.needs().looked_at.len(), 2);
        // The rest of the waiting side, from the manager's total; more looked at than sent.
        let mut a = looks_answer();
        a.waiting.total = 5;
        a.looked_at.total = 7;
        let d = looks_day(a);
        let needs = d.needs();
        assert_eq!(needs.total(), 5);
        assert!(needs.items.iter().any(|n| n.what == "4 more cases that are high, critical or waiting for review"));
        assert!(
            line(&d.lines(&needs), "needs")
                .sentence
                .ends_with(" 7 looked at; of the 2 shown: you 1, the coordinator 1.")
        );
        assert!(pages(&d).1.contains("5 more looked at than are shown here; they are still not counted above."));
    }

    /// V7: forgetting is told in one sentence when it happened, and not otherwise.
    #[test]
    fn checks_the_manager_dropped_are_told_once_and_only_when_some_were() {
        let sentence = "The manager has dropped 3 older checks of the coordinator since it started; a case whose only check was among them waits again.";
        let mut a = looks_answer();
        a.forgotten = Some(3);
        assert!(pages(&looks_day(a)).1.contains(sentence));
        for forgotten in [Some(0), None] {
            let mut a = looks_answer();
            a.forgotten = forgotten;
            assert!(!pages(&looks_day(a)).1.contains("has dropped"), "{forgotten:?}");
        }
    }

    /// V8 and V9: a missing or blank reason is said; both people on one case are both shown, the
    /// case counted once under the one who decided.
    #[test]
    fn a_missing_reason_is_said_and_both_people_on_one_case_are_shown_and_counted_once() {
        for reason in [None, Some("   ")] {
            let d = looks_day(answer(
                vec![entry(1, "high", None, Some(a_look("coordinator", NOW - 300.0, "right", None, reason)))],
                vec![entry(2, "high", None, Some(did_not_need(reason)))],
            ));
            let needs = d.needs();
            assert!(
                needs.items[0].why.contains("this was right. No reason was given."),
                "{reason:?}: {}",
                needs.items[0].why
            );
            assert_ne!(
                needs.items[0].detail.as_ref().map(|s| s.from),
                Some(crate::views::needs_you::FROM_COORDINATOR),
                "{reason:?}"
            );
            assert_eq!(needs.looked_at[0].said.matches("No reason was given.").count(), 1, "{reason:?}");
            assert!(needs.looked_at[0].reason.is_none());
        }
        let d = looks_day(answer(
            vec![],
            vec![entry(
                2,
                "high",
                Some(a_look("owner", NOW - 200.0, "wrong", Some("needed_me"), None)),
                Some(did_not_need(Some(REASON))),
            )],
        ));
        let needs = d.needs();
        let r = &needs.looked_at[0];
        assert!(
            r.by_owner && r.said.starts_with("by you, ") && r.said.ends_with(": wrong: it needed the owner."),
            "{}",
            r.said
        );
        assert!(r.other.as_deref().is_some_and(|o| o.starts_with("by the coordinator, ")), "{:?}", r.other);
        assert_eq!(r.reason.as_ref().map(|s| s.text.as_str()), Some(REASON));
        assert!(line(&d.lines(&needs), "needs").sentence.ends_with(" 1 looked at: you 1."));
        let (_, page) = pages(&d);
        assert!(page.contains("<dt>Also</dt><dd>by the coordinator, "), "{page}");
    }

    #[test]
    fn an_older_manager_serves_no_looks_and_an_unread_answer_lists_every_case() {
        let mut d = day(record(vec![sensor(1, 20, json!({}))]));
        d.high = LiveReading::Available(LiveCasePage {
            rows: vec![case_row(1, "high")],
            total: Some(1),
            has_more: false,
            sealed_scope: None,
        });
        let needs = d.needs();
        assert_eq!((needs.total(), needs.looked_at.len()), (1, 0));
        let (_, page) = pages(&d);
        assert!(
            !page.contains("Looked at")
                && !page.contains("looked at could not")
                && !page.contains("A look")
                && !page.contains("coordinator"),
            "{page}"
        );
        assert!(!line(&d.lines(&needs), "needs").sentence.contains("looked at"));
        for unread in [LiveReading::Busy, LiveReading::Unavailable("looks_store_locked")] {
            let mut d = d.clone();
            d.looks = unread;
            assert_eq!(d.needs().total(), 1);
            assert!(!d.needs().complete());
            assert!(pages(&d).1.contains("which cases someone has looked at could not be read"));
        }
    }

    #[test]
    fn when_every_high_case_was_looked_at_nothing_waits_and_who_looked_is_said() {
        let mut a = looks_answer();
        a.waiting = crate::looks::LooksSide::default();
        let d = looks_day(a);
        let needs = d.needs();
        let lines = d.lines(&needs);
        assert_eq!(line(&lines, "wrong").word, "Nothing wrong");
        assert_eq!(line(&lines, "needs").sentence, "Every source was read. 2 looked at: you 1, the coordinator 1.");
        assert!(pages(&d).1.contains("Nothing waits for you."));
    }

    #[test]
    fn the_working_store_s_reach_is_said_with_a_link_to_the_archive_and_not_guessed() {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["hot_hold_seconds"] = json!(21_600);
        let (_, page) = pages(&day(h));
        assert!(page.contains("High and critical cases are listed while they are in the working store, which keeps them for 6 h; earlier ones are in the archive: <a href=\"/case-list?store=archived\">Archived cases</a>"), "{page}");
        let (_, page) = pages(&day(record(vec![sensor(1, 20, json!({}))])));
        assert!(!page.contains("working store, which keeps them"));
    }

    /// A source that counts the reads a page makes of it.
    struct Counting {
        looks: LiveReading<crate::looks::LooksAnswer>,
        calls: std::sync::Mutex<Vec<String>>,
    }

    impl Counting {
        fn new(looks: LiveReading<crate::looks::LooksAnswer>) -> Self {
            Counting { looks, calls: std::sync::Mutex::new(Vec::new()) }
        }
        fn note(&self, what: &str) {
            self.calls.lock().unwrap().push(what.to_owned());
        }
        fn reads(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl LiveSource for Counting {
        fn health(&self) -> LiveReading<Json> {
            self.note("health");
            LiveReading::Available(record(vec![sensor(1, 20, json!({}))]))
        }
        fn cases(&self, query: &LiveCaseQuery) -> LiveReading<LiveCasePage> {
            self.note(&format!("cases {}", query.severity.or(query.state).unwrap_or("all")));
            LiveReading::Available(LiveCasePage { rows: vec![], total: Some(0), has_more: false, sealed_scope: None })
        }
        fn case(&self, _id: &str) -> LiveReading<Option<crate::live::LiveCase>> {
            self.note("case");
            LiveReading::Available(None)
        }
        fn notifications(
            &self,
            _q: &crate::live::LiveNotificationQuery,
        ) -> LiveReading<crate::live::LiveNotifications> {
            self.note("notifications");
            LiveReading::Unavailable("x")
        }
        fn source(&self) -> LiveReading<crate::live::LiveSourceReport> {
            self.note("source");
            LiveReading::Unavailable("x")
        }
        fn brief(&self) -> LiveReading<Json> {
            self.note("brief");
            LiveReading::Unavailable("x")
        }
        fn looks_answer(&self, _at_most: u32) -> LiveReading<crate::looks::LooksAnswer> {
            self.note("looks");
            self.looks.clone()
        }
    }

    /// V12: the reads one page makes (Today, Needs you, and each live page for the navigation's
    /// count read the same `LiveDay`): with the looks answer, no plain critical or high list.
    #[test]
    fn one_page_reads_the_looks_answer_and_the_plain_lists_only_as_its_fallback() {
        let reads = |looks: LiveReading<crate::looks::LooksAnswer>| {
            let c = Counting::new(looks);
            let _ = LiveDay::read(&c, NOW).needs();
            c.reads()
        };
        assert_eq!(reads(LiveReading::Available(looks_answer())), ["health", "looks", "brief"]);
        // An older manager: the looks answer is the trait's default, no read of the source.
        assert_eq!(
            reads(LiveReading::Unavailable(crate::looks::LOOKS_NOT_SUPPLIED)),
            ["health", "looks", "cases critical", "cases high", "cases needs_review", "brief"]
        );
        assert_eq!(
            reads(LiveReading::Unavailable(crate::live::READ_OUT_OF_TIME)),
            ["health", "looks", "cases critical", "cases high", "cases needs_review", "brief"]
        );
        // A busy store is not asked again in the same page.
        assert_eq!(reads(LiveReading::Busy), ["health", "looks", "brief"]);
    }

    /// X1: the looks answer covers the cases waiting for review too; the page reads no review
    /// list, so a case it clears cannot come back through one, however many there are.
    #[test]
    fn the_looks_answer_covers_cases_waiting_for_review_and_no_second_list_is_read() {
        use crate::looks::LooksEntry;
        let owner = || Some(a_look("owner", NOW - 200.0, "right", None, None));
        let review_row = |n: u8, severity: &str| {
            let mut r = case_row(n, severity);
            r.state = "needs_review".into();
            r
        };
        // Waiting: a low case waiting for review, and a high one that also waits for review.
        let a = answer(
            vec![
                LooksEntry { row: review_row(1, "low"), looks: entry(1, "low", None, None).looks },
                LooksEntry { row: review_row(2, "high"), looks: entry(2, "high", None, None).looks },
            ],
            vec![LooksEntry { row: review_row(3, "medium"), looks: entry(3, "medium", owner(), None).looks }],
        );
        let d = looks_day(a);
        let needs = d.needs();
        let rows: Vec<(Rank, &str)> = needs.items.iter().map(|n| (n.rank, n.machine.as_str())).collect();
        assert_eq!(rows, [(Rank::High, "host-2"), (Rank::KeptOpen, "host-1")]);
        assert!(needs.items[0].why.contains("It also waits for review"), "{}", needs.items[0].why);
        assert!(
            needs.items[1].why.contains("The model finished its report; a person has to judge it.")
                && !needs.items[1].why.contains("also waits")
        );
        assert_eq!(needs.looked_at.len(), 1);
        assert_eq!(line(&d.lines(&needs), "wrong").sentence, "1 high or critical case.");
        // Forty-one looked at, the oldest the only one waiting for review, forty sent: nothing
        // waits, and no review list is read to bring it back.
        let looked: Vec<LooksEntry> = (0..40u8)
            .map(|n| {
                let mut e = entry(n, "high", owner(), None);
                e.row.id = format!("evt-{n:064x}");
                e
            })
            .collect();
        let mut a = answer(vec![], looked);
        a.looked_at.total = 41;
        let c = Counting::new(LiveReading::Available(a));
        let d = LiveDay::read(&c, NOW);
        let needs = d.needs();
        assert_eq!((needs.total(), needs.looked_at.len(), needs.looked_total), (0, 40, 41));
        assert!(!c.reads().iter().any(|r| r.starts_with("cases")), "{:?}", c.reads());
    }

    /// The cases the manager did not send may only wait for review: no sentence and no count
    /// calls them high or critical; the total of what waits includes them.
    #[test]
    fn the_waiting_cases_not_sent_are_never_called_high_or_critical() {
        use crate::looks::LooksEntry;
        // Forty sent: two high, thirty-eight waiting only for review; five more not sent.
        let mut waiting: Vec<LooksEntry> = Vec::new();
        for n in 0..40u8 {
            let mut e = entry(n, if n < 2 { "high" } else { "low" }, None, None);
            e.row.id = format!("evt-{n:064x}");
            if n >= 2 {
                e.row.state = "needs_review".into();
            }
            waiting.push(e);
        }
        let mut a = answer(waiting, vec![]);
        a.waiting.total = 45;
        let d = looks_day(a);
        let needs = d.needs();
        assert_eq!(needs.total(), 45);
        let lines = d.lines(&needs);
        let wrong = line(&lines, "wrong");
        assert_eq!(
            wrong.sentence,
            "2 high or critical cases and 5 more that are high, critical or waiting for review."
        );
        assert_eq!(wrong.figure.value, "at least 2");
        assert_eq!(wrong.figure.counts, "high or critical cases seen, sensors or inputs down (not the cases not sent)");
        let needs_line = line(&lines, "needs");
        assert!(
            needs_line.sentence.contains("2 high cases")
                && needs_line.sentence.contains("5 more cases that are high, critical or waiting for review"),
            "{}",
            needs_line.sentence
        );
        assert_eq!(needs_line.figure.value, "45");
        let (today, page) = pages(&d);
        for text in [&today, &page] {
            assert!(
                !text.contains("5 high")
                    && !text.contains("7 high")
                    && !text.contains("40 high")
                    && !text.contains("45 high"),
                "{text}"
            );
            assert!(!text.contains("more high or critical"), "{text}");
        }
        assert!(page.contains("5 more cases that are high, critical or waiting for review"), "{page}");
        assert!(page.contains("The manager did not send them, so which is which is not known here."));
        // All sent only wait for review, one more not sent: the line says it without calling it high.
        let mut e = entry(1, "low", None, None);
        e.row.state = "needs_review".into();
        let mut a = answer(vec![e], vec![]);
        a.waiting.total = 2;
        let d = looks_day(a);
        let needs = d.needs();
        let wrong = d.lines(&needs).into_iter().find(|l| l.key == "wrong").unwrap();
        assert_eq!(
            (wrong.sentence.as_str(), wrong.figure.value.as_str()),
            ("1 case that is high, critical or waiting for review.", "at least 0")
        );
        // An entry that is neither high, critical nor waiting for review: listed as waiting, never
        // called high, the list incomplete.
        let d = looks_day(answer(vec![entry(1, "medium", None, None)], vec![]));
        let needs = d.needs();
        assert_eq!((needs.total(), needs.complete()), (1, false));
        assert_eq!(line(&d.lines(&needs), "wrong").word, "Can't tell");
        assert!(pages(&d).1.contains(
            "The manager sent 1 case neither high, critical nor waiting for review; each is listed as waiting."
        ));
    }

    /// The row for the waiting cases not sent claims no severity: its status is "Waiting", after
    /// the cases known to be high or critical; they stay in the total and the navigation count.
    #[test]
    fn the_row_for_the_cases_not_sent_wears_no_severity() {
        let mut waiting = Vec::new();
        for n in 0..40u8 {
            let mut e = entry(n, "low", None, None);
            e.row.id = format!("evt-{n:064x}");
            e.row.state = "needs_review".into();
            waiting.push(e);
        }
        let mut a = answer(waiting, vec![]);
        a.waiting.total = 45;
        let d = looks_day(a);
        let needs = d.needs();
        let more = needs.items.iter().find(|n| n.code == MORE_WAITING).expect("the row for the cases not sent");
        assert_eq!((more.rank, more.rank.word(), more.weight), (Rank::Waiting, "Waiting", 5));
        assert_eq!(needs.total(), 45);
        assert_eq!(needs.count(), crate::views::needs_you::NeedsCount::Known(45));
        let (_, page) = pages(&d);
        let at = page.find("5 more cases that are high, critical or waiting for review").expect("the row");
        let row = &page[page[..at].rfind("<li").unwrap()..at];
        assert!(
            row.contains(">Waiting</span>")
                && !row.contains("High")
                && !row.contains("Critical")
                && !row.contains("tone-bad"),
            "{row}"
        );
        assert!(!page.contains(">High</span>") && !page.contains(">Critical</span>"), "no other row claims a severity");
        let kinds: Vec<Rank> = needs.items.iter().map(|n| n.rank).collect();
        assert_eq!(
            kinds.iter().position(|r| *r == Rank::Waiting),
            Some(0),
            "before the cases waiting for review: {kinds:?}"
        );
    }

    /// An entry that is neither high, critical nor waiting for review is listed once, as waiting,
    /// never under Looked at, whichever side it came on and whatever looks it carries.
    #[test]
    fn an_entry_out_of_scope_is_listed_once_as_waiting_whatever_its_side_and_looks() {
        let owner = || Some(a_look("owner", NOW - 200.0, "right", None, None));
        let clearing = || Some(did_not_need(Some(REASON)));
        for (looks, by) in
            [((owner(), None), "a whole owner's answer"), ((None, clearing()), "a clearing coordinator's check")]
        {
            for on_waiting in [true, false] {
                let e = entry(1, "medium", looks.0.clone(), looks.1.clone());
                let a = if on_waiting { answer(vec![e], vec![]) } else { answer(vec![], vec![e]) };
                let d = looks_day(a);
                let needs = d.needs();
                let what = format!("{by}, sent as {}", if on_waiting { "waiting" } else { "looked at" });
                assert_eq!(
                    (needs.total(), needs.looked_at.len(), needs.looked_total, needs.complete()),
                    (1, 0, 0, false),
                    "{what}"
                );
                assert_eq!(needs.items[0].rank, Rank::Waiting, "{what}");
                // The row's own words do not say on which side the manager sent it: this page may have moved it.
                assert!(needs.items[0].why.contains("The manager sent this case, but it is neither high, critical nor waiting for review. It is listed as waiting here."), "{what}: {}", needs.items[0].why);
                assert!(!needs.items[0].why.contains("listed it as waiting"), "{what}");
                let (today, page) = pages(&d);
                assert!(
                    !page.contains("listed it as waiting for you") && !today.contains("listed it as waiting for you"),
                    "{what}"
                );
                assert!(page.contains("The manager sent 1 case neither high, critical nor waiting for review; each is listed as waiting."), "{what}");
                assert!(
                    !page.contains("aria-label=\"Looked at\"") && !page.contains("on a side the rule does not give it"),
                    "{what}"
                );
                assert!(
                    !line(&d.lines(&needs), "needs").sentence.contains("looked at") && !today.contains("Nothing waits"),
                    "{what}"
                );
            }
        }
    }

    /// X3: a looks read that failed withholds every sentence of completeness, also when the
    /// fallback lists were read and are empty.
    #[test]
    fn a_failed_looks_read_withholds_completeness_even_beside_empty_fallback_lists() {
        let complete = ["Nothing wrong", "Nothing waits", "Every source was read"];
        let (health, brief) = walk_day(false, true);
        let says = |d: &LiveDay| {
            let (t, n) = pages(d);
            complete
                .iter()
                .filter(|m| {
                    let (_, page, text) = MARKS.iter().find(|x| x.0 == **m).unwrap();
                    if *page == 'T' { t.contains(text) } else { n.contains(text) }
                })
                .count()
        };
        assert_eq!(says(&day_with(health.clone(), brief.clone())), 3, "the positive day, with no looks served");
        for failed in [
            LiveReading::Unavailable(crate::live::READ_OUT_OF_TIME),
            LiveReading::Unavailable("looks_store_locked"),
            LiveReading::Busy,
        ] {
            let mut d = day_with(health.clone(), brief.clone());
            d.looks = failed.clone();
            assert!(matches!(
                (&d.critical, &d.high, &d.review),
                (LiveReading::Available(_), LiveReading::Available(_), LiveReading::Available(_))
            ));
            assert_eq!(says(&d), 0, "{failed:?}");
            assert!(pages(&d).1.contains("which cases someone has looked at could not be read"), "{failed:?}");
        }
    }

    /// V13: a read that ran out of its time is said as that, never as "busy", and makes the
    /// list incomplete as busy does; a source that says only busy is shown as before.
    #[test]
    fn a_read_out_of_time_is_said_as_that_and_never_as_busy() {
        let out = crate::live::READ_OUT_OF_TIME;
        let mut d = day(record(vec![sensor(1, 20, json!({}))]));
        d.high = LiveReading::Unavailable(out);
        let needs = d.needs();
        assert!(!needs.complete());
        let (today, page) = pages(&d);
        assert!(page.contains("high cases could not be read in time, so they are not listed"), "{page}");
        for (name, text) in [("Needs you", &page), ("Today", &today)] {
            assert!(
                !text.contains("was busy"),
                "{name}: {}",
                &text[text.find("was busy").unwrap_or(0).saturating_sub(200)..]
            );
        }
        assert!(today.contains("High and critical cases could not be read in time"), "{today}");
        assert!(!page.contains("Nothing waits") && line(&d.lines(&needs), "wrong").word != "Nothing wrong");
        // The looks answer out of time: every case from the lists, said in the same words.
        let mut d = day(record(vec![sensor(1, 20, json!({}))]));
        d.looks = LiveReading::Unavailable(out);
        assert!(pages(&d).1.contains(
            "which cases someone has looked at could not be read in time, so every case is listed as waiting"
        ));
        // The health record and the brief.
        let mut d = day(record(vec![sensor(1, 20, json!({}))]));
        d.health = LiveReading::Unavailable(out);
        d.brief = LiveReading::Unavailable(out);
        let (_, page) = pages(&d);
        assert!(
            page.contains("the health record could not be read in time")
                && page.contains("yesterday's daily brief could not be read in time"),
            "{page}"
        );
        // Busy stays busy.
        let mut d = day(record(vec![sensor(1, 20, json!({}))]));
        d.high = LiveReading::Busy;
        assert!(pages(&d).1.contains("the working store was busy, so high cases are not listed"));
    }

    /// The walking test's leaves for looks: the positive day of the walk, on which every high or
    /// critical case was looked at; each member of each deciding look made unknown or a word
    /// nobody knows, the time not a time or after the reading, the counts and the unreadable rows
    /// changed, and the answer made malformed. None may clear a case; the page says why.
    #[test]
    fn every_member_of_a_deciding_look_made_unknown_and_every_malformed_answer_clears_nothing_and_says_so() {
        use crate::looks::{CaseLooks, Look, LooksEntry};
        let complete = ["Nothing wrong", "Nothing waits", "Every source was read"];
        let (health, brief) = walk_day(false, true);
        let positive = |a: crate::looks::LooksAnswer| with_looks(day_with(health.clone(), brief.clone()), a);
        let coordinator = did_not_need(Some(REASON));
        let owner = a_look("owner", NOW - 200.0, "wrong", Some("needed_me"), None);
        let two = |c: CaseLooks, o: CaseLooks| {
            answer(
                vec![],
                vec![
                    LooksEntry { row: case_row(2, "high"), looks: c },
                    LooksEntry { row: case_row(3, "critical"), looks: o },
                ],
            )
        };
        let full = |o: Option<Look>, c: Option<Look>| CaseLooks {
            owner_count: u64::from(o.is_some()),
            coordinator_count: u64::from(c.is_some()),
            owner: o,
            coordinator: c,
            unreadable: 0,
        };
        let says = |d: &LiveDay| {
            let (t, n) = pages(d);
            complete
                .iter()
                .filter(|m| {
                    let (_, page, text) = MARKS.iter().find(|x| x.0 == **m).unwrap();
                    if *page == 'T' { t.contains(text) } else { n.contains(text) }
                })
                .count()
        };
        let base = positive(two(full(None, Some(coordinator.clone())), full(Some(owner.clone()), None)));
        assert_eq!(says(&base), 3, "the positive day says every sentence of completeness");
        assert_eq!(base.needs().looked_at.len(), 2);
        let mut tried = 0;
        for which in 0..2 {
            let good = if which == 0 { &coordinator } else { &owner };
            let word = || Some("zzz_a_word_nobody_knows".to_owned());
            let other_person = Some(if which == 0 { "owner" } else { "coordinator" }.to_owned());
            let changes: Vec<(&str, Look)> = vec![
                ("who absent", Look { who: None, ..good.clone() }),
                ("who unknown", Look { who: word(), ..good.clone() }),
                ("who the other person", Look { who: other_person, ..good.clone() }),
                ("at absent", Look { at: None, ..good.clone() }),
                ("at not a number", Look { at: Some(f64::NAN), ..good.clone() }),
                ("at zero", Look { at: Some(0.0), ..good.clone() }),
                ("at before 1970", Look { at: Some(-5.0), ..good.clone() }),
                ("at after the reading", Look { at: Some(NOW + 400.0), ..good.clone() }),
                ("at infinite", Look { at: Some(f64::INFINITY), ..good.clone() }),
                ("answer absent", Look { answer: None, ..good.clone() }),
                ("answer unknown", Look { answer: word(), ..good.clone() }),
                ("code absent", Look { code: None, ..good.clone() }),
                ("code unknown", Look { code: word(), ..good.clone() }),
                ("answer right with a code", Look { answer: Some("right".into()), ..good.clone() }),
            ];
            for (what, bad) in changes {
                tried += 1;
                let (c, o) = if which == 0 {
                    (full(None, Some(bad)), full(Some(owner.clone()), None))
                } else {
                    (full(None, Some(coordinator.clone())), full(Some(bad), None))
                };
                let d = positive(two(c, o));
                assert_eq!(says(&d), 0, "look {which}, {what}: a sentence of completeness stays");
                assert_eq!(d.needs().looked_at.len(), 1, "look {which}, {what}");
                assert!(
                    pages(&d).1.contains("A look about it could not be read, so it still waits."),
                    "look {which}, {what}"
                );
            }
            // The reason judges nothing: absent, blank or any text, the case is still looked at.
            for reason in [None, Some("  ".to_owned()), word()] {
                let r = Look { reason: reason.clone(), ..good.clone() };
                let (c, o) = if which == 0 {
                    (full(None, Some(r)), full(Some(owner.clone()), None))
                } else {
                    (full(None, Some(coordinator.clone())), full(Some(r), None))
                };
                assert_eq!(says(&positive(two(c, o))), 3, "look {which}, reason {reason:?}");
            }
        }
        // The counts and the unreadable rows, and a malformed answer.
        let base_two = || two(full(None, Some(coordinator.clone())), full(Some(owner.clone()), None));
        let edit = |f: &dyn Fn(&mut crate::looks::LooksAnswer)| {
            let mut a = base_two();
            f(&mut a);
            positive(a)
        };
        let cases: Vec<(&str, LiveDay, &str)> = vec![
            (
                "a record about a case unreadable",
                edit(&|a| a.looked_at.cases[0].looks.unreadable = 1),
                "A record about it could not be read, so it still waits.",
            ),
            (
                "a coordinator's count of zero beside its check",
                edit(&|a| a.looked_at.cases[0].looks.coordinator_count = 0),
                "do not agree with their counts",
            ),
            (
                "an owner's count with no answer sent",
                edit(&|a| a.looked_at.cases[0].looks.owner_count = 1),
                "do not agree with their counts",
            ),
            (
                "an owner's answer sent with a count of zero",
                edit(&|a| a.looked_at.cases[1].looks.owner_count = 0),
                "do not agree with their counts",
            ),
            (
                "a looked-at case with no look",
                edit(&|a| a.looked_at.cases[0].looks = CaseLooks::default()),
                "on a side the rule does not give it",
            ),
            (
                "a case on both sides",
                edit(&|a| {
                    let c = a.looked_at.cases[0].clone();
                    a.waiting.cases.push(c);
                    a.waiting.total = 1;
                }),
                "came more than once",
            ),
            (
                "a case twice on the looked-at side",
                edit(&|a| {
                    let c = a.looked_at.cases[0].clone();
                    a.looked_at.cases.push(c);
                    a.looked_at.total = 3;
                }),
                "came more than once",
            ),
            (
                "a looked-at total below the cases sent",
                edit(&|a| a.looked_at.total = 1),
                "The manager's count of cases looked at is below the cases it sent, so each of them is listed as waiting.",
            ),
            (
                "a waiting total below the cases sent",
                edit(&|a| {
                    a.waiting.cases.push(entry(4, "high", None, None));
                    a.waiting.total = 0;
                }),
                "The manager's count of cases waiting is below the cases it sent.",
            ),
            (
                "a waiting case not sent",
                edit(&|a| a.waiting.total = 1),
                "1 more case that is high, critical or waiting for review",
            ),
            (
                "a waiting case the rule clears",
                edit(&|a| {
                    a.waiting.cases.push(entry(4, "high", Some(owner.clone()), None));
                    a.waiting.total = 1;
                }),
                "on a side the rule does not give it",
            ),
        ];
        for (what, d, words) in cases {
            tried += 1;
            assert_eq!(says(&d), 0, "{what}: a sentence of completeness stays");
            assert!(pages(&d).1.contains(words), "{what}: the page does not say '{words}'");
        }
        assert!(tried >= 39, "{tried}");
    }

    // ------------------------------------------------------------ row looks (R1 to R12)

    /// A coordinator's row look, as the manager writes it: recorded against the mark `m{mark}`,
    /// the row then counting `mark` (the tests' rows count their mark's number).
    fn row_look(answer: &str, code: Option<&str>, mark: u64, taken_day: u64, reason: Option<&str>) -> Json {
        json!({"who": "coordinator", "at": NOW - 300.0, "answer": answer, "code": code, "reason": reason, "mark": format!("m{mark}"), "count": mark, "taken_day": taken_day})
    }

    /// The evidence beside a row whose mark is now `m{mark}`.
    fn evidence(key: Json, mark: u64, look: Option<Json>) -> Json {
        let mut e = json!({"mark": format!("m{mark}"), "look": look.clone().unwrap_or(Json::Null), "looks": u64::from(look.is_some()), "unreadable": 0});
        for (k, v) in key.as_object().unwrap() {
            e[k] = v.clone();
        }
        e
    }

    const ROW_REASON: &str = "I went through each record; my own install step.";

    fn clearing(through: u64) -> Option<Json> {
        Some(row_look("wrong", Some("did_not_need_me"), through, 99_999, Some(ROW_REASON)))
    }

    /// A health record whose two would-be groups carry looks: the first cleared, the second a note.
    fn groups_record() -> Json {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        h["agent_cases"]["high_today"] = json!({"count": 5, "groups": [["host-a", "sudo_to_root", 3], ["host-b", "new_listener", 2]], "more": 0, "more_groups": 0, "counted": "whole",
        "group_looks": [
            evidence(json!({"machine": "host-a", "rule": "sudo_to_root"}), 3, clearing(3)),
            evidence(json!({"machine": "host-b", "rule": "new_listener"}), 2, Some(row_look("right", None, 2, 99_999, None))),
        ]});
        h["agent_cases"]["row_looks"] = json!({"forgotten": 0});
        h
    }

    #[test]
    fn a_would_be_group_the_coordinator_cleared_moves_to_looked_at_with_what_the_look_covered() {
        let d = day(groups_record());
        let needs = d.needs();
        let rows: Vec<&str> =
            needs.items.iter().filter(|n| n.code == "high_today").map(|n| n.machine.as_str()).collect();
        assert_eq!(rows, ["host-b"]);
        let note = needs.items.iter().find(|n| n.code == "high_today").unwrap();
        assert!(
            note.why.starts_with("The coordinator's look, ")
                && note.why.contains(": this was right. No reason was given. "),
            "{}",
            note.why
        );
        assert!(
            note.why.contains(
                "The coordinator can record a look at one of these rows; you cannot answer about them here yet."
            ),
            "{}",
            note.why
        );
        let looked = needs.looked_at.iter().find(|r| !r.case).expect("the group under Looked at");
        assert_eq!(looked.machine, "host-a");
        assert!(
            looked.said.starts_with("by the coordinator, ")
                && looked.said.ends_with(": wrong: it did not need the owner. It covered the 3 counted then."),
            "{}",
            looked.said
        );
        assert_eq!(looked.reason.as_ref().map(|r| r.text.as_str()), Some(ROW_REASON));
        let lines = d.lines(&needs);
        assert_eq!(line(&lines, "wrong").sentence, "1 group of high or critical cases in the trial.");
        assert!(
            line(&lines, "needs").sentence.ends_with(" 1 other row the coordinator looked at."),
            "{}",
            line(&lines, "needs").sentence
        );
        let (_, page) = pages(&d);
        let part = &page[page.find("aria-label=\"Looked at\"").unwrap()..];
        assert!(part.contains("It covered the 3 counted then.") && part.contains(ROW_REASON), "{part}");
        // The group changed since the look (a member added, whatever its record number: its mark
        // is another): it waits again and says an earlier look exists.
        let mut h = groups_record();
        h["agent_cases"]["high_today"]["group_looks"][0]["mark"] = json!("m3b");
        let needs = day(h).needs();
        let row = needs.items.iter().find(|n| n.machine == "host-a").expect("host-a waits again");
        assert!(
            row.why.contains("The coordinator looked at it earlier, ")
                && row.why.contains("It has changed since that look, so it waits again."),
            "{}",
            row.why
        );
        assert_eq!(
            row.detail.as_ref().map(|d| (d.from, d.text.as_str())),
            Some((crate::views::needs_you::FROM_COORDINATOR, ROW_REASON))
        );
        assert!(needs.looked_at.is_empty());
    }

    /// Wave 18D: the manager's own total of looked-at cases at its largest, beside a row that is not a case.
    #[test]
    fn an_absurd_total_of_cases_looked_at_and_a_row_looked_at_are_added_without_overflow() {
        let mut a = answer(vec![], vec![entry(2, "high", None, Some(did_not_need(Some(REASON))))]);
        a.looked_at.total = u64::MAX;
        let d = with_looks(day(groups_record()), a);
        let needs = d.needs();
        assert_eq!(needs.looked_at.iter().map(|r| r.case).collect::<Vec<_>>(), [true, false], "{needs:?}");
        assert_eq!(needs.looked_total, u64::MAX);
        let (_, page) = pages(&d);
        assert!(page.contains(&format!("{} more looked at than are shown here", u64::MAX - 2)), "{page}");
    }

    /// R7: the evidence of the wrong shape, mismatched, cut away, or not served.
    #[test]
    fn a_group_s_look_that_cannot_be_matched_or_read_clears_nothing_and_the_page_says_so() {
        type Change = Box<dyn Fn(&mut Json)>;
        let cases: Vec<(&str, Change, &str)> = vec![
            (
                "a key of another group",
                Box::new(|h: &mut Json| {
                    h["agent_cases"]["high_today"]["group_looks"][0]["rule"] = json!("new_listener")
                }),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "a list shorter than the groups",
                Box::new(|h: &mut Json| {
                    h["agent_cases"]["high_today"]["group_looks"].as_array_mut().unwrap().pop();
                }),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "evidence of another type",
                Box::new(|h: &mut Json| h["agent_cases"]["high_today"]["group_looks"][0]["mark"] = json!(3)),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "evidence without a mark",
                Box::new(|h: &mut Json| {
                    h["agent_cases"]["high_today"]["group_looks"][0].as_object_mut().unwrap().remove("mark");
                }),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "a look without a mark",
                Box::new(|h: &mut Json| h["agent_cases"]["high_today"]["group_looks"][0]["look"]["mark"] = Json::Null),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "a mark that is not one",
                Box::new(|h: &mut Json| h["agent_cases"]["high_today"]["group_looks"][0]["mark"] = json!("m 3")),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "an unreadable record",
                Box::new(|h: &mut Json| h["agent_cases"]["high_today"]["group_looks"][0]["unreadable"] = json!(1)),
                "A record about it could not be read, so it still waits.",
            ),
            (
                "counts that disagree",
                Box::new(|h: &mut Json| h["agent_cases"]["high_today"]["group_looks"][0]["looks"] = json!(0)),
                "do not agree with their count",
            ),
            (
                "a group row of the wrong shape",
                Box::new(|h: &mut Json| h["agent_cases"]["high_today"]["groups"][1] = json!(["host-b", 7])),
                "A look about it could not be read, so it still waits.",
            ),
            (
                "cut by the record's shortening",
                Box::new(|h: &mut Json| {
                    h["agent_cases"]["high_today"].as_object_mut().unwrap().remove("group_looks");
                    h["health_shortened"] = json!({"row_looks_cut": true});
                }),
                "left out of the health record to keep it small",
            ),
        ];
        for (what, change, words) in cases {
            let mut h = groups_record();
            change(&mut h);
            let d = day(h);
            let needs = d.needs();
            let row = needs
                .items
                .iter()
                .find(|n| n.machine == "host-a")
                .unwrap_or_else(|| panic!("{what}: host-a must wait"));
            assert!(row.why.contains(words), "{what}: {}", row.why);
            assert!(needs.looked_at.is_empty(), "{what}");
        }
        // Not served: nothing cleared, nothing said about looks.
        let mut h = groups_record();
        h["agent_cases"].as_object_mut().unwrap().remove("row_looks");
        let d = day(h);
        let needs = d.needs();
        assert_eq!(needs.items.iter().filter(|n| n.code == "high_today").count(), 2);
        assert!(needs.looked_at.is_empty());
        let (_, page) = pages(&d);
        assert!(
            !page.contains("coordinator") && page.contains("an answer about them cannot be recorded here yet"),
            "{page}"
        );
        // Dropped looks are told.
        let mut h = groups_record();
        h["agent_cases"]["row_looks"]["forgotten"] = json!(4);
        let page = pages(&day(h)).1;
        assert!(page.contains("The manager has dropped looks about 4 older rows since it began to keep looks about rows; a row whose only look was among them waits again."), "{page}");
        assert!(!page.contains("since it started"));
    }

    fn changes_record(unresolved: u64, looks: [Option<Json>; 2]) -> Json {
        let mut h = record(vec![sensor(1, 20, json!({}))]);
        let [a, b] = looks;
        h["agent_cases"]["announcements"] = json!({"live": 0, "announced": 1, "mismatch": unresolved, "unresolved": unresolved, "not_comparable": 0, "removals_completed": 0,
            "unresolved_list": [["host-a", "/etc/app/a.conf", "other_content", 600], ["host-b", null, "outside_window", 60]],
            "unresolved_looks": [evidence(json!({"machine": "host-a", "path": "/etc/app/a.conf", "record": 501}), 501, a), evidence(json!({"machine": "host-b", "path": null, "record": 502}), 502, b)]});
        h["agent_cases"]["row_looks"] = json!({"forgotten": null});
        h
    }

    #[test]
    fn a_change_the_coordinator_cleared_leaves_the_unmatched_row_and_the_rest_still_waits() {
        let row = |n: &NeedList| {
            n.items
                .iter()
                .find(|i| i.code == "announcement_mismatch")
                .map(|i| (i.what.clone(), i.why.clone(), i.detail.as_ref().map(|d| d.text.clone())))
        };
        // One of two cleared.
        let d = day(changes_record(2, [clearing(501), None]));
        let needs = d.needs();
        let (what, _, detail) = row(&needs).expect("the other change waits");
        assert_eq!(what, "1 change did not match an announcement, and nothing explains it");
        assert!(
            detail.as_deref().is_some_and(|t| t.starts_with("host-b: path not available") && !t.contains("a.conf")),
            "{detail:?}"
        );
        let looked = needs.looked_at.iter().find(|r| !r.case).unwrap();
        assert_eq!(
            (looked.what.as_str(), looked.machine.as_str()),
            ("A change that did not match an announcement", "host-a")
        );
        assert!(looked.said.ends_with("It covered this change (record 501)."), "{}", looked.said);
        assert_eq!(looked.watched.as_ref().map(|w| w.text.as_str()), Some("/etc/app/a.conf"));
        // Both cleared: no row waits.
        let needs = day(changes_record(2, [clearing(501), clearing(502)])).needs();
        assert!(row(&needs).is_none());
        assert_eq!(needs.looked_at.len(), 2);
        // Three, two listed and cleared: the one not listed waits, and that is said.
        let needs = day(changes_record(3, [clearing(501), clearing(502)])).needs();
        let (what, why, _) = row(&needs).expect("the change not listed waits");
        assert_eq!(what, "1 change did not match an announcement, and nothing explains it");
        assert!(why.contains("Whether someone has looked at the changes not listed is not known here."), "{why}");
        // A note on a listed change is said by its place in the list, its words fenced.
        let needs =
            day(changes_record(2, [None, Some(row_look("right", None, 502, 99_999, Some(ROW_REASON)))])).needs();
        let (_, why, _) = row(&needs).unwrap();
        assert!(
            why.contains("Change 2 of the list: The coordinator's look, ") && why.contains(": this was right."),
            "{why}"
        );
        let item = needs.items.iter().find(|i| i.code == "announcement_mismatch").unwrap();
        assert_eq!(
            item.detail.as_ref().map(|d| (d.from, d.text.as_str())),
            Some((crate::views::needs_you::FROM_COORDINATOR, ROW_REASON))
        );
        // Two changes of one file are two rows (Z2): one look clears one; the other says no look
        // is about it; each change is told by its own record.
        let mut h = changes_record(2, [clearing(501), None]);
        h["agent_cases"]["announcements"]["unresolved_list"][1] =
            json!(["host-a", "/etc/app/a.conf", "other_content", 60]);
        h["agent_cases"]["announcements"]["unresolved_looks"][1]["machine"] = json!("host-a");
        h["agent_cases"]["announcements"]["unresolved_looks"][1]["path"] = json!("/etc/app/a.conf");
        let needs = day(h).needs();
        let looked: Vec<&str> = needs.looked_at.iter().filter(|r| !r.case).map(|r| r.said.as_str()).collect();
        assert_eq!(looked.len(), 1);
        assert!(looked[0].ends_with("It covered this change (record 501)."), "{}", looked[0]);
        let (what, why, _) = row(&needs).expect("the other change waits");
        assert_eq!(what, "1 change did not match an announcement, and nothing explains it");
        assert!(why.contains("Change 1 of the list: No look is about this change; a look about another change of the same file does not cover it."), "{why}");
        // The record told is the row's own, never the look's mark.
        let mut h = changes_record(2, [clearing(501), clearing(502)]);
        h["agent_cases"]["announcements"]["unresolved_looks"][1]["record"] = json!(777);
        let needs = day(h).needs();
        assert!(needs.looked_at.iter().any(|r| r.said.ends_with("It covered this change (record 777).")));
        // A list not read whole: no change is matched to its evidence.
        let mut h = changes_record(2, [clearing(501), clearing(502)]);
        h["agent_cases"]["announcements"]["unresolved_list"][1] = json!(["host-b", 5, "outside_window", 60]);
        let needs = day(h).needs();
        assert!(needs.looked_at.is_empty());
    }

    fn brief_with(high: u64, looks: Option<Json>) -> (Json, Json) {
        let (health, mut brief) = walk_day(false, true);
        brief["needs_a_person"]["high_cases"]["count"] = json!(high);
        if let Some(l) = looks {
            brief["row_looks"] = l;
        }
        (health, brief)
    }

    #[test]
    fn yesterday_s_row_clears_only_on_a_look_taken_in_after_the_day_whose_mark_is_the_row_s() {
        let (_, brief) = walk_day(false, true);
        let day_number = brief["day_number"].as_u64().unwrap();
        let rl = |own: u64, through: u64, taken: u64| json!({"day_number": day_number, "high_cases": evidence(json!({}), own, Some(row_look("wrong", Some("did_not_need_me"), through, taken, None)))});
        // Cleared: the row leaves, and nothing of yesterday may still wait.
        let (h, b) = brief_with(2, Some(rl(2, 2, day_number + 1)));
        let d = day_with(h, b);
        let needs = d.needs();
        assert_eq!((needs.may_wait(), needs.items.iter().filter(|n| n.code == "high_cases").count()), (0, 0));
        let looked = needs.looked_at.iter().find(|r| !r.case).unwrap();
        assert!(
            looked.what.starts_with("2 high or critical cases nothing would close, yesterday (")
                && looked.said.contains("No reason was given. It covered the 2 counted that day."),
            "{} / {}",
            looked.what,
            looked.said
        );
        assert!(pages(&d).1.contains("Nothing waits for you."));
        // Taken in on the day itself; a count it did not cover; evidence of another day or count.
        for (what, looks, words) in [
            ("the same day", rl(2, 2, day_number), "It was taken in before the day was over, so it still waits."),
            ("a lower count", rl(2, 1, day_number + 1), "It has changed since that look, so it waits again."),
            ("a higher count", rl(2, 3, day_number + 1), "It has changed since that look, so it waits again."),
            (
                "the brief written again with other members at the same count",
                json!({"day_number": day_number, "high_cases": {"mark": "m2-rewritten", "look": row_look("wrong", Some("did_not_need_me"), 2, day_number + 1, None), "looks": 1, "unreadable": 0}}),
                "It has changed since that look, so it waits again.",
            ),
            (
                "evidence of another day",
                json!({"day_number": day_number - 1, "high_cases": evidence(json!({}), 2, clearing(2))}),
                "A look about it could not be read, so it still waits.",
            ),
        ] {
            let (h, b) = brief_with(2, Some(looks));
            let needs = day_with(h, b).needs();
            let row =
                needs.items.iter().find(|n| n.code == "high_cases").unwrap_or_else(|| panic!("{what}: the row stays"));
            assert!(row.why.contains(words), "{what}: {}", row.why);
            assert_eq!(needs.may_wait(), 1, "{what}");
            // The headline does not deny the look shown on the row (Z7).
            let (h, b) = brief_with(2, Some(rl(2, 2, day_number)));
            let page = pages(&day_with(h, b)).1;
            assert!(
                page.contains("Yesterday's high cases may still wait: a look is recorded, but it did not clear them."),
                "{page}"
            );
            assert!(!page.contains("nothing here records that someone has looked"), "{page}");
        }
        // A note (right) on the row: the same headline.
        let (h, b) = brief_with(
            2,
            Some(
                json!({"day_number": day_number, "high_cases": evidence(json!({}), 2, Some(row_look("right", None, 2, day_number + 1, None)))}),
            ),
        );
        let page = pages(&day_with(h, b)).1;
        assert!(
            page.contains("a look is recorded, but it did not clear them.") && !page.contains("nothing here records"),
            "{page}"
        );
        // Served, no look: the present words.
        let (h, b) = brief_with(2, Some(json!({"day_number": day_number, "high_cases": evidence(json!({}), 2, None)})));
        assert!(
            pages(&day_with(h, b))
                .1
                .contains("Yesterday's high cases may still wait: nothing here records that someone has looked.")
        );
        // Not served: as before.
        let (h, b) = brief_with(2, None);
        let needs = day_with(h, b).needs();
        assert!(needs.items.iter().any(|n| n.code == "high_cases"
            && n.why == "Counted yesterday. It may still wait: nothing here records that someone has looked."));
    }

    /// Z12: evidence the manager could not read (`look: null, looks: 0, unreadable: 1`, as it
    /// serves it) is its own state: never "a look is recorded".
    #[test]
    fn unreadable_evidence_of_yesterday_s_row_is_said_as_unread_never_as_a_look_recorded() {
        let (_, brief) = walk_day(false, true);
        let day_number = brief["day_number"].as_u64().unwrap();
        let served = json!({"day_number": day_number, "high_cases": {"mark": "b0123", "look": null, "looks": 0, "unreadable": 1}});
        let (h, b) = brief_with(2, Some(served));
        let d = day_with(h, b);
        let needs = d.needs();
        let row = needs.items.iter().find(|n| n.code == "high_cases").expect("the row waits");
        assert!(row.why.contains("A record about it could not be read, so it still waits."), "{}", row.why);
        assert!(
            !row.why.contains("has not recorded a look")
                && row.why.contains("whether someone has looked could not be read"),
            "{}",
            row.why
        );
        let page = pages(&d).1;
        assert!(
            page.contains("Yesterday's high cases may still wait: whether someone has looked could not be read."),
            "{page}"
        );
        assert!(!page.contains("a look is recorded"), "{page}");
        // Counts that disagree with no look sent: not read either.
        let served = json!({"day_number": day_number, "high_cases": {"mark": "b0123", "look": null, "looks": 2, "unreadable": 0}});
        let (h, b) = brief_with(2, Some(served));
        let page = pages(&day_with(h, b)).1;
        assert!(
            page.contains("whether someone has looked could not be read.") && !page.contains("a look is recorded"),
            "{page}"
        );
        // A look sent but not readable (an empty object: not whole) and the row's mark missing beside a
        // look: not read either, never "a look is recorded" (thirteenth reading).
        for served in [
            json!({"day_number": day_number, "high_cases": {"mark": "b0123", "look": {}, "looks": 0, "unreadable": 0}}),
            json!({"day_number": day_number, "high_cases": {"mark": "b0123", "look": {}, "looks": 1, "unreadable": 0}}),
        ] {
            let (h, b) = brief_with(2, Some(served.clone()));
            let page = pages(&day_with(h, b)).1;
            assert!(
                page.contains("Yesterday's high cases may still wait: whether someone has looked could not be read."),
                "{served}: {page}"
            );
            assert!(!page.contains("a look is recorded"), "{served}: {page}");
        }
    }

    /// A day's row that only counts its members cannot receive a look (the manager refuses it,
    /// `look_row_not_listed`): the row says why, from the brief itself.
    #[test]
    fn a_day_s_row_that_only_counts_its_members_says_a_look_cannot_be_recorded_for_it_yet() {
        let (_, mut brief) = walk_day(false, true);
        let day_number = brief["day_number"].as_u64().unwrap();
        brief["needs_a_person"]["announcement_mismatches"] = json!({"count": 2, "by_reason": {"other_content": 2}});
        brief["row_looks"] = json!({"day_number": day_number, "announcement_mismatches": evidence(json!({}), 2, None)});
        let (health, _) = walk_day(false, true);
        let needs = day_with(health.clone(), brief.clone()).needs();
        let row = needs.items.iter().find(|n| n.code == "announcement_mismatches").unwrap();
        assert!(
            row.why.contains("This row counts changes it does not list, so a look cannot be recorded for it yet."),
            "{}",
            row.why
        );
        // High cases: partial, or listing fewer than it counts: the same; whole: not.
        for (said, refused) in [
            (json!({"count": 2, "partial": true, "listed": [{"id": "a"}, {"id": "b"}]}), true),
            (json!({"count": 2, "partial": false, "listed": [{"id": "a"}]}), true),
            (json!({"count": 2, "listed": [{"id": "a"}, {"id": "b"}]}), true),
            (json!({"count": 2, "partial": false, "listed": [{"id": "a"}, {"id": "b"}]}), false),
        ] {
            let mut b = brief.clone();
            b["needs_a_person"]["high_cases"] = said.clone();
            b["row_looks"] = json!({"day_number": day_number, "high_cases": evidence(json!({}), 2, None)});
            let needs = day_with(health.clone(), b).needs();
            let row = needs.items.iter().find(|n| n.code == "high_cases").unwrap();
            assert_eq!(
                row.why.contains("This row counts cases it does not list, so a look cannot be recorded for it yet."),
                refused,
                "{said}: {}",
                row.why
            );
        }
        // A manager that serves no row looks: nothing said about recording one.
        let mut b = brief.clone();
        b.as_object_mut().unwrap().remove("row_looks");
        let needs = day_with(health, b).needs();
        assert!(!needs.items.iter().any(|n| n.why.contains("a look cannot be recorded")));
    }

    /// The walking test's leaves for row looks: a positive day on which a would-be group, an
    /// unmatched change and yesterday's high cases were each cleared by the coordinator; every
    /// node of those members and of the evidence beside them removed, nulled, given another type
    /// and (text) an unknown word. Each change takes the sentences of completeness away (the row
    /// waits, and says why), or is on this test's allow-list with its reason.
    #[test]
    fn every_node_of_a_row_look_made_unknown_takes_away_the_sentences_resting_on_it() {
        let complete = ["Nothing wrong", "Nothing waits", "Every source was read"];
        let (mut health, mut brief) = walk_day(false, true);
        let day_number = brief["day_number"].as_u64().unwrap();
        health["agent_cases"]["high_today"] = json!({"count": 3, "groups": [["host-a", "sudo_to_root", 3]], "more": 0, "more_groups": 0, "counted": "whole",
            "group_looks": [evidence(json!({"machine": "host-a", "rule": "sudo_to_root"}), 3, clearing(3))]});
        health["agent_cases"]["announcements"] = json!({"live": 0, "announced": 1, "mismatch": 1, "unresolved": 1, "not_comparable": 0, "removals_completed": 0,
            "unresolved_list": [["host-a", "/etc/app/a.conf", "other_content", 600]],
            "unresolved_looks": [evidence(json!({"machine": "host-a", "path": "/etc/app/a.conf", "record": 501}), 501, clearing(501))]});
        health["agent_cases"]["row_looks"] = json!({"forgotten": 0});
        brief["needs_a_person"]["high_cases"]["count"] = json!(2);
        brief["row_looks"] = json!({"day_number": day_number, "high_cases": evidence(json!({}), 2, clearing(2))});
        let says = |h: &Json, b: &Json| {
            let d = day_with(h.clone(), b.clone());
            let (t, n) = pages(&d);
            complete
                .iter()
                .filter(|m| {
                    let (_, page, text) = MARKS.iter().find(|x| x.0 == **m).unwrap();
                    if *page == 'T' { t.contains(text) } else { n.contains(text) }
                })
                .count()
        };
        assert_eq!(says(&health, &brief), 3, "the positive day with every row cleared");
        // (pattern, change or "*", why it may keep the sentences)
        const ALLOW: [(&str, &str, &str); 15] = [
            (
                "*.look.count",
                "*",
                "the count a look kept is words only (Z4): absent or of another type, \"It covered the row as it was then.\"",
            ),
            (
                "agent_cases.announcements.unresolved_looks[*].record",
                "remove",
                "absent is a row that is not a change: words only, \"It covered this change.\"",
            ),
            (
                "agent_cases.high_today.group_looks[*].look.taken_day",
                "*",
                "the day a look was taken in decides only for a day's row of the brief; a group's look does not rest on it",
            ),
            (
                "agent_cases.announcements.unresolved_looks[*].look.taken_day",
                "*",
                "the day a look was taken in decides only for a day's row of the brief; a change's look does not rest on it",
            ),
            (
                "*.look.reason",
                "*",
                "the coordinator's words judge nothing: absent, null, another type or any text, the row is still looked at (\"No reason was given.\" when not text)",
            ),
            ("agent_cases.row_looks.forgotten", "*", "a count of dropped looks is a sentence, never a gap (V7, R9)"),
            (
                "agent_cases.high_today.groups[*][2]",
                "type",
                "a group's count of another type makes the list malformed: the row waits and the list is incomplete; this allow is never used",
            ),
            ("agent_cases.high_today.more_groups", "remove", "absent while more is 0 leaves no group unlisted"),
            (
                "agent_cases.announcements.unresolved_list[*][2]",
                "*",
                "the reason code of a change only chooses its words",
            ),
            (
                "agent_cases.announcements.unresolved_list[*][3]",
                "null",
                "seconds since the change may be null: shown as not known",
            ),
            ("agent_cases.announcements.live", "*", "the number of announcements open judges nothing here"),
            ("agent_cases.announcements.announced", "*", "the number of changes that matched judges nothing here"),
            (
                "agent_cases.announcements.mismatch",
                "*",
                "the older manager's total, read only when `unresolved` is not",
            ),
            (
                "agent_cases.announcements.not_comparable",
                "*",
                "not a count: no sentence about changes that could not be compared",
            ),
            ("agent_cases.announcements.removals_completed", "*", "not a count: no sentence about completed removals"),
        ];
        let mut failures = Vec::new();
        let mut tried = 0;
        let mut walk = |root: &Json, prefix: &str, in_brief: bool| {
            let mut all = Vec::new();
            nodes(root, String::new(), &mut all);
            for (path, _) in all.iter().filter(|(p, _)| {
                if in_brief {
                    p.starts_with("row_looks") || p.starts_with("needs_a_person.high_cases")
                } else {
                    p.starts_with("agent_cases.high_today")
                        || p.starts_with("agent_cases.announcements")
                        || p.starts_with("agent_cases.row_looks")
                }
            }) {
                for change in ["remove", "null", "type", "word"] {
                    let Some(changed_root) = changed(root, path, change) else { continue };
                    tried += 1;
                    let (h, b) = if in_brief { (health.clone(), changed_root) } else { (changed_root, brief.clone()) };
                    let full = format!("{prefix}{path}");
                    let pat = pattern(&full);
                    let allowed = ALLOW.iter().any(|(p, c, _)| {
                        (*c == "*" || *c == change) && (*p == pat || (p.starts_with("*.") && pat.ends_with(&p[1..])))
                    });
                    if says(&h, &b) > 0 && !allowed {
                        failures.push(format!("{full} {change}: a sentence of completeness stays"));
                    }
                }
            }
        };
        walk(&health, "", false);
        walk(&brief, "brief.", true);
        // The record's shortening cutting the evidence away.
        let mut h = health.clone();
        h["agent_cases"]["high_today"].as_object_mut().unwrap().remove("group_looks");
        h["agent_cases"]["announcements"].as_object_mut().unwrap().remove("unresolved_looks");
        h["health_shortened"] = json!({"row_looks_cut": true});
        assert_eq!(says(&h, &brief), 0, "cut away");
        assert!(pages(&day_with(h, brief.clone())).1.contains("The looks about rows that are not cases were left out of the health record to keep it small; those rows still wait."));
        assert!(tried > 120, "{tried}");
        assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
    }

    #[test]
    fn partly_failing_alone_is_needs_a_look_not_a_problem() {
        let d = day(record(vec![
            sensor(1, 20, json!({"failing_count": 1, "failing_sources": [["journal", "unreadable"]]})),
            sensor(2, 20, json!({})),
        ]));
        let lines = d.lines(&d.needs());
        let alive = line(&lines, "alive");
        assert_eq!(
            (alive.tone, alive.word.as_str(), alive.figure.value.as_str()),
            (Tone::Warn, "Needs a look", "2 of 2")
        );
        assert_eq!(alive.sentence, "1 sensor partly failing.");
        // A known failing source beside it: never "Nothing wrong" (C).
        assert_eq!(
            (line(&lines, "wrong").word.as_str(), line(&lines, "wrong").sentence.as_str()),
            ("Needs a look", "1 sensor source failing.")
        );
    }

    #[test]
    fn fleet_inputs_summarizes_multi_host_netsensors_and_offline_ip_intel() {
        let health = json!({
            "generated_at": NOW - 5.0,
            "feeds": {
                "flow": {"state": "following", "last_error": null, "stale_after_seconds": 300, "stale": false},
                "netsensor": {"state": "following", "last_error": null, "stale_after_seconds": 300, "stale": false},
                "netsensor:019": {"state": "following", "last_error": null, "stale_after_seconds": 300, "stale": false},
                "unifi": {"state": "following", "last_error": null, "stale_after_seconds": 300, "stale": false}
            },
            "freshness": {
                "inputs": {
                    "flow": "fresh",
                    "netsensor": "fresh",
                    "netsensor:019": "fresh",
                    "unifi": "fresh"
                }
            },
            "intel": {
                "feeds": {
                    "ip-list": {"state": "fresh", "entries": 42},
                    "ip-list-2": {"state": "fresh", "entries": 18}
                },
                "refused": {},
                "ip_matches_total": 3,
                "authority": "none"
            }
        });
        let ov = Overview::from_health(&health, NOW);
        let fleet = fleet_inputs(&LiveReading::Available(ov), None);
        let ns = fleet.rows.iter().find(|r| r.title == "Netsensors").expect("multi netsensor row");
        assert_eq!((ns.tone, ns.word.as_str()), (Tone::Ok, "2 reading"));
        let feeds_row = fleet.rows.iter().find(|r| r.title == "Feeds").expect("feeds row");
        assert_eq!((feeds_row.tone, feeds_row.word.as_str()), (Tone::Ok, "1 reading"));
        let intel = fleet.rows.iter().find(|r| r.title == "Offline threat intel").expect("intel row");
        assert_eq!((intel.tone, intel.word.as_str()), (Tone::Ok, "2 IP lists"));
        assert!(intel.context.contains("3 cumulative bidirectional matches since start"));

        // A blind secondary netsensor and a stale/expired IP list MUST both warn/alert!
        let mut degraded = health.clone();
        degraded["feeds"]["netsensor:019"]["sensor_status"] = json!({"state": "blind", "age_seconds": 15});
        degraded["intel"]["feeds"]["ip-list-2"]["state"] = json!("expired");
        let ov2 = Overview::from_health(&degraded, NOW);
        let fleet2 = fleet_inputs(&LiveReading::Available(ov2), None);
        let ns2 = fleet2.rows.iter().find(|r| r.title == "Netsensors").expect("degraded netsensor row");
        assert_eq!(ns2.tone, Tone::Bad);
        assert!(ns2.context.contains("netsensor:019 (blind)"), "{}", ns2.context);
        let intel2 = fleet2.rows.iter().find(|r| r.title == "Offline threat intel").expect("degraded intel row");
        assert_eq!(intel2.tone, Tone::Warn);
        assert!(intel2.word.contains("expired"), "{}", intel2.word);
    }
}
