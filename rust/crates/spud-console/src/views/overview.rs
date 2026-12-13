//! The Overview's first screen, and the chart cards other pages share: the hero that says in one
//! heading how things are, the row of four figures under it, the week of the models' verdicts,
//! and the day's connections.
//!
//! Nothing here judges anything. The hero's heading is made from the tones of the lines Today
//! already draws under it, so the two can never disagree; a figure the manager does not count is
//! drawn as "not known", never as nothing.

use maud::{Markup, html};

use super::charts::{self, FleetMarks, Icon};
use super::needs_you::{NeedList, NeedsCount};
use super::today::Line;
use super::blackbox::Listed;
use super::{Hero, badge, safe_text};
use crate::live::{DashFigures, Freshness, LiveReading, Overview};
use crate::logic::{Tone, format_age};

/// The hero of the Overview, from Today's own lines: the answer to "is anything wrong" first,
/// then whether something waits. `chips` are the calm notes drawn under it (away, maintenance).
pub fn hero(lines: &[Line], marks: Option<FleetMarks>, chips: Vec<String>) -> Hero {
    let of = |key: &str| lines.iter().find(|l| l.key == key);
    let (wrong, needs) = (of("wrong"), of("needs"));
    let (tone, word, headline) = match (wrong.map(|l| l.tone), needs.map(|l| l.tone)) {
        (Some(Tone::Bad | Tone::Critical), _) => (Tone::Bad, "Problem", "Something is wrong"),
        (Some(Tone::Warn), _) => (Tone::Warn, "Needs a look", "Something is worth a look"),
        (None | Some(Tone::Unknown), _) => (Tone::Unknown, "Can't tell", "Can't tell how things are"),
        (_, Some(Tone::Warn | Tone::Bad | Tone::Critical)) => (Tone::Warn, "Needs you", "Quiet, with something waiting for you"),
        (_, None | Some(Tone::Unknown)) => (Tone::Unknown, "Can't tell", "Quiet, as far as can be read"),
        // Wave 36A: the pill says "All quiet"; the headline does not say it twice.
        _ => (Tone::Ok, "All quiet", "Nothing needs you right now"),
    };
    // Today's own sentence, so the hero says nothing the line under it does not.
    let lede = wrong.map_or_else(|| "The manager's record could not be read.".to_owned(), |l| l.sentence.clone());
    Hero { tone, word: word.to_owned(), headline: headline.to_owned(), lede, marks, chips }
}

/// What the four figures are drawn from.
#[derive(Clone, Debug)]
pub struct Figures<'a> {
    /// How many sensors are in each state; `None` when that cannot be read.
    pub marks: Option<FleetMarks>,
    /// The manager's counts for the charts.
    pub dash: &'a LiveReading<DashFigures>,
    /// AI calls started in the last hour.
    pub ai_used: Option<u64>,
    /// The most an hour.
    pub ai_budget: Option<u64>,
    /// Where the sensors are listed on this console.
    pub sensors_href: &'a str,
    /// Where the connections are on this console.
    pub traffic_href: &'a str,
    /// Where the models are on this console.
    pub models_href: &'a str,
}

fn dash(reading: &LiveReading<DashFigures>) -> Option<&DashFigures> {
    match reading {
        LiveReading::Available(d) => Some(d),
        _ => None,
    }
}

/// Which kind of figure a tile is: one of the four figures under the answer, or one of the three
/// of recent activity lower down the Overview (Wave 30E). The same renderer draws both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TileKind {
    /// `a.card.kpi`.
    Kpi,
    /// `a.card.activity-link`.
    Activity,
}

impl TileKind {
    const fn class(self) -> &'static str {
        match self {
            TileKind::Kpi => "card kpi",
            TileKind::Activity => "card activity-link",
        }
    }
}

/// One figure as a link: its label, the value (or "?" when it was not counted) with what it
/// counts, an optional short second line, and its drawing.
fn tile(kind: TileKind, href: &str, label: &str, figure: Option<String>, words: &str, note: Option<&str>, viz: Markup) -> Markup {
    html! {
        a class=(kind.class()) href=(href) {
            span.lab { (label) span.go { (charts::icon(Icon::Go)) } }
            span.fig {
                @match figure {
                    Some(f) => b { (f) },
                    None => b.not-known { "?" },
                }
                " " (words)
            }
            @if let Some(n) = note { span.kpi-note { (n) } }
            span.viz { (viz) }
        }
    }
}

/// The sensors' figure, as the original strip of four draws it.
fn sensors_tile(f: &Figures<'_>, kind: TileKind) -> Markup {
    let sensors_words = match &f.marks {
        Some(m) => format!("of {} reporting", m.total()),
        None => "sensors: not known".to_owned(),
    };
    tile(kind, f.sensors_href, "Sensors", f.marks.map(|m| m.ok.to_string()), &sensors_words, None, charts::sensor_strip(f.marks.as_ref()))
}

/// The sensors' figure on the Overview (Wave 30E): the same strip, and words that never make a
/// fleet nobody could judge look like none reporting. Counted in part, the count is "confirmed"
/// and the sensors that cannot be told are counted beside it.
fn home_sensors_tile(f: &Figures<'_>) -> Markup {
    let (figure, words, note) = match f.marks {
        None => (None, "Reporting not known".to_owned(), None),
        Some(m) if m.total() == 0 => (Some("0".to_owned()), "sensors listed".to_owned(), Some("No sensors listed".to_owned())),
        Some(m) if m.ok == 0 && m.unknown == m.total() => (None, "Reporting not known".to_owned(), Some(format!("{} listed, none could be judged", m.total()))),
        Some(m) if m.unknown > 0 => (Some(m.ok.to_string()), format!("of {} confirmed reporting", m.total()), Some(format!("{} can't tell", m.unknown))),
        Some(m) => (Some(m.ok.to_string()), format!("of {} reporting", m.total()), None),
    };
    tile(TileKind::Kpi, f.sensors_href, "Sensors", figure, &words, note.as_deref(), charts::sensor_strip(f.marks.as_ref()))
}

fn sum(v: &[u64]) -> u64 {
    v.iter().fold(0u64, |a, b| a.saturating_add(*b))
}

/// Alerts over the last 24 hours, by two-hour period.
fn alerts_tile(f: &Figures<'_>, kind: TileKind) -> Markup {
    let alerts = dash(f.dash).and_then(|d| d.alerts_by_period.as_deref());
    tile(kind, "/case-list", "Alerts", alerts.map(|v| charts::short_count(sum(v))), if alerts.is_some() { "in 24 hours" } else { "in 24 hours: not known" }, None,
        charts::sparkline(alerts, &alerts.map_or_else(|| "Alerts over the last 24 hours are not known".to_owned(), |v| format!("{} alerts over the last 24 hours, {} in the newest two", sum(v), v.last().copied().unwrap_or(0)))))
}

/// Connections over the last 24 hours, by hour.
fn connections_tile(f: &Figures<'_>, kind: TileKind) -> Markup {
    let hours = dash(f.dash).and_then(|d| d.connections_by_hour.as_deref());
    tile(kind, f.traffic_href, "Connections", hours.map(|v| charts::short_count(sum(v))), if hours.is_some() { "in 24 hours" } else { "in 24 hours: not known" }, None,
        charts::mini_histogram(hours, &hours.map_or_else(|| "Connections over the last 24 hours are not known".to_owned(), |v| format!("{} connections over the last 24 hours", charts::grouped(sum(v))))))
}

/// AI calls started in the last hour, against the hourly limit. Among recent activity, a limit
/// that is not reported is drawn as unknown, never as a limit of zero.
fn ai_tile(f: &Figures<'_>, kind: TileKind) -> Markup {
    let ai_label = match (f.ai_used, f.ai_budget) {
        (Some(u), Some(b)) => format!("{u} of {b} AI calls used this hour"),
        (Some(u), None) => format!("{u} AI calls this hour; the hourly limit is not known"),
        (None, Some(b)) => format!("AI calls this hour are not known; the limit is {b} an hour"),
        (None, None) => "AI calls this hour are not known".to_owned(),
    };
    let legacy_label = match (f.ai_used, f.ai_budget) {
        (Some(u), Some(b)) => format!("{u} of {b} AI calls used this hour"),
        _ => "AI calls this hour are not known".to_owned(),
    };
    let viz = match kind {
        TileKind::Kpi => charts::budget_pips(f.ai_used, f.ai_budget.unwrap_or(0), &legacy_label),
        TileKind::Activity => charts::budget_pips_known(f.ai_used, f.ai_budget, &ai_label),
    };
    tile(kind, f.models_href, "AI calls", f.ai_used.map(|u| u.to_string()), &f.ai_budget.map_or_else(|| "this hour".to_owned(), |b| format!("of {b} this hour")), None, viz)
}

/// What is said of the AI calls of the last hour when the health record is not current.
const AI_STALE: &str = "The manager's health record is not current, so its AI call counts are not shown as the last hour's.";

/// The AI calls' figure among the Overview's recent activity (Wave 30E round 1): on a health record
/// that is not current, "Can't tell" with why, and no count; else [`ai_tile`].
fn home_ai_tile(f: &Figures<'_>, stale: bool) -> Markup {
    if !stale {
        return ai_tile(f, TileKind::Activity);
    }
    tile(TileKind::Activity, f.models_href, "AI calls", None, "Can't tell", Some("Health record not current"), charts::budget_pips_known(None, None, AI_STALE))
}

/// The four figures: sensors, alerts, connections, AI calls. Each is a link to its page.
pub fn kpis(f: &Figures<'_>) -> Markup {
    html! {
        div.grid.kpis {
            (sensors_tile(f, TileKind::Kpi))
            (alerts_tile(f, TileKind::Kpi))
            (connections_tile(f, TileKind::Kpi))
            (ai_tile(f, TileKind::Kpi))
        }
    }
}

// ------------------------------------------------------------------- the Overview (Wave 30E)

/// How current the record under the Overview is, said in the row under the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordSignal {
    /// A live record that is current: its age in words.
    Current(String),
    /// Read, but too old or without a usable time: why, in words.
    NotCurrent(String),
    /// Not read (busy, out of time, unavailable): why, in words.
    NotRead(String),
    /// The offline console: what it reads is a snapshot, never a current record.
    Snapshot,
}

/// Today's review counts, each only from a current record whose part is read and of a known
/// state (the gates of [`super::today_live::LiveDay`]'s fifth and third lines). A count of model
/// answers and a count of the trial's decisions can be about the same cases: they are never added.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReviewToday {
    /// Usable model answers since 00:00 UTC.
    pub answers: Option<u64>,
    /// Model calls that failed since 00:00 UTC.
    pub failed: Option<u64>,
    /// Why the answers are not a count: "review is off" or "not known".
    pub answers_state: &'static str,
    /// The closing trial's decisions since 00:00 UTC (none closed for real).
    pub decided: Option<u64>,
    /// Why the decisions are not a count: "off", "no closing step" or "not known".
    pub decided_state: &'static str,
}

/// The newest backup, from a current record only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupView {
    /// The current record reports its backup.
    pub known: bool,
    /// A backup is running now.
    pub running: Option<bool>,
    /// Seconds since the last backup finished.
    pub finished_ago: Option<u64>,
}

/// One row of the fleet panel: an input or a line, its status in words and what it rests on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputRow {
    /// What it is.
    pub title: &'static str,
    /// Its tone.
    pub tone: Tone,
    /// Its status word.
    pub word: String,
    /// One short sentence of context.
    pub context: String,
}

/// The fleet panel's rows, and the one sentence that says when their source could not be read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FleetInputs {
    /// Why the rows below cannot be told, said once.
    pub limitation: Option<String>,
    /// The rows: flow and the network sensor, the extra feeds, and lines 1 to 3.
    pub rows: Vec<InputRow>,
}

/// The backup and the listed black boxes (recording, stopped, unknown) of a record, only when it
/// is current: an old record's figures are not shown as now.
pub fn recovery_facts(health: &LiveReading<Overview>) -> (BackupView, Option<Listed>) {
    let LiveReading::Available(o) = health else { return (BackupView::default(), None) };
    if !matches!(o.freshness, Freshness::Fresh { .. }) {
        return (BackupView::default(), None);
    }
    let backup = o.notes.backup.as_ref().map_or_else(BackupView::default, |b| BackupView { known: true, running: b.running, finished_ago: b.finished_seconds_ago });
    (backup, super::blackbox::listed_recording(&o.blackbox))
}

/// What the Overview is drawn from: the four figures' readings, Today's parts and the panels
/// around them, each already read once for this page.
#[derive(Clone, Debug)]
pub struct Home<'a> {
    /// The figures the original strip was drawn from.
    pub figures: &'a Figures<'a>,
    /// What waits, as Needs you counts it.
    pub needs: &'a NeedList,
    /// The live console.
    pub live: bool,
    /// How current the record is.
    pub record: RecordSignal,
    /// Sensor cases, trial or live, from a current record.
    pub cases_mode: Option<&'static str>,
    /// Alert notifications, trial or live, from a current record.
    pub alerts_mode: Option<&'static str>,
    /// Today's review counts.
    pub review: ReviewToday,
    /// The newest backup.
    pub backup: BackupView,
    /// Listed black boxes: recording, stopped, and those whose state is not known.
    pub listed: Option<Listed>,
    /// The health record was read but is not current (Wave 30E round 1): the AI calls of "the
    /// last hour" are not drawn from it.
    pub stale: bool,
    /// The fleet panel's source and its time.
    pub fleet_scope: String,
    /// The fleet panel's rows.
    pub fleet: FleetInputs,
    /// Today's first part: the five lines and what comes straight after them.
    pub today_primary: Markup,
    /// Today's detail.
    pub today_details: Markup,
    /// The black boxes' coverage card, or nothing.
    pub coverage: Markup,
    /// The first-run setup card, or nothing.
    pub setup: Markup,
    /// The readiness checklist.
    pub checklist: Markup,
    /// How many more seconds the manager's record stays current, when it is current now; `None`
    /// otherwise. Only a reading this fresh moves on the command deck (Wave 31).
    pub fresh_for: Option<u64>,
    /// How many of the five setup steps are complete.
    pub setup_done: usize,
}

/// The split of what waits by how urgent it is (by each row's rank), only for a list read whole
/// whose weights add up to its count.
fn attention_pair(needs: &NeedList) -> Option<(u64, u64)> {
    let NeedsCount::Known(total) = needs.count() else { return None };
    let (mut urgent, mut other) = (0u64, 0u64);
    for n in needs.items.iter().filter(|n| n.weight > 0) {
        match n.rank.tone() {
            Tone::Bad | Tone::Critical => urgent = urgent.checked_add(n.weight)?,
            _ => other = other.checked_add(n.weight)?,
        }
    }
    (urgent.checked_add(other)? == total).then_some((urgent, other))
}

fn attention_tile(needs: &NeedList) -> Markup {
    let count = needs.count();
    let (figure, words) = match count {
        NeedsCount::Known(n) => (Some(n.to_string()), "waiting now"),
        NeedsCount::AtLeast(n) if n > 0 => (Some(format!("At least {n}")), "waiting now"),
        _ => (None, "\u{b7} count unknown"),
    };
    let mut notes = Vec::new();
    if needs.may_wait() > 0 {
        notes.push("May still wait");
    }
    if !needs.complete() {
        notes.push("List may be short");
    }
    let note = (!notes.is_empty()).then(|| notes.join(" \u{b7} "));
    let pair = attention_pair(needs);
    let words_of_pair = match pair {
        Some((0, 0)) => "0 waiting".to_owned(),
        Some((u, o)) => format!("{u} urgent \u{b7} {o} other waiting"),
        None => "Breakdown not known: the list was not read whole".to_owned(),
    };
    tile(TileKind::Kpi, "/needs-you", "Needs attention", figure, words, note.as_deref(), charts::pair_bar(pair, "f-bad", "f-warn", &words_of_pair))
}

fn review_pair(r: &ReviewToday) -> Option<(u64, u64)> {
    Some((r.answers?, r.failed?))
}

fn review_pair_words(r: &ReviewToday) -> String {
    match review_pair(r) {
        Some((a, f)) => format!("{a} usable answers, {f} failed calls today, UTC"),
        None => "Breakdown not known: today's answers and failed calls are not both counted".to_owned(),
    }
}

fn decided_words(r: &ReviewToday) -> String {
    match r.decided {
        Some(d) => format!("{d} trial decisions \u{b7} UTC, none closed for real"),
        None => format!("Trial decisions: {}", r.decided_state),
    }
}

fn decisions_tile(r: &ReviewToday) -> Markup {
    let words = match r.answers {
        Some(_) => "AI answers since 00:00 UTC".to_owned(),
        None => format!("AI answers: {}", r.answers_state),
    };
    tile(TileKind::Kpi, "#review-snapshot", "Cases & AI today", r.answers.map(|a| a.to_string()), &words, Some(&decided_words(r)),
        charts::pair_bar(review_pair(r), "bar", "f-unk", &review_pair_words(r)))
}

fn recovery_tile(b: &BackupView, listed: Option<Listed>) -> Markup {
    let age = |s: u64| format_age(Some(s as f64));
    let (figure, words) = match (b.running, b.finished_ago) {
        (Some(true), Some(s)) => (Some("Running".to_owned()), format!("last finish {}", age(s))),
        (Some(true), None) => (Some("Running".to_owned()), "last finish unknown".to_owned()),
        (_, Some(s)) => (Some(age(s)), "last backup".to_owned()),
        (_, None) => (None, "\u{b7} last finish unknown".to_owned()),
    };
    let listed = listed.filter(|l| l.total() > 0);
    // A box whose state is not reported, or not known here, is never counted as not recording.
    let note = listed.map(|l| match l.unknown {
        0 => format!("{} of {} listed recording", l.recording, l.total()),
        u => format!("{} of {} listed recording \u{b7} {u} state unknown", l.recording, l.total()),
    });
    let bar_words = match listed {
        Some(l) if l.unknown > 0 => format!("{} of {} listed black boxes recording, {} not, {} state unknown", l.recording, l.total(), l.stopped, l.unknown),
        Some(l) => format!("{} of {} listed black boxes recording, {} not", l.recording, l.total(), l.stopped),
        None => "Black-box recording not known".to_owned(),
    };
    let parts = listed.map(|l| [("bar", l.recording), ("f-warn", l.stopped), ("f-unk", l.unknown)]);
    tile(TileKind::Kpi, "#recovery-snapshot", "Backups & black boxes", figure, &words, note.as_deref(), charts::parts_bar(parts.as_ref().map(|p| &p[..]), &bar_words))
}

/// The same numbers as the activity drawings, without hovering: every bin, oldest first.
fn activity_figures(h: &Home<'_>) -> Markup {
    let d = dash(h.figures.dash);
    let alerts = d.and_then(|d| d.alerts_by_period.as_deref());
    let hours = d.and_then(|d| d.connections_by_hour.as_deref());
    let day = d.and_then(|d| d.connections_day.as_deref());
    let queue = attention_pair(h.needs);
    html! {
        details.fold.activity-figures {
            summary { "Activity figures" }
            div.fold-body {
                h3 { "Alerts, by two-hour period, oldest first" }
                @match alerts {
                    Some(v) => {
                        p.small { (sum(v)) " in all; the newest period last." }
                        ol.bins { @for (i, n) in v.iter().enumerate() { li { "Period " (i + 1) " of " (v.len()) " (two hours): " (n) } } }
                    },
                    None => p.small { "Not known: this manager does not count alerts by period." },
                }
                h3 { "Connections, by hour, oldest first" }
                @match hours {
                    Some(v) => {
                        p.small { (charts::grouped(sum(v))) " in all" @if let Some(day) = day { ", " (safe_text(day, 16)) " UTC" } "; the newest hour last." }
                        ol.bins { @for (i, n) in v.iter().enumerate() { li { "Hour " (i + 1) " of " (v.len()) ": " (charts::grouped(*n)) } } }
                    },
                    None => p.small { "Not known: this manager does not count connections by the hour." },
                }
                h3 { "AI calls and answers" }
                @if h.stale { p.small { (badge(Tone::Unknown, "Can't tell")) " " (AI_STALE) } }
                @else {
                    p.small {
                        @match h.figures.ai_used { Some(u) => { (u) " AI calls started in the last hour" }, None => "AI calls in the last hour: not known" }
                        "; "
                        @match h.figures.ai_budget { Some(b) => { "the limit is " (b) " an hour" }, None => "the hourly limit is not known" }
                        "."
                    }
                }
                p.small { (review_pair_words(&h.review)) "." }
                @if let Some((u, o)) = queue { p.small { "Waiting now: " (u) " urgent, " (o) " other." } }
            }
        }
    }
}

/// The fleet and its inputs and lines: the ten marks, the four counts, then one row each.
fn fleet_panel(h: &Home<'_>, sensors_href: &str, sensors_label: &str) -> Markup {
    let marks = h.figures.marks;
    html! {
        section.card.fleet-panel aria-labelledby="fleet-h" {
            div.ch { h2 id="fleet-h" { "Fleet and sensor health" } a href=(sensors_href) { (sensors_label) } }
            p.small { (h.fleet_scope) }
            (charts::sensor_strip(marks.as_ref()))
            @match marks {
                Some(m) if m.total() > 0 => {
                    dl.fleet-key {
                        div { dt { "Reporting" } dd.num { (m.ok) } }
                        div { dt { "Worth a look" } dd.num { (m.look) } }
                        div { dt { "Problem" } dd.num { (m.bad) } }
                        div { dt { "Can't tell" } dd.num { (m.unknown) } }
                    }
                    p.small { "Of " (m.total()) " sensors counted. The ten marks above summarise their states, not ten machines." }
                },
                Some(_) => p.small { "No sensors listed." },
                None => p.small { "Reporting not known: no sensor reading could be judged here." },
            }
            @if let Some(why) = &h.fleet.limitation { p.small { (super::line_mark(Tone::Unknown)) (why) } }
            dl.input-rows {
                @for row in &h.fleet.rows {
                    div {
                        dt { (row.title) }
                        dd { (badge(row.tone, &row.word)) " " span.small { (row.context) } }
                    }
                }
            }
            p.fleet-links {
                @if h.live { a href="/source" { "Sensors and inputs" } }
                a href="/model" { "Model evidence" }
            }
        }
    }
}

/// "Cases and AI today": the day's two counts, each with its scope.
fn review_today(r: &ReviewToday) -> Markup {
    html! {
        section.card.review-today aria-labelledby="review-today-h" {
            h2 id="review-today-h" { "Cases and AI today" }
            dl.input-rows {
                div {
                    dt { "AI answers since 00:00 UTC" }
                    dd {
                        @match (r.answers, r.failed) {
                            (Some(a), Some(f)) => { (a) " usable, " (f) " failed calls" },
                            (Some(a), None) => { (a) " usable; failed calls not counted" },
                            _ => { (badge(Tone::Unknown, "Can't tell")) " " span.small { "AI answers: " (r.answers_state) "." } },
                        }
                    }
                }
                div {
                    dt { "Trial decisions since 00:00 UTC" }
                    dd {
                        @match r.decided {
                            Some(d) => { (d) " decided, none closed for real" },
                            None => { (badge(if r.decided_state == "not known" { Tone::Unknown } else { Tone::Info }, &capital(r.decided_state))) },
                        }
                    }
                }
            }
            p.small { "A decision and a model answer can be about the same case, so the two are never added. A returned answer is not proof that it was right." }
            p.review-links {
                a href="/case-list" { "Cases" }
                a href="/model" { "Model evidence" }
            }
        }
    }
}

fn capital(text: &str) -> String {
    let mut c = text.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().collect::<String>() + c.as_str())
}

/// The backups, from a current record, and the listed black boxes' recording.
fn backup_snapshot(b: &BackupView, listed: Option<Listed>, coverage: bool) -> Markup {
    html! {
        section.card.backup-snapshot aria-labelledby="backup-h" {
            div.ch { h2 id="backup-h" { "Backups" } a href="/backups" { "Backup details" } }
            p.small { @if b.known { "From the manager's current health record." } @else { "No current backup reading: nothing here is shown as now." } }
            dl.input-rows {
                div {
                    dt { "Last backup finished" }
                    dd { @match b.finished_ago { Some(s) => (format_age(Some(s as f64))), None => (badge(Tone::Unknown, "Not known")) } }
                }
                div {
                    dt { "Running now" }
                    dd { @match b.running { Some(true) => "Yes", Some(false) => "No", None => (badge(Tone::Unknown, "Not known")) } }
                }
                @if let Some(l) = listed.filter(|l| l.total() > 0) {
                    div { dt { "Black boxes recording" } dd { (l.recording) " of " (l.total()) " listed" @if l.unknown > 0 { "; " (l.unknown) " state unknown" } } }
                }
            }
            @if !coverage { p.small { "Black-box coverage not reported." } }
            p.small { "A restore is the way to check that a backup works." }
        }
    }
}

/// The Overview's body under the answer (Wave 30E): a row of what the answer rests on and three
/// shortcuts; four figures; Today with recent activity and the fleet beside the models' verdicts,
/// the backups and setup; then the readiness checklist and the manager's detail. Every part is
/// read once by the caller and drawn once here.
pub fn home(h: &Home<'_>) -> Markup {
    let f = h.figures;
    let (sensors_href, sensors_label) = (f.sensors_href, if f.sensors_href == "/machines" { "Machines" } else { "Sensors" });
    let (current, signal_text) = match &h.record {
        RecordSignal::Current(age) => (true, format!("Record \u{b7} {age}")),
        RecordSignal::NotCurrent(why) => (false, format!("Not current \u{b7} {why}")),
        RecordSignal::NotRead(why) => (false, format!("Record not read \u{b7} {why}")),
        RecordSignal::Snapshot => (false, "Snapshot".to_owned()),
    };
    let modes = (h.cases_mode.is_some() || h.alerts_mode.is_some()).then(|| (h.cases_mode.unwrap_or("Unknown"), h.alerts_mode.unwrap_or("Unknown")));
    let queue = attention_pair(h.needs).filter(|(u, o)| u.saturating_add(*o) > 0);
    let coverage = !h.coverage.0.is_empty();
    html! {
        div.dash.ops-home {
            div.site-tools {
                div.site-state {
                    span.record-signal.is-current[current] {
                        span.record-dot aria-hidden="true" {}
                        (signal_text)
                    }
                    @if let Some((cases, alerts)) = modes {
                        span.chip { "Cases \u{b7} " (cases) }
                        span.chip { "Alerts \u{b7} " (alerts) }
                    }
                }
                ul.site-actions aria-label="Overview shortcuts" {
                    li { a href="/needs-you" { "Needs you" } }
                    li { a href=(sensors_href) { (sensors_label) } }
                    li { a href=(super::setup::SETUP_PATH) { "Setup guide" } }
                }
            }
            div.grid.kpis {
                (home_sensors_tile(f))
                (attention_tile(h.needs))
                (decisions_tile(&h.review))
                (recovery_tile(&h.backup, h.listed))
            }
            (command_deck(h))
            div.ops-body {
                div.today-col {
                    (h.today_primary)
                    @if let Some((u, o)) = queue { p.small.queue-key { "Waiting now: " (u) " urgent \u{b7} " (o) " other." } }
                    section.activity-panel aria-labelledby="activity-h" {
                        h2 id="activity-h" { "Recent activity" }
                        div.activity-grid {
                            (alerts_tile(f, TileKind::Activity))
                            (connections_tile(f, TileKind::Activity))
                            (home_ai_tile(f, h.stale))
                        }
                        (activity_figures(h))
                    }
                    (fleet_panel(h, sensors_href, sensors_label))
                }
                aside.ops-side aria-label="AI review, recovery and setup" {
                    div.review-panel id="review-snapshot" tabindex="-1" {
                        (verdict_body(f.dash, true))
                        (review_today(&h.review))
                    }
                    div.recovery-panel id="recovery-snapshot" tabindex="-1" {
                        (backup_snapshot(&h.backup, h.listed, coverage))
                        (h.coverage)
                    }
                    (h.setup)
                }
            }
            div.ops-lower {
                (h.checklist)
                div.ops-detail { (h.today_details) }
            }
        }
    }
}

// ------------------------------------------------------------- the command deck (Wave 31)

/// The deck's motion bound: the record's remaining freshness, only for a current record.
fn deck_fresh(h: &Home<'_>) -> Option<&'static str> {
    if h.stale || !matches!(h.record, RecordSignal::Current(_)) {
        return None;
    }
    charts::fresh_class(h.fresh_for)
}

/// What waits, in words: "3 cases waiting", "At least 2 cases waiting" or the count unknown.
fn waiting_words(needs: &NeedList) -> (Option<String>, &'static str) {
    match needs.count() {
        NeedsCount::Known(1) => (Some("1".to_owned()), "case waiting for you"),
        NeedsCount::Known(n) => (Some(n.to_string()), "cases waiting for you"),
        NeedsCount::AtLeast(n) if n > 0 => (Some(format!("At least {n}")), "cases waiting for you"),
        NeedsCount::AtLeast(_) | NeedsCount::NotCounted => (None, "How many cases wait is not known"),
    }
}

/// One station of the pipeline: its name, its figure in words and its scope, and whether it is
/// a fresh reading that may move.
fn station(name: &str, figure: Option<String>, words: &str, scope: &str, fresh: Option<&'static str>, last: bool) -> Markup {
    let moving = fresh.filter(|_| figure.is_some());
    // Wave 32: each station is a 48 px tinted tile with its drawn icon, as in the approved study.
    let icon = match name {
        "Sensors" => Icon::Sensor,
        "Alerts" => Icon::Alerts,
        "AI review" => Icon::Ai,
        _ => Icon::Inbox,
    };
    html! {
        li class={ "station" @if last { " station-last" } @if let Some(c) = moving { " is-live " (c) } } {
            span.station-port aria-hidden="true" { (charts::icon(icon)) span.beacon {} }
            b.station-name { (name) }
            span.station-figure { @match &figure { Some(f) => { strong.num { (f) } " " (words) }, None => { span.not-known { "Not known" } } } }
            span.station-scope { (scope) }
        }
    }
}

/// Band one: what waits for you, and the way a reading travels to you, beside what is not ready.
fn band_command(h: &Home<'_>, fresh: Option<&'static str>) -> Markup {
    let f = h.figures;
    let (count, words) = waiting_words(h.needs);
    let alerts = dash(f.dash).and_then(|d| d.alerts_by_period.as_deref());
    let sensors = f.marks.filter(|m| m.total() > 0);
    let pair = attention_pair(h.needs);
    html! {
        div.deck-band.band-command {
            div.card.command-plate role="group" aria-label="What waits for you" {
                p.plate-kicker { "Needs you" }
                p.plate-count {
                    @match &count { Some(n) => { strong.num { (n) } " " (words) }, None => { (badge(Tone::Unknown, "Can't tell")) " " (words) } }
                }
                p.small {
                    @match pair {
                        Some((0, 0)) => "Nothing waits now.",
                        Some((u, o)) => { (u) " urgent \u{b7} " (o) " other." },
                        None => "The split by urgency is not known: the list was not read whole.",
                    }
                    @if h.needs.may_wait() > 0 { " Some may still wait." }
                }
                p.plate-cta { a.button href="/needs-you" { "Review queue" (charts::icon(Icon::Go)) } }
                div.pipeline role="group" aria-label="From the sensors to you, in reading order" {
                    (charts::wave_wire())
                    ol.stations {
                        (station("Sensors", sensors.map(|m| format!("{} of {}", m.ok, m.total())), "reporting", "Health record", fresh, false))
                        // Wave 31 pass 3: the alert counts and the AI answers are read apart from
                        // the health record, with no freshness of their own here, so they never move.
                        (station("Alerts", alerts.map(|v| charts::grouped(sum(v))), "in 24 hours", "Two-hour periods", None, false))
                        (station("AI review", h.review.answers.map(|a| a.to_string()), "usable answers", "Since 00:00 UTC", None, false))
                        (station("Needs you", count.clone(), "waiting", "Now", fresh, true))
                    }
                    p.fine { "Each station counts its own window, so one is never a share of another. Only a station read from the current health record moves, and only while it is current; the line between stations is reading order, not a measured handoff." }
                }
            }
            div.card.attention-rail role="group" aria-label="Attention and readiness" {
                h2 { "Attention & readiness" }
                ul.readings {
                    li.reading {
                        span.reading-name { "Black-box recorders" }
                        @match h.listed.filter(|l| l.total() > 0) {
                            Some(l) if l.stopped > 0 => span.reading-value { (badge(Tone::Warn, &format!("{} stopped", l.stopped))) " of " (l.total()) " listed" },
                            Some(l) if l.unknown > 0 => span.reading-value { (badge(Tone::Unknown, &format!("{} state unknown", l.unknown))) " " (l.recording) " of " (l.total()) " recording" },
                            Some(l) => span.reading-value { (badge(Tone::Ok, "Recording")) " " (l.recording) " of " (l.total()) " listed" },
                            None => span.reading-value { (badge(Tone::Unknown, "Not known")) " No current recorder reading" },
                        }
                    }
                    li.reading {
                        span.reading-name { "AI review" }
                        @match (h.review.answers, h.review.failed) {
                            (Some(_), Some(fail)) if fail > 0 => span.reading-value { (badge(Tone::Warn, &format!("{fail} failed calls"))) " today, UTC" },
                            (Some(a), _) => span.reading-value { (badge(Tone::Ok, "Answering")) " " (a) " usable answers today, UTC" },
                            _ => span.reading-value { (badge(Tone::Unknown, "Can't tell")) " AI answers: " (h.review.answers_state) },
                        }
                    }
                    li.reading {
                        span.reading-name { "Backup" }
                        @match h.backup.finished_ago {
                            Some(s) => span.reading-value { "Last finished " (format_age(Some(s as f64))) ". A restore is the way to check it." },
                            None => span.reading-value { (badge(Tone::Unknown, "Not known")) " No current backup reading" },
                        }
                    }
                    li.reading {
                        span.reading-name { "Setup" }
                        span.reading-value {
                            @if h.setup_done >= super::setup::STEPS { (badge(Tone::Ok, "All set")) " " }
                            (h.setup_done) " of " (super::setup::STEPS) " steps complete \u{b7} " a href=(super::setup::SETUP_PATH) { "Setup guide" }
                        }
                    }
                }
            }
        }
    }
}

/// Band two: three instruments, each with its figures in words beside it.
fn band_instruments(h: &Home<'_>, fresh: Option<&'static str>) -> Markup {
    let f = h.figures;
    let marks = f.marks;
    let week = dash(f.dash).and_then(|d| d.verdict_week.as_deref());
    let week_sum = |pick: fn(&charts::VerdictDay) -> u64| week.map_or(0, |w| w.iter().map(pick).fold(0u64, u64::saturating_add));
    let verdicts = week_sum(|d| d.routine.saturating_add(d.look).saturating_add(d.suspicious));
    let no_answer = week_sum(|d| d.no_answer);
    let listed = h.listed.filter(|l| l.total() > 0);
    let leds_label = match listed {
        Some(l) => format!("{} listed black boxes: {} recording, {} stopped, {} state unknown", l.total(), l.recording, l.stopped, l.unknown),
        None => "Black-box recording is not known".to_owned(),
    };
    html! {
        div.deck-band.band-instruments {
            div.card.instrument role="group" aria-label="Fleet health" {
                h2 { "Fleet health" span.instrument-scope { "Watched sensors" } }
                div.instrument-body {
                    div.dial-box { (charts::fleet_dial(marks.as_ref())) }
                    @match marks.filter(|m| m.total() > 0) {
                        Some(m) => dl.instrument-key {
                            div { dt { "Reporting" } dd.num { (m.ok) } }
                            div { dt { "Worth a look" } dd.num { (m.look) } }
                            div { dt { "Problem" } dd.num { (m.bad) } }
                            div { dt { "Can't tell" } dd.num { (m.unknown) } }
                        },
                        None => p.small { @if marks.is_some() { "No sensors listed." } @else { "Not known: no sensor reading could be judged here." } },
                    }
                }
                @if marks.is_some_and(|m| m.total() > charts::DIAL_SEGMENTS) { p.fine { "Above " (charts::DIAL_SEGMENTS) " sensors each arc is one state, its length its share." } }
            }
            div.card.instrument role="group" aria-label="AI verdicts, last 7 days" {
                h2 { "AI verdicts" span.instrument-scope { "7 days, UTC" } }
                @match week {
                    Some(days) => {
                        div.instrument-body {
                            p.instrument-figure { strong.num { (verdicts) } " verdicts \u{b7} " span.num { (no_answer) } " no conclusive verdict" }
                            (charts::verdict_spark(days, &format!("{verdicts} verdicts and {no_answer} answers with no conclusive verdict over {} days", days.len())))
                        }
                        ol.spark-days {
                            @for d in days {
                                li { span { (safe_text(&d.label, 16)) } " " span.num { (d.routine.saturating_add(d.look).saturating_add(d.suspicious)) } " \u{b7} " span.num { (d.no_answer) } " no answer" }
                            }
                        }
                        p.fine { "Solid: verdicts. Dashed: no conclusive verdict, never counted as routine. Only the days counted are drawn." }
                    },
                    None => p.small { (badge(Tone::Unknown, "Not known")) " This manager does not count the models' verdicts by day." },
                }
            }
            div.card.instrument role="group" aria-label="Black-box recorders" {
                h2 { "Black-box recorders" span.instrument-scope { "Listed now" } }
                div class={ "led-box" @if let Some(c) = fresh.filter(|_| listed.is_some_and(|l| l.recording > 0)) { " is-live " (c) } } {
                    (charts::led_strip(listed.map_or(0, |l| l.recording), listed.map_or(0, |l| l.stopped), listed.map_or(0, |l| l.unknown), listed.is_some(), &leds_label))
                }
                @match listed {
                    Some(l) => dl.instrument-key {
                        div { dt { "Recording" } dd.num { (l.recording) } }
                        div { dt { "Stopped" } dd.num { (l.stopped) } }
                        div { dt { "State unknown" } dd.num { (l.unknown) } }
                    },
                    None => p.small { "Not known: no current recorder reading." },
                }
                @if listed.is_some_and(|l| l.total() > charts::LED_CELLS) { p.fine { "Above " (charts::LED_CELLS) " recorders each cell stands for several." } }
                p.fine { "Recording is not a backup; the backup is under Backups below." }
            }
        }
    }
}

/// Band three: the sensor fleet's inputs, and the day's traffic beside the playbooks.
fn band_activity(h: &Home<'_>, fresh: Option<&'static str>) -> Markup {
    let d = dash(h.figures.dash);
    let hours = d.and_then(|d| d.connections_by_hour.as_deref());
    let day = d.and_then(|d| d.connections_day.as_deref());
    let playbooks = spud_response::scenario_playbooks::catalogue().len();
    html! {
        div.deck-band.band-activity {
            div.card.instrument.fleet-pulse role="group" aria-label="Sensor fleet" {
                h2 { "Sensor fleet" span.instrument-scope { @if fresh.is_some() { "Current" } @else { "Snapshot" } } }
                @if let Some(why) = &h.fleet.limitation { p.small { (super::line_mark(Tone::Unknown)) (why) } }
                ul.pulse-rows {
                    @for row in &h.fleet.rows {
                        li class={ "pulse-row" @if let Some(c) = fresh.filter(|_| row.tone == Tone::Ok) { " is-live " (c) } } {
                            span.beacon aria-hidden="true" {}
                            span.pulse-name { (row.title) }
                            (badge(row.tone, &row.word))
                        }
                    }
                }
                @if h.fleet.rows.is_empty() { p.small { "No inputs are listed." } }
            }
            div.card.instrument.traffic-plays role="group" aria-label="Traffic and playbooks" {
                h2 { "24h traffic & playbooks" }
                div.instrument-body {
                    p.instrument-figure {
                        @match hours { Some(v) => { strong.num { (charts::grouped(sum(v))) } " connections" }, None => { span.not-known { "Not known" } } }
                        " " span.instrument-scope { @match day { Some(day) => { (safe_text(day, 16)) " UTC" }, None => "last 24 hours, UTC" } }
                    }
                    (charts::hour_bars(hours, &hours.map_or_else(|| "Connections by hour are not known".to_owned(), |v| format!("{} connections over {} hours, oldest first", charts::grouped(sum(v)), v.len()))))
                }
                p.plays-line {
                    strong.num { (playbooks) } " playbooks \u{b7} " (super::playbooks::WATCH_ONLY) ". "
                    a href="/playbooks" { "Playbooks" }
                }
            }
        }
    }
}

/// The command deck under the four figures (Wave 31): three bands, every figure in words, and
/// motion only on a reading that is current, bounded by how long it stays so.
fn command_deck(h: &Home<'_>) -> Markup {
    let fresh = deck_fresh(h);
    html! {
        div.command-deck role="region" aria-label="Command deck" {
            (band_command(h, fresh))
            (band_instruments(h, fresh))
            (band_activity(h, fresh))
        }
    }
}

/// The week of the models' verdicts, as a card.
pub fn verdict_card(reading: &LiveReading<DashFigures>) -> Markup {
    verdict_body(reading, false)
}

/// The verdict card; on the Overview (`daily`) with a closed fold of each day's counts, oldest
/// first, for a week of seven days that was counted.
fn verdict_body(reading: &LiveReading<DashFigures>, daily: bool) -> Markup {
    let week = dash(reading).and_then(|d| d.verdict_week.as_deref());
    html! {
        section.card aria-labelledby="verdicts-h" {
            div.ch { h2 id="verdicts-h" { "What the models said, last 7 days" } }
            (charts::verdict_week(week.unwrap_or_default()))
            @if week.is_none() { p.small { "This manager does not count the models' verdicts by day." } }
            @else { p.small { "A verdict is a model's reading of one case. \u{201c}No conclusive verdict\u{201d} counts both the cases a model said it could not tell from the evidence and the calls that gave no usable reply (a timeout or an unreadable answer). Neither is a verdict, and neither is ever counted as routine." } }
            @if let Some(days) = week.filter(|w| daily && w.len() == 7) {
                details.fold.verdict-days {
                    summary { "Daily verdict counts" }
                    div.fold-body {
                        ol.bins {
                            @for d in days {
                                li { strong { (safe_text(&d.label, 16)) } ": " (d.routine) " routine \u{b7} " (d.look) " worth a look \u{b7} " (d.suspicious) " suspicious \u{b7} " (d.no_answer) " no conclusive verdict" }
                            }
                        }
                        p.small { "Oldest first, each day in UTC." }
                    }
                }
            }
        }
    }
}

/// The day's connections: the 24-hour plot with the same figures as a table, and the shares by
/// kind. A kind's name comes from recorded traffic and is drawn as text.
pub fn traffic_cards(reading: &LiveReading<DashFigures>) -> Markup {
    let d = dash(reading);
    let hours = d.and_then(|d| d.connections_by_hour.as_deref());
    let kinds: Option<Vec<(String, u64)>> = d.and_then(|d| d.connections_by_type.as_ref()).map(|rows| rows.iter().map(|(name, n)| (safe_text(name, 32), *n)).collect());
    let day = d.and_then(|d| d.connections_day.as_deref());
    html! {
        div.grid.c32 {
            section.card aria-labelledby="day-plot-h" {
                div.ch {
                    h2 id="day-plot-h" { "Connections, hour by hour" }
                    span.small { @match day { Some(day) => { (day) " UTC" }, None => { "The last 24 hours, UTC" } } }
                }
                (charts::day_plot(hours, "Connections"))
                @match hours {
                    Some(hours) => details.fold { summary { "The same figures as a table" } div.fold-body { (charts::day_table(hours, "Connections")) } },
                    None => p.small { "Not known: this manager does not count connections by the hour." },
                }
            }
            section.card aria-labelledby="by-type-h" {
                div.ch { h2 id="by-type-h" { "By type" } span.small { "Share of all connections" } }
                @match &kinds {
                    Some(kinds) => (charts::share_bars(kinds)),
                    None => p.small { "Not known: this manager does not count connections by kind." },
                }
                p.small { "Each bar is drawn against the whole, so its length is its share. Counted from recorded metadata; nothing here says a connection was good or bad." }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::views::today::Figure;

    fn line(key: &'static str, tone: Tone) -> Line {
        Line::new(key, tone, "Word", "One sentence.", Figure::count(1, "things", "now"), ("Evidence", "/needs-you"))
    }

    #[test]
    fn the_hero_says_what_todays_lines_say_and_never_more() {
        let of = |wrong, needs| hero(&[line("wrong", wrong), line("needs", needs)], None, Vec::new());
        assert_eq!((of(Tone::Ok, Tone::Ok).word.as_str(), of(Tone::Ok, Tone::Ok).headline.as_str()), ("All quiet", "Nothing needs you right now"));
        assert_eq!((of(Tone::Ok, Tone::Ok).tone, of(Tone::Ok, Tone::Ok).lede.as_str()), (Tone::Ok, "One sentence."));
        assert_eq!(of(Tone::Ok, Tone::Warn).headline, "Quiet, with something waiting for you");
        assert_eq!(of(Tone::Warn, Tone::Ok).headline, "Something is worth a look");
        assert_eq!((of(Tone::Bad, Tone::Ok).tone, of(Tone::Bad, Tone::Ok).headline.as_str()), (Tone::Bad, "Something is wrong"));
        // What cannot be read is never "All quiet", whichever line it is.
        for h in [of(Tone::Unknown, Tone::Ok), of(Tone::Ok, Tone::Unknown), hero(&[], None, Vec::new())] {
            assert_eq!(h.tone, Tone::Unknown, "{}", h.headline);
            assert_ne!(h.word, "All quiet");
            assert_ne!(h.headline, "Nothing needs you right now");
        }
    }

    #[test]
    fn a_figure_nobody_counted_is_not_known_and_never_nothing() {
        let none = LiveReading::Unavailable(crate::live::DASH_NOT_SUPPLIED);
        let f = Figures { marks: None, dash: &none, ai_used: None, ai_budget: None, sensors_href: "/machines", traffic_href: "/network", models_href: "/models" };
        let html = kpis(&f).into_string();
        assert_eq!(html.matches("<b class=\"not-known\">?</b>").count(), 4, "{html}");
        assert_eq!(html.matches("<a class=\"card kpi\" href=\"/").count(), 4);
        for never in ["<script", " style=", "<b>0</b>"] {
            assert!(!html.contains(never), "{never}");
        }
        assert!(verdict_card(&none).into_string().contains("does not count the models' verdicts by day"));
        let traffic = traffic_cards(&none).into_string();
        assert!(traffic.contains("does not count connections by the hour") && traffic.contains("does not count connections by kind") && !traffic.contains("<table"));
    }

    /// Wave 30E round 1 (High #1): black boxes whose state is not known are counted beside the
    /// recording ones and never as not recording, in the words, the note and the bar.
    #[test]
    fn the_recovery_figure_never_counts_an_unknown_recorder_as_not_recording() {
        let b = BackupView::default();
        let html = recovery_tile(&b, Some(Listed { recording: 1, stopped: 0, unknown: 2 })).into_string();
        assert!(html.contains("1 of 3 listed recording \u{b7} 2 state unknown"), "{html}");
        assert!(html.contains("aria-label=\"1 of 3 listed black boxes recording, 0 not, 2 state unknown\""), "{html}");
        assert!(html.contains("class=\"f-unk\"") && !html.contains("class=\"f-warn\""), "{html}");
        // A stopped box is a warning; with every box known the words are as before.
        let known = recovery_tile(&b, Some(Listed { recording: 2, stopped: 1, unknown: 0 })).into_string();
        assert!(known.contains("2 of 3 listed recording<") && known.contains("aria-label=\"2 of 3 listed black boxes recording, 1 not\""), "{known}");
        assert!(known.contains("class=\"f-warn\"") && !known.contains("f-unk") && !known.contains("state unknown"), "{known}");
        let panel = backup_snapshot(&b, Some(Listed { recording: 1, stopped: 0, unknown: 2 }), true).into_string();
        assert!(panel.contains("1 of 3 listed; 2 state unknown"), "{panel}");
    }

    /// Wave 31 pass 3 (High #1): a station moves only when given a freshness bound and a figure;
    /// the wire between the stations is still in every case.
    #[test]
    fn a_station_moves_only_with_its_own_freshness_and_the_wire_never() {
        let moving = station("Sensors", Some("3 of 3".into()), "reporting", "Health record", Some("sg-fresh-60"), false).into_string();
        assert!(moving.starts_with("<li class=\"station is-live sg-fresh-60\">"), "{moving}");
        let unknown = station("Sensors", None, "reporting", "Health record", Some("sg-fresh-60"), false).into_string();
        assert!(!unknown.contains("is-live") && !unknown.contains("sg-fresh"), "{unknown}");
        for name in ["Alerts", "AI review"] {
            let still = station(name, Some("12".into()), "counted", "Own window", None, false).into_string();
            assert!(still.starts_with("<li class=\"station\">") && !still.contains("sg-fresh"), "{still}");
        }
        let wire = charts::wave_wire().into_string();
        assert!(wire.contains("class=\"wave-bed\"") && !wire.contains("wave-packet") && !wire.contains("pathLength"), "{wire}");
        // No freshness without a current record, whatever the time left.
        assert_eq!(charts::fresh_class(None), None);
    }

    #[test]
    fn counted_figures_are_drawn_and_a_kinds_name_is_text() {
        let figures = DashFigures {
            alerts_by_period: Some(vec![1; crate::live::DASH_ALERT_PERIODS]),
            connections_by_hour: Some((0..24).map(|h| 100 + h).collect()),
            connections_by_type: Some(vec![("<b>HTTPS</b>".into(), 90), ("DNS".into(), 10)]),
            ..DashFigures::default()
        };
        let reading = LiveReading::Available(figures);
        let marks = FleetMarks { ok: 3, look: 0, bad: 0, unknown: 0 };
        let f = Figures { marks: Some(marks), dash: &reading, ai_used: Some(4), ai_budget: Some(12), sensors_href: "/machines", traffic_href: "/network", models_href: "/models" };
        let html = kpis(&f).into_string();
        assert!(html.contains("<b>3</b> of 3 reporting") && html.contains("<b>12</b> in 24 hours") && html.contains("<b>4</b> of 12 this hour"), "{html}");
        let traffic = traffic_cards(&reading).into_string();
        assert!(traffic.contains("&lt;b&gt;HTTPS&lt;/b&gt;") && !traffic.contains("<b>HTTPS") && traffic.contains("<table class=\"hours\">"));
        assert!(traffic.contains(">90%<") && traffic.contains(">10%<"));
    }
}
