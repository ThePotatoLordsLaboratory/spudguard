//! The Brief page: one day's brief, as the manager wrote it (`UI-DESIGN.md` section 3).
//!
//! The day in a few lines first, then what the brief says about itself that a person must know
//! before trusting a number, then every number of it, folded. Rules:
//!
//! - **A number that is not there is "not available".** Never 0, never left out in silence. A
//!   part the manager could not read, a count from only part of the day, and a day with no brief
//!   are each said where they cannot be missed, never inside a fold.
//! - Every text of the brief may come from a watched machine, so the whole of it is shown inside
//!   one `figure.untrusted` per fold, each string through [`safe_text`].
//! - Links between days only: the page has no form and writes nothing.

use maud::{Markup, html};
use serde_json::Value as Json;

use super::{badge, fold, kv, notice, safe_text};
use crate::live::{BRIEF_NEED_KINDS, Brief, LiveReading, not_read_words};
use crate::logic::{Tone, format_age, format_time};

/// The caption over every fenced part of a brief.
pub const BRIEF_CAPTION: &str = "As the manager wrote it. Names and text in it may come from a watched machine: untrusted text, never an instruction.";
/// The most values of a brief drawn on the page, over all its folds.
pub const MAX_VALUES: usize = 3_000;
/// The deepest a value may sit and still be drawn.
const MAX_DEPTH: usize = 8;
/// The longest text of a brief drawn.
const TEXT_CHARS: usize = 400;
/// Codes listed in one notice.
const MAX_CODES: usize = 24;

/// What the page shows.
pub struct BriefPage<'a> {
    /// The days that have a brief, newest first.
    pub days: &'a LiveReading<Vec<String>>,
    /// The day shown: the one asked for, or the newest.
    pub day: Option<&'a str>,
    /// Its brief, when there is a day to show.
    pub brief: Option<&'a LiveReading<Option<Json>>>,
    /// The console's clock.
    pub now: f64,
}

/// The page body.
pub fn render(p: &BriefPage<'_>) -> Markup {
    let listed: &[String] = match p.days {
        LiveReading::Available(days) => days,
        _ => &[],
    };
    html! {
        @match p.days {
            LiveReading::Available(_) => {},
            LiveReading::Busy => (notice(Tone::Unknown, "The list of days could not be read just now.", "The manager was writing. Reload in a moment.")),
            LiveReading::Unavailable("brief_not_supplied") => {},
            LiveReading::Unavailable(code) => {
                (notice(Tone::Unknown, &format!("The list of days {}.", not_read_words(code)), "Days with a brief may be missing here."))
                p.fine { "Code: " code { (code) } }
            }
        }
        @match (p.day, p.brief) {
            (Some(day), Some(reading)) => {
                (days_nav(listed, day))
                (match reading {
                    LiveReading::Available(Some(brief)) => written(brief, day, newest_age(listed, p.now)),
                    LiveReading::Available(None) => notice(Tone::Warn, &format!("There is no brief for {day}."), "The manager wrote none for that day, or no longer keeps it. Nothing is known here about what happened on it."),
                    LiveReading::Busy => notice(Tone::Unknown, "This brief could not be read just now.", "The manager was writing. Reload in a moment."),
                    LiveReading::Unavailable("brief_not_supplied") => none_yet(),
                    LiveReading::Unavailable(code) => html! {
                        (notice(Tone::Unknown, &format!("The brief for {day} {}.", not_read_words(code)), "None of its numbers is shown."))
                        p.fine { "Code: " code { (code) } }
                    },
                })
            }
            _ => @match p.days {
                LiveReading::Available(_) | LiveReading::Unavailable("brief_not_supplied") => (none_yet()),
                _ => {}
            },
        }
    }
}

fn none_yet() -> Markup {
    notice(Tone::Warn, "No daily brief has been written yet.", "The manager writes one each morning about the day before. Until then nothing is known here about any day.")
}

/// Whole days between the newest listed day and the console's own day; `None` when either is not
/// known.
fn newest_age(days: &[String], now: f64) -> Option<(&str, i64)> {
    let newest = days.first()?;
    let midnight = time::Date::parse(newest, &time::format_description::well_known::Iso8601::DATE).ok()?.midnight().assume_utc().unix_timestamp();
    if !now.is_finite() {
        return None;
    }
    Some((newest, (now as i64).div_euclid(86_400) - midnight.div_euclid(86_400)))
}

/// The day before, the day after, and a list of every day.
fn days_nav(days: &[String], day: &str) -> Markup {
    let at = days.iter().position(|d| d == day);
    // Newest first: the day before is the next of the list. A day without a brief of its own
    // leads to its neighbours that have one.
    let before = match at {
        Some(i) => days.get(i + 1),
        None => days.iter().find(|d| d.as_str() < day),
    };
    let after = match at {
        Some(i) => i.checked_sub(1).and_then(|i| days.get(i)),
        None => days.iter().rev().find(|d| d.as_str() > day),
    };
    let href = |d: &str| format!("/brief?day={d}");
    html! {
        @if !days.is_empty() {
            nav.pager aria-label="Days" {
                @if let Some(d) = before { a rel="prev" href=(href(d)) { "Previous: " (d) } } @else { span.fine { "No earlier brief" } }
                @if let Some(d) = after { a rel="next" href=(href(d)) { "Next: " (d) } } @else { span.fine { "No later brief" } }
            }
            (fold(Some("days"), &format!("Pick a day ({} with a brief)", days.len()), html! {
                ul.brief-days { @for d in days {
                    li { a href=(href(d)) aria-current=[(d == day).then_some("page")] { (d) } }
                } }
            }))
        }
    }
}

/// A count in words; a missing one is said to be.
fn count(n: Option<u64>) -> Markup {
    match n {
        Some(n) => html! { span.num { (super::case_live::number(n)) } },
        None => badge(Tone::Unknown, "Not available"),
    }
}

/// `at least` in front of a count the brief marks partial.
fn at_least(partial: bool, n: Option<u64>) -> Markup {
    html! { @if partial && n.is_some() { "at least " } (count(n)) }
}

fn num(v: &Json, path: &str) -> Option<u64> {
    v.pointer(path).and_then(Json::as_u64)
}

/// A code of the manager's, fit to be shown as words.
fn code_words(code: &str) -> Option<String> {
    let ok = (1..=48).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    ok.then(|| code.replace('_', " "))
}

/// What the closing step would have done that day: how many it would have closed and how many it
/// left open, or why that is not said.
enum Closing {
    Counted { closed: Option<u64>, kept: Option<u64> },
    Off,
    NotAvailable,
}

impl Closing {
    fn of(brief: &Json) -> Self {
        match brief.pointer("/deciding_without_a_person/closing") {
            Some(Json::Object(c)) if c.contains_key("mode") => Closing::Off,
            Some(Json::Object(c)) => {
                // Every class has to say its number: a sum over some of them is not the total.
                let closed = c.get("classes").and_then(Json::as_object).and_then(|classes| {
                    classes.values().map(|class| class.get("would_close_day").and_then(Json::as_u64)).try_fold(0u64, |sum, n| sum.checked_add(n?))
                });
                let decided = c.get("decided").and_then(Json::as_u64);
                Closing::Counted { closed, kept: decided.zip(closed).and_then(|(decided, closed)| decided.checked_sub(closed)) }
            }
            _ => Closing::NotAvailable,
        }
    }
}

/// The build that wrote the brief, or else the last that ran that day: hex digits only.
fn build_tag(brief: &Json) -> Option<&str> {
    let by = brief.get("written_by").and_then(Json::as_str);
    let ran = brief.pointer("/housekeeping/builds").and_then(Json::as_array).and_then(|l| l.last()).and_then(Json::as_str);
    by.or(ran).filter(|b| (7..=64).contains(&b.len()) && b.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// A brief that was read: the summary, what it says about itself, then all of it.
fn written(brief: &Json, day: &str, newest: Option<(&str, i64)>) -> Markup {
    let read = match Brief::from_json(brief) {
        Ok(read) if read.day == day => read,
        Ok(_) => return notice(Tone::Unknown, "This brief is about another day.", "Its file and its contents disagree, so none of its numbers is shown."),
        Err(code) => {
            return html! {
                (notice(Tone::Unknown, "This brief is not one this console can read.", "None of its numbers is shown."))
                p.fine { "Code: " code { (code) } }
            };
        }
    };
    html! {
        section.card aria-labelledby="brief-day" {
            h2 id="brief-day" { "The day " (read.day) ", in UTC" }
            (cautions(brief, &read, newest))
            (kv(summary(brief)))
        }
        section.card aria-labelledby="brief-needs" {
            h2 id="brief-needs" { "What needed a person" }
            ul { @for (kind, n) in &read.needs {
                @if let Some((_, one, many)) = BRIEF_NEED_KINDS.iter().find(|(k, _, _)| k == kind) {
                    li { (count(*n)) " " (if *n == Some(1) { one } else { many }) }
                }
            } }
        }
        (details(brief))
    }
}

/// What a reader must know before trusting the numbers. Never folded.
fn cautions(brief: &Json, read: &Brief, newest: Option<(&str, i64)>) -> Markup {
    let missing: Vec<&str> = brief.get("not_available").and_then(Json::as_array).into_iter().flatten().filter_map(Json::as_str).collect();
    let counts = brief.get("day_counts").and_then(Json::as_object);
    let covers: Vec<Option<&str>> =
        ["records", "decisions", "cases"].iter().map(|k| counts.and_then(|c| c.get(*k)).and_then(Json::as_str)).collect();
    html! {
        @if let Some((newest, days)) = newest && days > 2 {
            (notice(Tone::Warn, &format!("The newest brief is from {newest}."), "Each morning should bring one about the day before. The days since then have none."))
        }
        @if brief.get("manager_ran").and_then(Json::as_bool) == Some(false) {
            (notice(Tone::Warn, "The manager's day log has nothing for this day.", "It was not running, or ran an older build, so most of what happened is not here."))
        }
        @if read.complete != Some(true) || !read.missing_kinds.is_empty() {
            (notice(Tone::Unknown, "What needed a person may be incomplete.", "The manager could not count every kind. A number below may be too low."))
        }
        @if let Some(ns) = brief.get("network_sensor").and_then(Json::as_object) {
            (network_sensor_caution(ns))
        }
        @if brief.get("not_available").is_none_or(|v| !v.is_array()) {
            (notice(Tone::Unknown, "This brief does not say what it could not read.", "Parts of it may be missing."))
        } @else if !missing.is_empty() {
            (notice(Tone::Warn, "Parts of this brief are not available.", "The manager could not read them that morning:"))
            ul { @for code in missing.iter().take(MAX_CODES) { li { (code_words(code).unwrap_or_else(|| "a part this console has no words for".to_owned())) } } }
            @if missing.len() > MAX_CODES { p { "And " (missing.len() - MAX_CODES) " more." } }
        }
        @if counts.is_some() && covers.iter().any(|c| *c != Some("whole")) {
            @match brief.pointer("/day_counts/counted_from").and_then(Json::as_f64) {
                Some(at) if covers.iter().all(|c| matches!(c, Some("whole" | "part"))) =>
                    (notice(Tone::Warn, "Part of the day only.", &format!("The manager counted this day itself from {}. Numbers for the time before may be too low.", format_time(Some(at))))),
                _ => (notice(Tone::Warn, "Part of the day only.", "The manager has no counts of its own for all of this day. Some numbers may be too low.")),
            }
        }
    }
}

/// Top-of-brief warning when the manager recorded a blind, faulted, or dead network sensor.
fn network_sensor_caution(ns: &serde_json::Map<String, Json>) -> Markup {
    const MAX_SENSORS: usize = 8;
    let sensors: Vec<&serde_json::Map<String, Json>> =
        ns.get("sensors").and_then(Json::as_array).into_iter().flatten().filter_map(Json::as_object).collect();
    let state_word = ns.get("state").and_then(Json::as_str).map_or_else(|| "unhealthy".to_owned(), |s| safe_text(s, 32));
    let age_text = ns.get("age_seconds").and_then(Json::as_u64).map(|a| format_age(Some(a as f64)));
    let summary = if sensors.is_empty() {
        match age_text {
            Some(age) => format!("Primary network sensor reported {state_word} ({age})."),
            None => format!("Primary network sensor reported {state_word}."),
        }
    } else {
        format!(
            "{} network {} not observing traffic properly when this brief was written.",
            sensors.len(),
            if sensors.len() == 1 { "sensor was" } else { "sensors were" }
        )
    };
    html! {
        (notice(Tone::Warn, "Network sensor needs attention.", &summary))
        @if !sensors.is_empty() {
            ul {
                @for s in sensors.iter().take(MAX_SENSORS) {
                    @let label = s.get("agent_id").and_then(Json::as_str)
                        .or_else(|| s.get("feed").and_then(Json::as_str))
                        .map_or_else(|| "network sensor".to_owned(), |id| safe_text(id, 48));
                    @let st = s.get("state").and_then(Json::as_str)
                        .map_or_else(|| "unknown".to_owned(), |v| safe_text(v, 32));
                    @let age = s.get("age_seconds").and_then(Json::as_u64).map(|a| format_age(Some(a as f64)));
                    li {
                        (label) ": " (badge(Tone::Bad, &st))
                        @if let Some(a) = age { " · " (a) }
                    }
                }
            }
            @if sensors.len() > MAX_SENSORS { p { "And " (sensors.len() - MAX_SENSORS) " more." } }
        }
    }
}

/// The day in a few lines.
fn summary(brief: &Json) -> Vec<(&'static str, Markup)> {
    let flag = |path: &str| brief.pointer(path).and_then(Json::as_bool) == Some(true);
    let decisions = brief.pointer("/what_happened/decisions");
    let sensors = match decisions {
        Some(d) if d.get("mode").is_some() => html! { "no cases are made from sensor records" },
        _ => {
            let n = num(brief, "/what_happened/decisions/cases/cases").or_else(|| num(brief, "/what_happened/decisions/would_be_cases"));
            html! { (at_least(flag("/what_happened/decisions/partial"), n)) " from sensor records" }
        }
    };
    let (closed, kept) = match Closing::of(brief) {
        Closing::Counted { closed, kept } => (count(closed), count(kept)),
        Closing::Off => (html! { "Closing is off" }, html! { "Closing is off" }),
        Closing::NotAvailable => (count(None), count(None)),
    };
    let answers = match brief.get("owner_answers") {
        Some(Json::Object(_)) => html! {
            (count(num(brief, "/owner_answers/answers"))) ": "
            (count(num(brief, "/owner_answers/said_right"))) " right, "
            (count(num(brief, "/owner_answers/said_wrong"))) " wrong"
        },
        _ => badge(Tone::Unknown, "Not reported"),
    };
    vec![
        ("Needed a person", at_least(brief.pointer("/needs_a_person/complete").and_then(Json::as_bool) != Some(true), num(brief, "/needs_a_person/count"))),
        ("Cases", html! { (count(num(brief, "/what_happened/alert_file/cases"))) " from the alert file, " (sensors) }),
        ("Would have been closed without you", closed),
        ("Kept open for you", kept),
        ("Your answers", answers),
        ("Manager build", match build_tag(brief) {
            Some(tag) => html! { code { (tag) } },
            None => badge(Tone::Unknown, "Not reported"),
        }),
        ("Written", html! { (format_time(brief.get("written_at").and_then(Json::as_f64))) }),
    ]
}

/// The whole brief, folded by part.
fn details(brief: &Json) -> Markup {
    const PARTS: [(&str, &str); 6] = [
        ("needs_a_person", "What needed a person, in full"),
        ("what_happened", "What happened"),
        ("deciding_without_a_person", "What was decided without a person"),
        ("network_sensor", "Network sensor"),
        ("sensor_faults", "Sensor faults"),
        ("housekeeping", "Housekeeping"),
    ];
    let mut left = MAX_VALUES;
    let mut folds: Vec<(&str, Markup)> = Vec::new();
    for (key, title) in PARTS {
        if let Some(part) = brief.get(key) {
            folds.push((title, value(part, 0, &mut left)));
        }
    }
    let rest: serde_json::Map<String, Json> = brief
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| PARTS.iter().all(|(part, _)| part != k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    folds.push(("Everything else in the brief", value(&Json::Object(rest), 0, &mut left)));
    html! {
        section.card aria-labelledby="brief-all" {
            h2 id="brief-all" { "The whole brief" }
            @if left == 0 { (notice(Tone::Warn, "This brief is long.", "Only its first part is shown in the folds below. The manager's own file has all of it.")) }
            @for (title, body) in folds {
                (fold(None, title, html! { figure.untrusted { figcaption { (BRIEF_CAPTION) } (body) } }))
            }
        }
    }
}

/// One value of the brief, drawn plainly. `left` is how many values may still be drawn.
fn value(v: &Json, depth: usize, left: &mut usize) -> Markup {
    if *left == 0 || depth > MAX_DEPTH {
        return html! { p { "More is not shown here." } };
    }
    *left -= 1;
    match v {
        Json::Null => html! { span.not-known { "not available" } },
        Json::Bool(b) => html! { (if *b { "yes" } else { "no" }) },
        Json::Number(n) => match n.as_u64() {
            Some(n) => html! { span.num { (super::case_live::number(n)) } },
            None => html! { span.num { (n.to_string()) } },
        },
        Json::String(s) if s.is_empty() => html! { "empty" },
        Json::String(s) => html! { (safe_text(s, TEXT_CHARS)) },
        Json::Array(items) if items.is_empty() => html! { "none" },
        Json::Array(items) => {
            let mut rows = Vec::new();
            for item in items {
                if *left == 0 {
                    rows.push(html! { "More is not shown here." });
                    break;
                }
                rows.push(value(item, depth + 1, left));
            }
            html! { ul { @for row in rows { li { (row) } } } }
        }
        Json::Object(map) if map.is_empty() => html! { "none" },
        Json::Object(map) => {
            let mut rows = Vec::new();
            for (key, item) in map {
                if *left == 0 {
                    rows.push(("More".to_owned(), html! { "not shown here" }));
                    break;
                }
                rows.push((safe_text(&key.replace('_', " "), 80), value(item, depth + 1, left)));
            }
            html! { dl.kv { @for (key, body) in rows { div.kv-row { dt { (key) } dd { (body) } } } } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{DemoLive, DemoState};
    use crate::live::LiveSource;
    use serde_json::json;

    const NOW: f64 = 1_700_000_200.0;

    fn demo() -> (Vec<String>, Json) {
        let live = DemoLive::new(NOW, DemoState::Waiting);
        let LiveReading::Available(days) = live.brief_days() else { panic!("no days") };
        let LiveReading::Available(Some(brief)) = live.brief_of(&days[0]) else { panic!("no brief") };
        (days, brief)
    }

    fn page(days: &[String], day: &str, reading: LiveReading<Option<Json>>) -> String {
        let days = LiveReading::Available(days.to_vec());
        render(&BriefPage { days: &days, day: Some(day), brief: Some(&reading), now: NOW }).into_string()
    }

    /// The text of the row named `label` in the summary.
    fn row(html: &str, label: &str) -> String {
        let at = html.find(&format!("<dt>{label}</dt><dd>")).unwrap_or_else(|| panic!("no row {label}"));
        html[at..].split("</dd>").next().unwrap().to_owned()
    }

    #[test]
    fn a_whole_brief_is_summed_up_first_and_folded_after() {
        let (days, brief) = demo();
        let html = page(&days, &days[0], LiveReading::Available(Some(brief.clone())));
        assert!(html.contains(&format!("The day {}, in UTC", days[0])), "{html}");
        assert!(row(&html, "Would have been closed without you").contains("31"), "{html}");
        assert!(row(&html, "Kept open for you").contains("8"));
        assert!(row(&html, "Your answers").contains("2 ") || row(&html, "Your answers").contains(">2<"));
        assert!(row(&html, "Manager build").contains("<code>"));
        assert!(!row(&html, "Cases").contains("Not available"));
        for fold in ["What happened", "What was decided without a person", "Housekeeping", "Everything else in the brief"] {
            assert!(html.contains(&format!("<summary>{fold}</summary>")), "{fold}");
        }
        // Each fold's text is fenced, and the page has nothing to send.
        assert_eq!(html.matches("<figure class=\"untrusted\">").count(), 6);
        assert!(!html.contains("<form") && !html.contains("<script"));
        // The newest day has a day before and none after.
        assert!(html.contains(&format!("rel=\"prev\" href=\"/brief?day={}\"", days[1])));
        assert!(!html.contains("rel=\"next\"") && html.contains("No later brief"));
        for d in &days {
            assert!(html.contains(&format!("href=\"/brief?day={d}\"")), "{d}");
        }
        let html = page(&days, &days[3], LiveReading::Available(None));
        assert!(html.contains(&format!("rel=\"next\" href=\"/brief?day={}\"", days[2])), "{html}");
    }

    #[test]
    fn what_the_brief_does_not_hold_is_not_available_and_never_zero() {
        let (days, _) = demo();
        let bare = json!({"schema": crate::live::BRIEF_SCHEMA, "day": days[0], "day_number": 19_675,
                          "needs_a_person": {"count": null, "complete": false}});
        let html = page(&days, &days[0], LiveReading::Available(Some(bare)));
        for label in ["Needed a person", "Cases", "Would have been closed without you", "Kept open for you"] {
            let row = row(&html, label);
            assert!(row.contains("Not available") && !row.contains(">0<"), "{label}: {row}");
        }
        for label in ["Your answers", "Manager build"] {
            assert!(row(&html, label).contains("Not reported"), "{label}");
        }
        assert!(html.contains("What needed a person may be incomplete."));
        assert!(html.contains("does not say what it could not read"));
    }

    #[test]
    fn missing_parts_part_days_and_old_briefs_are_said_outside_any_fold() {
        let (days, mut brief) = demo();
        brief["not_available"] = json!(["sensor_gaps", "Not A Code <b>"]);
        brief["day_counts"] = json!({"records": "part", "decisions": "whole", "cases": "whole", "counted_from": NOW - 100_000.0});
        brief["manager_ran"] = json!(false);
        brief["deciding_without_a_person"]["closing"]["classes"]["site_binding"]["would_close_day"] = Json::Null;
        let html = page(&days, &days[0], LiveReading::Available(Some(brief)));
        let top = html.split("The whole brief").next().unwrap();
        for said in ["Parts of this brief are not available.", "sensor gaps", "a part this console has no words for", "Part of the day only.", "day log has nothing for this day"] {
            assert!(top.contains(said), "{said}: {top}");
        }
        // One class without its number: no total is made up from the others.
        assert!(row(&html, "Would have been closed without you").contains("Not available"));
        assert!(row(&html, "Kept open for you").contains("Not available"));
        // A newest brief days old is said to be.
        let old = vec!["2023-11-01".to_owned()];
        let (_, mut brief) = demo();
        brief["day"] = json!("2023-11-01");
        assert!(page(&old, "2023-11-01", LiveReading::Available(Some(brief))).contains("The newest brief is from 2023-11-01."));
    }

    #[test]
    fn no_brief_and_a_brief_that_cannot_be_read_are_told_apart() {
        let (days, brief) = demo();
        assert!(page(&days, "2001-02-03", LiveReading::Available(None)).contains("There is no brief for 2001-02-03."));
        let unread = page(&days, &days[0], LiveReading::Unavailable("brief_unreadable"));
        assert!(unread.contains("could not be read just now") && unread.contains("brief_unreadable") && !unread.contains("<dt>Cases"));
        assert!(page(&days, &days[0], LiveReading::Busy).contains("could not be read just now"));
        // A file about another day, and one of another schema, show no number.
        assert!(page(&days, &days[1], LiveReading::Available(Some(brief))).contains("This brief is about another day."));
        assert!(page(&days, &days[0], LiveReading::Available(Some(json!({"schema": "x"})))).contains("not one this console can read"));
        let empty = LiveReading::Available(Vec::new());
        assert!(render(&BriefPage { days: &empty, day: None, brief: None, now: NOW }).into_string().contains("No daily brief has been written yet."));
        let broken = LiveReading::Unavailable("brief_unreadable");
        let html = render(&BriefPage { days: &broken, day: None, brief: None, now: NOW }).into_string();
        assert!(html.contains("The list of days could not be read") && !html.contains("has been written yet"));
    }

    #[test]
    fn network_sensor_warning_appears_outside_any_fold_for_primary_and_secondary_sensors() {
        let (days, mut brief) = demo();
        brief["network_sensor"] = json!({
            "state": "blind",
            "age_seconds": 900,
            "sensors": [
                {"feed": "netsensor:router01", "agent_id": "router01", "state": "blind", "age_seconds": 900},
                {"feed": "netsensor:core02", "agent_id": "core02", "state": "dead", "age_seconds": 1800}
            ]
        });
        let html = page(&days, &days[0], LiveReading::Available(Some(brief)));
        let top = html.split("The whole brief").next().unwrap();
        assert!(top.contains("Network sensor needs attention."), "{top}");
        assert!(top.contains("router01") && top.contains("blind") && top.contains("core02") && top.contains("dead"), "{top}");
        assert!(html.contains("<summary>Network sensor</summary>"));
    }

    #[test]
    fn hostile_text_in_a_brief_is_fenced_escaped_and_bounded() {
        let (days, mut brief) = demo();
        brief["what_happened"]["top_rules"] = json!([{"rule": "1", "name": "<script>alert(1)</script>\u{202e}evil"}]);
        brief["<img src=x>"] = json!("k");
        brief["deep"] = (0..40).fold(json!("deepest"), |v, _| json!([v]));
        brief["long"] = json!(vec!["x"; MAX_VALUES * 2]);
        let html = page(&days, &days[0], LiveReading::Available(Some(brief)));
        assert!(!html.contains("<script>") && !html.contains("<img") && !html.contains('\u{202e}') && !html.contains("deepest"));
        let at = html.find("&lt;script&gt;alert(1)").unwrap();
        let before = &html[..at];
        assert!(before.matches("<figure class=\"untrusted\">").count() > before.matches("</figure>").count());
        assert!(html.contains("This brief is long."));
        assert!(html.len() < 512 * 1024, "{}", html.len());
    }
}
