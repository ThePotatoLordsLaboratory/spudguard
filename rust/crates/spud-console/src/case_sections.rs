//! The opt-in sections of a case page: the incident timeline ([`crate::incident_timeline`]) and
//! the related cases card ([`crate::retrospective_view`]).
//!
//! **Off by default.** Each has its own key ([`Config::incident_timeline`] and
//! [`Config::retrospective_report`]); with neither, nothing is read and not a byte is added to any
//! page. They add no address of their own.
//!
//! Rules:
//! - Read-only. The timeline joins what the case page already read; the related cases card reads
//!   the one owner-private report an operator made, and never asks for one.
//! - Fail closed and say so: a source that could not be read is said on the timeline, and a report
//!   that is missing, unsafe or refused is a fixed notice with a code. A report that does not
//!   select the case on the page adds nothing to it.

use maud::{Markup, html};

use crate::api::{Config, optional_private_read};
use crate::case_detail::disposition_words;
use crate::incident_timeline::{self as timeline, EntryKind, ReceiptClock, TimelineItem};
use crate::live::LiveReading;
use crate::logic::Tone;
use crate::retrospective_view::{self as retrospective, CaseLinks};
use crate::sources::{CaseFile, Reading};
use crate::views::case_live::CaseView;
use crate::views::{card, notice};
use crate::{action_round, answers, front_line};

/// Whether a case page has any section to add.
pub fn enabled(config: &Config) -> bool {
    config.incident_timeline || config.retrospective_report.is_some()
}

/// The sections of a live case page. `recorded` is what the console's own answer inbox holds about
/// the case, newest first, or that it could not be read; `None` where there is no inbox. It is
/// asked only when the timeline is on.
pub fn live(config: &Config, view: &CaseView, recorded: impl FnOnce() -> Option<Result<Vec<answers::StoredAnswer>, ()>>) -> Markup {
    let id = view.case.id.as_str();
    html! {
        @if config.incident_timeline { (live_timeline(view, recorded())) }
        (related(config, id))
    }
}

/// The sections of an offline case page.
pub fn offline(config: &Config, case_id: &str, file: &CaseFile) -> Markup {
    html! {
        @if config.incident_timeline { (offline_timeline(case_id, file)) }
        (related(config, case_id))
    }
}

/// Said in place of the sections when they would make a bounded page too large.
pub fn too_large() -> Markup {
    card("Incident timeline and related cases", None, notice(Tone::Unknown, "Not shown: too large for this page.",
        "The rest of the page is whole. Nothing is inferred from what is left out."))
}

/// The front line's answer in fixed words, never a model's own.
fn front_item(id: &str, front: &front_line::FrontLineAnswer) -> TimelineItem {
    let text = match (front.not_asked.as_deref(), front.outcome.as_str()) {
        (Some(code), _) => format!("The front line was not asked: {}.", front_line::not_asked_short(code).unwrap_or("for another reason")),
        (None, "would_clear") => "The front line would have cleared it, in trial. Nothing was cleared.".to_owned(),
        (None, "passed_on") => format!("The front line passed it on: {}.", front_line::reason_short(&front.reason)),
        _ => "The front line gave an outcome this console has no words for.".to_owned(),
    };
    let mut item = TimelineItem::new(id, EntryKind::AiReview, text);
    item.received_at = crate::health::parse_iso_offset(&front.asked_at);
    item.receipt_clock = ReceiptClock::Manager;
    item
}

/// Line 3's round in fixed words, never the model's own.
fn round_item(id: &str, round: &action_round::ActionRound) -> TimelineItem {
    let reading = round.disposition.as_deref().map(|d| format!(" Its reading: {}.", disposition_words(d).1)).unwrap_or_default();
    let mut item = TimelineItem::new(id, EntryKind::AiReview, format!("{}{reading}", round.short()));
    item.received_at = round.answered_at.or(round.asked_at);
    item.receipt_clock = ReceiptClock::Manager;
    item
}

fn live_timeline(v: &CaseView, recorded: Option<Result<Vec<answers::StoredAnswer>, ()>>) -> Markup {
    let id = v.case.id.as_str();
    let at = |kind, text: String, t: Option<f64>| {
        let mut item = TimelineItem::new(id, kind, text);
        item.received_at = t;
        item.receipt_clock = ReceiptClock::Manager;
        item
    };
    // Set wherever a source was not read whole, whatever the reason.
    let mut incomplete = false;
    let mut items = vec![at(EntryKind::CaseEvent, "The manager stored the case.".into(), v.case.created)];
    if v.case.archived.is_some() {
        items.push(at(EntryKind::CaseEvent, "The manager archived the case.".into(), v.case.archived));
    }
    if let Some(state) = &v.case.notification {
        // The case keeps the state alone, so this entry has no time.
        items.push(at(EntryKind::Notification, format!("Notification state recorded: {state}."), None));
    }
    match &v.rules {
        LiveReading::Available(rules) => items.push(TimelineItem::from_rules(id, rules)),
        _ => incomplete = true,
    }
    match &v.front {
        LiveReading::Available(front) => items.extend(front.iter().map(|f| front_item(id, f))),
        _ => incomplete = true,
    }
    match &v.review {
        LiveReading::Available(review) => items.extend(TimelineItem::from_review(id, review)),
        _ => incomplete = true,
    }
    match &v.round {
        LiveReading::Available(round) => items.extend(round.iter().map(|r| round_item(id, r))),
        _ => incomplete = true,
    }
    match &v.steps {
        LiveReading::Available(steps) => items.extend(steps.iter().map(|s| TimelineItem::from_step(id, s))),
        _ => incomplete = true,
    }
    match &v.looks {
        LiveReading::Available(looks) => {
            // Only each person's newest look is supplied: an older one, or one that is not whole,
            // is a record that is not here.
            incomplete |= looks.unreadable > 0;
            for (look, count) in [(&looks.owner, looks.owner_count), (&looks.coordinator, looks.coordinator_count)] {
                let item = look.as_ref().and_then(|l| TimelineItem::from_look(id, l));
                incomplete |= count != u64::from(item.is_some());
                items.extend(item);
            }
        }
        _ => incomplete = true,
    }
    match recorded {
        None => {}
        Some(Ok(list)) => {
            incomplete |= list.len() >= answers::MAX_SHOWN;
            items.extend(list.iter().map(|a| TimelineItem::from_answer(id, a)));
        }
        Some(Err(())) => incomplete = true,
    }
    draw(id, &items, incomplete)
}

fn offline_timeline(case_id: &str, file: &CaseFile) -> Markup {
    let (items, incomplete) = match &file.timeline {
        Reading::Available(entries) => {
            let of = |e| {
                let mut item = TimelineItem::from_case_file(case_id, "case_file", e);
                // The line does not name the source its number counts in, so numbers of different
                // kinds are never compared.
                item.stream = format!("case_file_{}", item.kind.stream());
                item
            };
            (entries.iter().map(of).collect(), false)
        }
        Reading::Unavailable(_) => (Vec::new(), true),
    };
    draw(case_id, &items, incomplete)
}

fn draw(case_id: &str, items: &[TimelineItem], incomplete: bool) -> Markup {
    match timeline::build(case_id, items, incomplete) {
        Ok(t) => timeline::render_incident_timeline_html(&t),
        Err(e) => refused("Incident timeline", "The incident timeline is not shown.", e.code()),
    }
}

/// The related cases card: what the configured report says about this case, if it selects it.
fn related(config: &Config, case_id: &str) -> Markup {
    let Some(path) = config.retrospective_report.as_deref() else { return html! {} };
    let refused = |code| refused("Related cases", "The related cases report is not shown.", code);
    match optional_private_read(path, retrospective::MAX_REPORT_BYTES) {
        Err(why) => refused(why.code()),
        Ok(bytes) => match retrospective::project(case_id, &bytes) {
            Ok(report) => html! {
                (retrospective::render_related_cases(Some(&report), CaseLinks::Page))
                p.fine { "The related cases report carries no time of its own, so its age is not known." }
            },
            Err(e) if e.is_not_selected() => html! {},
            Err(e) => refused(e.code()),
        },
    }
}

fn refused(title: &str, words: &str, code: &str) -> Markup {
    card(title, None, html! {
        (notice(Tone::Unknown, words, "Nothing about it is inferred."))
        p.fine { "Code: " code { (code) } }
    })
}

#[cfg(test)]
#[path = "case_sections_tests.rs"]
mod tests;
