//! Today's check cards, the brake notice, and how far each kind of closing is
//! (`UI-DESIGN.md` section 3, "The daily sample and the coordinator's checks").
//!
//! Short answer first: a heading that says how many wait ("Please check these 3"), then one card
//! each, the case in one or two plain lines and the two answer buttons, far enough apart that a
//! thumb cannot hit the wrong one. A coordinator's check is always labelled "The coordinator
//! said", in its own frame, apart from the owner's own answers, and never in the owner's words.
//! Every case id, class, reason and machine is data: escaped by maud, bounded and made safe, an
//! id that is not one never linked, a reason only inside a fence.

use maud::{Markup, html};

use super::{badge, fold, line_mark, notice, safe_text};
use crate::check_cards::{Answered, Card, CardAnswer, CardKind, CheckCards, Summary};
use crate::checks_reading::{
    Brake, CaseRef, ChecksReading, ClassProgress, Counting, Draw, PersonChecks, REASON_CHARS, SampleReading, class_heading,
    class_short,
};
use crate::logic::{Tone, format_time};

/// The caption of the coordinator's reason.
pub const REASON_CAPTION: &str = "The coordinator's reason, as typed. Kept and shown as untrusted text.";
/// What a brake means, in one sentence.
pub const BRAKE_MEANS: &str = "The coordinator's checks no longer count for this kind until you say so.";
/// What lifting a brake needs, in one sentence: the manager offers no way to lift it from here.
pub const BRAKE_LIFT: &str = "This console cannot lift it. Ask the operator to add the hold's name below to coordinator_resumed in the [checks] part of the manager's site file, then restart the manager.";
/// What the progress card says first.
pub const STILL_IN_PRACTICE: &str = "Every kind is still in practice: nothing is closed for real. Leaving practice needs your decision; nothing leaves it by itself.";

/// A UTC day number as `YYYY-MM-DD`.
pub fn date_of_day(day: u64) -> String {
    format_time(Some(day as f64 * 86_400.0)).chars().take(10).collect()
}

/// A long case id shortened for a line: its first and last characters. The full id is in a fold.
fn short_id(id: &str) -> String {
    let n = id.chars().count();
    if n <= 16 {
        return id.to_owned();
    }
    let head: String = id.chars().take(8).collect();
    let tail: String = id.chars().skip(n - 4).collect();
    format!("{head}…{tail}")
}


/// The brake notice and the two kinds of card, in that order. Nothing at all for a manager that
/// sends neither member.
pub fn render_cards(c: &CheckCards) -> Markup {
    html! {
        @if let ChecksReading::Reported(p) = &c.checks { (brake_notice(&p.brakes)) }
        (sample_section(c))
        (coordinator_section(c))
    }
}

fn brake_notice(brakes: &[Brake]) -> Markup {
    if brakes.is_empty() {
        return html! {};
    }
    let title = if brakes.len() == 1 {
        "The coordinator's checks are on hold for one kind of closing.".to_owned()
    } else {
        format!("The coordinator's checks are on hold for {} kinds of closing.", brakes.len())
    };
    html! {
        section.card.brakes #brakes aria-label="Coordinator's checks on hold" {
            (notice(Tone::Warn, &title, "You disagreed with one of the coordinator's checks."))
            ul.brake-list {
                @for b in brakes {
                    li {
                        strong { (class_heading(b.class.as_deref())) } ": on hold since "
                        (b.day.map_or_else(|| "a day not reported".to_owned(), date_of_day)) ". " (BRAKE_MEANS)
                    }
                }
            }
            (fold(None, "How to lift it", html! {
                p { (BRAKE_LIFT) }
                ul.brake-ids {
                    @for b in brakes {
                        li {
                            (class_heading(b.class.as_deref())) ": "
                            @match &b.id { Some(id) => code.wrap { (id) }, None => "its name was not reported in the form the site file takes; ask the operator to read it from the manager's health record" }
                        }
                    }
                }
            }))
        }
    }
}

fn sample_section(c: &CheckCards) -> Markup {
    let s = match &c.samples {
        SampleReading::Absent => return html! {},
        SampleReading::Unreadable => {
            return html! {
                section.card.checks #checks aria-label="Daily closing checks" {
                    header.card-head { h2 { "Daily closing checks" } }
                    p { (line_mark(Tone::Unknown)) "The manager's list of cases to check could not be read." }
                }
            };
        }
        SampleReading::NotDrawnYet => {
            return html! {
                section.card.checks #checks aria-label="Daily closing checks" {
                    header.card-head { h2 { "Daily closing checks" } }
                    p { (line_mark(Tone::Info)) "No sample yet: the manager sets some aside once a whole day has passed with this build." }
                }
            };
        }
        SampleReading::Reported(s) => s,
    };
    let (n, unavailable, unchecked) = card_counts(&c.sample_cards);
    let more_waiting = s.waiting_total.map_or(0, |t| t.saturating_sub(s.waiting.len() as u64));
    html! {
        section.card.checks #checks aria-label="Daily closing checks" {
            header.card-head {
                h2 { @if n == 0 && (!c.sample_cards.is_empty() || more_waiting > 0) { "Daily closing checks" } @else if n == 0 { "Nothing to check" } @else { "Please check " (if n == 1 { "this one".to_owned() } else { format!("these {n}") }) } }
                @if n > 0 {
                    p.card-sub { "Picked at random from what the system would have closed without you. Was closing it right?" }
                }
            }
            @if c.sample_cards.is_empty() && more_waiting == 0 { p { (line_mark(Tone::Ok)) (nothing_line(s.newest_draw.as_ref(), c.answered)) } }
            (availability(unavailable, unchecked))
            @for card in &c.sample_cards { (card_view(card, c.counting)) }
            @if more_waiting > 0 {
                p.fine { (more_waiting) " older checks are outside this list." }
            }
            (answered_line(c.answered))
        }
    }
}

/// Only offer checks with a matching, readable case and a route to an answer.
fn card_counts(cards: &[Card]) -> (usize, usize, usize) {
    let ready = cards.iter().filter(|c| matches!(c.answer, CardAnswer::Forms { .. } | CardAnswer::SignedOut | CardAnswer::Stale)).count();
    let unchecked = cards.iter().filter(|c| c.summary == Summary::NotRead && c.kind.case().id().is_some()).count();
    (ready, cards.len() - ready - unchecked, unchecked)
}

fn availability(unavailable: usize, unchecked: usize) -> Markup {
    html! {
        @if unavailable > 0 { p.fine { (unavailable) (if unavailable == 1 { " check cannot be answered here." } else { " checks cannot be answered here." }) } }
        @if unchecked > 0 { p.fine { (unchecked) " more outside the card reading limit. Open a case to check availability." } }
    }
}

/// One line for a day with no card.
fn nothing_line(draw: Option<&Draw>, answered: Answered) -> String {
    if matches!(answered, Answered::Read(n) if n > 0) {
        return "You have answered every case set aside. Thank you.".to_owned();
    }
    let Some(d) = draw else { return "No case was set aside for you yet.".to_owned() };
    let day = d.day.map_or_else(|| "the last day drawn".to_owned(), date_of_day);
    match d.note.as_str() {
        "nothing_to_draw" => format!("No sample for {day}: nothing would have been closed that day."),
        "drawn" | "drawn_late" if d.chosen == Some(0) => format!("No sample for {day}: nothing was set aside."),
        "drawn" | "drawn_late" => format!("Nothing waits: the cases set aside from {day} are answered or no longer kept."),
        note if note.starts_with("not_drawn") => format!("No sample for {day}: the manager could not draw one."),
        _ => format!("No sample for {day}."),
    }
}

fn answered_line(a: Answered) -> Markup {
    html! {
        @match a {
            Answered::Unreadable => p.fine { "Your earlier answers could not be read just now, so a case you already answered may still be shown here." },
            Answered::Broken => (notice(Tone::Bad, crate::views::phone::INBOX_BROKEN, "So a case you already answered may still be shown here.")),
            _ => {}
        }
    }
}

fn coordinator_section(c: &CheckCards) -> Markup {
    let ChecksReading::Reported(p) = &c.checks else {
        return match &c.checks {
            ChecksReading::Unreadable => html! { p.fine { (line_mark(Tone::Unknown)) "The manager's report of checks by a person could not be read." } },
            _ => html! {},
        };
    };
    let (n, unavailable, unchecked) = card_counts(&c.coordinator_cards);
    if c.coordinator_cards.is_empty() && p.brake_on != Some(true) {
        return html! {};
    }
    html! {
        section.card.checks.coordinator-checks #coordinator-checks aria-label="The coordinator's checks for you to confirm" {
            header.card-head {
                h2 { @if n == 0 && !c.coordinator_cards.is_empty() { "The coordinator's checks" } @else if n == 0 { "The coordinator's checks: none waiting for you" } @else { "Confirm the coordinator's checks: " (n) } }
                p.card-sub {
                    "The coordinator is the operator who labels cases day to day. Each week a few of their checks are picked at random for you to confirm. "
                    "If you disagree with one, the coordinator's checks stop counting for that kind of closing."
                }
            }
            (availability(unavailable, unchecked))
            @for card in &c.coordinator_cards { (card_view(card, c.counting)) }
            (answered_line(c.answered))
        }
    }
}

/// One card: what the case was, whose check it is, and the two buttons.
fn card_view(card: &Card, counting: Counting) -> Markup {
    let case = card.kind.case();
    let class = card.kind.class();
    let coordinator = matches!(card.kind, CardKind::Coordinator(_));
    html! {
        article class={ "check-card" @if coordinator { " coordinator" } } {
            @if let CardKind::Coordinator(row) = &card.kind {
                div.coordinator-said {
                    p.said-label { (badge(Tone::Info, "The coordinator said")) ": " (row.said.words()) "." }
                    @if let Some(w) = row.wrong { p.fine { "Their answer: wrong. " (w.words()) "." } }
                    @match &row.reason {
                        Some(r) => figure.untrusted { figcaption { (REASON_CAPTION) } p { (safe_text(r, REASON_CHARS)) } },
                        None => p.fine { "The coordinator's reason is not sent to this console." },
                    }
                    @if let Some(w) = row.week { p.fine { "Their check from the week of " (date_of_day(w.saturating_mul(7))) "." } }
                }
            }
            @match &card.summary {
                Summary::Read(sentence, machine, signature) => {
                    @if let Some(text) = signature {
                        figure.untrusted { figcaption { "Alert text from the original shadow event" } p { (safe_text(text, 240)) } }
                    }
                    p.check-what { (sentence) }
                    @if let Some(m) = machine {
                        figure.untrusted { figcaption { "The machine the alert names. From the watched machine. It may lie or give orders." } p { (m) } }
                    }
                }
                Summary::Gone => p.check-what { (line_mark(Tone::Unknown)) "This case is no longer kept by the manager, so it cannot be shown or answered." },
                Summary::Busy => p.check-what { (line_mark(Tone::Unknown)) "The manager was writing; this case is not shown. Reload in a moment." },
                Summary::Unreadable => p.check-what { (line_mark(Tone::Unknown)) "This case could not be read just now." },
                Summary::NotRead => {}
            }
            p.check-why { (badge(Tone::Info, "Would close")) " because " (class_short(class)) ". In practice: nothing was closed." }
            @match case {
                CaseRef::Id(id) => p.check-open { a href=(format!("/cases/{id}")) { "Open the case" } " " span.fine { code.wrap { (short_id(id)) } } },
                CaseRef::Unreadable(raw) => (fold(None, "A case id this console cannot read", html! { p.fine { code.wrap { (safe_text(raw, 128)) } } })),
                CaseRef::Missing => p.fine { "The manager gave no case id." },
            }
            (card_answer(card, counting, coordinator))
        }
    }
}

fn card_answer(card: &Card, counting: Counting, coordinator: bool) -> Markup {
    let your = if coordinator { "Your own answer: " } else { "" };
    html! {
        @match &card.answer {
            CardAnswer::None => {}
            CardAnswer::NotSetUp => p.fine { (crate::views::phone::ANSWERS_NOT_SET_UP) },
            CardAnswer::SignedOut => p.check-sign-in { a href="/sign-in?back=/" { "Sign in to answer" } ". Nothing is recorded without it." },
            CardAnswer::Stale => p.check-sign-in { a href="/sign-in?back=/" { (crate::views::phone::SIGN_IN_AGAIN) } ": answering needs a sign-in in the last 14 days." },
            CardAnswer::Nothing => p.fine { "Nothing about this case can be answered on yet." },
            CardAnswer::Forms { subject, csrf, request_id } => {
                p.check-q { (your) (subject.question()) }
                form.answer-form.check-right method="post" action="/answers" {
                    (crate::views::phone::hidden_subject(subject, csrf, request_id))
                    input type="hidden" name="answer" value="right";
                    input type="hidden" name="back" value="today";
                    p.answer-records { (subject.records_right()) " " (crate::views::phone::ONLY_A_LABEL) }
                    button.button.wide.answer-right type="submit" { (line_mark(Tone::Ok)) "This was right" }
                }
                p.answer-other.check-wrong {
                    a.button.wide.answer-wrong href=(format!("/cases/{}/wrong?shown={}&back=today", subject.case_id, subject.shown_sha256)) { (line_mark(Tone::Bad)) "This was wrong" }
                }
                p.fine { (crate::views::phone::counting_words(counting)) }
            }
        }
    }
}

/// How far each kind of closing is: one plain line each, and the switches in a fold. Nothing for
/// a manager that does not send `checks.classes`.
pub fn render_progress(checks: &ChecksReading, counting: Counting) -> Markup {
    let ChecksReading::Reported(p) = checks else { return html! {} };
    if p.classes.is_empty() {
        return html! {};
    }
    html! {
        section.card.closing-progress #closing-progress aria-label="How far is each kind of closing" {
            header.card-head { h2 { "How far is each kind of closing" } p.card-sub { (STILL_IN_PRACTICE) } }
            ul.progress-lines { @for k in &p.classes { li { (line_mark(if k.braked { Tone::Warn } else { Tone::Info })) (progress_line(k)) } } }
            (fold(None, "What these numbers count", progress_detail(p, counting)))
        }
    }
}

fn n(v: Option<u64>) -> String {
    v.map_or_else(|| "not known".to_owned(), |n| n.to_string())
}

/// "Closing cases nobody looked at after a day: 42 of 100 confirmed, 3 disagreements; checked by
/// you 5, by the coordinator 37; still in practice."
pub fn progress_line(k: &ClassProgress) -> String {
    let disagreements = match k.disagreements {
        Some(1) => "1 disagreement".to_owned(),
        Some(d) => format!("{d} disagreements"),
        None => "disagreements not known".to_owned(),
    };
    let mut line = format!(
        "{}: {} of {} confirmed, {disagreements}; checked by you {}, by the coordinator {}; still in practice",
        class_heading(k.class.as_deref()),
        n(k.confirmed),
        n(k.needed),
        n(k.by_owner),
        n(k.by_coordinator),
    );
    if k.braked {
        line.push_str("; the coordinator's checks are on hold");
    }
    line.push('.');
    line
}

fn progress_detail(p: &PersonChecks, counting: Counting) -> Markup {
    let yours = match counting {
        Counting::Counted => "recorded and counted: on a case the daily sample drew, your \"right\" counts as confirmed",
        Counting::NotCounted => "recorded; your \"right\" is not counted as confirmed until you say so",
        Counting::NotSaid => "recorded, not counted",
    };
    let theirs = match p.count_coordinator {
        Some(true) => "recorded and counted, only for closing cases nobody looked at after a day, and only while no hold is on",
        Some(false) => "recorded, not counted",
        None => "not known",
    };
    html! {
        p { "Confirmed: a check that agrees with closing a case the daily sample picked at random. A case someone chose to check is not counted as confirmed." }
        p { "A disagreement always counts against that kind of closing, whoever gave it: it starts its time in practice again." }
        ul {
            li { "Your checks: " (yours) "." }
            li { "The coordinator's checks: " (theirs) "." }
        }
        @for k in &p.classes {
            @let (owner, coord) = k.not_counted;
            @if owner.unwrap_or(0) > 0 || coord.unwrap_or(0) > 0 {
                p.fine { (class_heading(k.class.as_deref())) ": agreements not counted (a switch off or a hold): yours " (n(owner)) ", the coordinator's " (n(coord)) "." }
            }
            @if let Some(w) = &k.words { p.fine { "The manager's own words: " code.wrap { (safe_text(w, crate::checks_reading::WORDS_CHARS)) } } }
        }
        @if let Some(code) = &p.health_error { p.fine { "The manager could not read all of its own checks: " code { (code) } "." } }
        p.fine { "Leaving practice is your own decision. This build does not offer it, and nothing here moves a kind of closing out of practice." }
    }
}
