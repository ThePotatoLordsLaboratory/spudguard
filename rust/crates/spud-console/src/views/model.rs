//! The Model page of both consoles (`/model`): is the reviewing model working now, can it be
//! trusted, what has it answered, and what is it not asked. Four sections in that order, each
//! opening with a status in words with its drawn mark and one plain sentence, then its facts;
//! then a fold with the five rules the model works under. The facts and words come from
//! [`crate::model`]; this module only draws them.

use maud::{Markup, html};

use super::{badge, fold, line_mark, models};
use crate::logic::Tone;
use crate::model::{EXPLAINER, Fact, LineRow, ModelPage, Part, Value};

fn value(v: &Value) -> Markup {
    match v {
        Value::Count(n, after) => html! { data.num value=(n) { (n) } @if !after.is_empty() { " " (after) } },
        Value::Text(t) => html! { (t) },
        Value::Code(c) => html! { code { (c) } },
        Value::Judged(holds, text) => html! {
            @match holds {
                Some(true) => (badge(Tone::Ok, "Pass")),
                Some(false) => (badge(Tone::Bad, "Fail")),
                None => (badge(Tone::Unknown, "Not measured yet")),
            }
            ": " (text)
        },
        Value::NotKnown(why) => html! { span.not-known { "not known" } @if !why.is_empty() { ": " (why) } },
    }
}

fn fact(f: &Fact) -> Markup {
    html! {
        div.model-fact {
            dt { (f.what) }
            dd {
                (value(&f.value))
                @if !f.since.is_empty() { " " span.fact-since { "· " (f.since) } }
                @if let Some(c) = &f.change { span.fact-change { (c) } }
            }
        }
    }
}

/// The other model lines' rows: each a word with its mark and one sentence; then a fold each
/// with their details, closed.
fn lines(p: &Part) -> Markup {
    let line = |l: &LineRow| html! {
        li class={ "model-line " (l.tone.class()) } id={ "model-" (p.key) "-" (l.key) } {
            strong { (l.label) ": " } span class={ "status " (l.tone.class()) } { (line_mark(l.tone)) (l.word) } ". " (l.sentence)
        }
    };
    html! {
        @if !p.lines.is_empty() {
            ul.model-lines { @for l in &p.lines { (line(l)) } }
            @for l in &p.lines {
                @if let Some((title, groups)) = &l.fold {
                    (fold(Some(&format!("model-{}-{}-more", p.key, l.key)), title, html! {
                        @for g in groups {
                            @if !g.title.is_empty() { h3 { (g.title) } }
                            dl.model-facts { @for f in &g.facts { (fact(f)) } }
                        }
                        @for c in &l.codes { p.fine { (c) } }
                    }))
                }
            }
        }
    }
}

fn part(p: &Part) -> Markup {
    html! {
        section.card.model-part id={ "model-" (p.key) } aria-labelledby={ "model-" (p.key) "-h" } {
            h2 id={ "model-" (p.key) "-h" } { (p.title) }
            p.model-say { span class={ "status " (p.tone.class()) } { (line_mark(p.tone)) (p.word) } ". " (p.sentence) }
            (lines(p))
            @for g in &p.groups {
                @if !g.title.is_empty() { h3 { (g.title) } }
                dl.model-facts { @for f in &g.facts { (fact(f)) } }
            }
            @for n in p.notes.iter().filter(|n| !n.is_empty()) { p.fine { (n) } }
            @if let Some(code) = &p.code { p.fine { "The manager's code for this: " code { (code) } } }
        }
    }
}

/// The page body.
pub fn render(page: &ModelPage) -> Markup {
    html! {
        @for p in &page.parts { (part(p)) }
        (fold(Some("model-rules"), "What the model may and may not do", html! {
            ol.model-rules { @for s in EXPLAINER { li { (s) } } }
        }))
        // The offline console's saved record: which setup does each job, and how each was checked.
        @if let Some(setups) = &page.setups { (models::render_setups(setups, page.now)) }
    }
}
