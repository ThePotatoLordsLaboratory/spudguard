//! Today and Needs you on the offline console (exported files, a shadow replay, demo fixtures).
//!
//! The offline console reads what the old home page read ([`HomeInput`]): the status record
//! (`/api/v1/overview`: health age and state, `production_automatic_response`), the cases
//! waiting for review, the suggested fixes waiting for a decision, the sensor report and the
//! AI model record. It keeps that page's verdicts (`home::build`), so the five lines and the
//! old three answers never disagree; the old page follows the five lines, unchanged.

use maud::{Markup, html};
use serde_json::Value as Json;

use super::home::{self, CaseList, EVIDENCE_REVIEW_CASES, EVIDENCE_STATUS, HomeInput, HomeModel, Verdict};
use super::needs_you::{Need, NeedList, Rank};
use super::today::{Figure, Line, TodayParts, counted, render_lines};
use super::{safe_text, sensors};
use crate::logic::{Tone, format_age};
use crate::sources::Reading;

/// The status record's age in words, or why it is not known.
fn status_since(input: &HomeInput<'_>) -> String {
    let h = input.status.get("health");
    match h.and_then(|h| h.get("snapshot_age_seconds")).and_then(Json::as_f64) {
        Some(age) => format!("status record {}", format_age(Some(age))),
        None => "status record of unknown age".to_owned(),
    }
}

fn word(v: Verdict, good: &str) -> &str {
    match v {
        Verdict::Good => good,
        Verdict::Unknown => "Can't tell",
        Verdict::Attention => "Needs a look",
        Verdict::Problem => "Problem",
    }
}

fn link_of(c: &home::Claim, fallback: (&'static str, &'static str)) -> (String, String) {
    c.evidence.first().map_or_else(|| (fallback.0.to_owned(), fallback.1.to_owned()), |l| (l.label.clone(), l.href.clone()))
}

fn line_from(key: &'static str, c: &home::Claim, good: &str, figure: Figure, fallback: (&'static str, &'static str)) -> Line {
    let link = link_of(c, fallback);
    let sentence = format!("{}.", c.headline.trim_end_matches('.'));
    Line::new(key, c.verdict.tone(), word(c.verdict, good), &sentence, figure, (&link.0, &link.1))
}

/// Everything that waits, from the offline sources. `review` is the list of cases waiting for
/// review (read with a larger page than the home page's three).
pub fn needs(input: &HomeInput<'_>, review: &Reading<CaseList>) -> NeedList {
    let mut items = Vec::new();
    let mut gaps = Vec::new();
    match review {
        Reading::Available(list) => {
            for r in &list.rows {
                let (rank, short) = match r.severity {
                    Some("critical") => (Rank::Critical, ("critical case", "critical cases")),
                    Some("high") => (Rank::High, ("high case", "high cases")),
                    _ => (Rank::KeptOpen, ("case to review", "cases to review")),
                };
                let href = if input.case_links { format!("/cases/{}", r.event.as_str()) } else { EVIDENCE_REVIEW_CASES.to_owned() };
                items.push(Need {
                    rank,
                    at: None,
                    what: r.severity.map_or_else(|| "A case of unknown severity waits for your review".to_owned(), |s| format!("A {s} case waits for your review")),
                    detail: r.description.clone().map(super::needs_you::Said::watched),
                    machine: "Not in the case list; open the case".into(),
                    when: Some("Not recorded in the case list".into()),
                    why: "The model finished its report; a person has to judge it.".into(),
                    code: "needs_review".into(),
                    link: ((if input.case_links { "Open the case" } else { "The list, as data" }).into(), href),
                    short,
                    weight: 1,
                });
            }
            match list.total {
                Some(total) if total > list.rows.len() as u64 => {
                    let rest = total - list.rows.len() as u64;
                    items.push(Need {
                        rank: Rank::KeptOpen, at: None, what: format!("{rest} more cases wait for your review"), detail: None,
                        machine: "Several".into(), when: None, why: "The same reason as the cases above.".into(), code: "more".into(),
                        link: ("All cases".into(), home::CASE_LIST_PATH.into()), short: ("case to review", "cases to review"), weight: rest,
                    });
                }
                Some(_) => {}
                None => gaps.push("the case store did not say how many cases wait for review".into()),
            }
        }
        Reading::Unavailable(why) => gaps.push(format!("cases waiting for review: {}", why.plain().trim_end_matches('.').to_lowercase())),
    }
    match input.pending {
        Reading::Available(list) => {
            for p in list {
                let href = if input.case_links { format!("/cases/{}", p.event.as_str()) } else { EVIDENCE_REVIEW_CASES.to_owned() };
                items.push(Need {
                    rank: Rank::Mismatch, at: None, what: "A suggested fix waits for your decision".into(),
                    detail: Some(super::needs_you::Said::watched(safe_text(&p.summary, 160))), machine: "See the case".into(), when: None,
                    why: "Nothing is changed until you decide, on the approval page.".into(), code: "fix_waiting".into(),
                    link: ("Open the case".into(), href), short: ("fix waiting", "fixes waiting"), weight: 1,
                });
            }
        }
        Reading::Unavailable(why) => gaps.push(format!("suggested fixes: {}", why.plain().trim_end_matches('.').to_lowercase())),
    }
    match input.sensors {
        Reading::Available(report) => {
            for s in &report.sensors {
                let (rank, what, why, code) = match sensors::assess(s, input.now) {
                    sensors::Liveness::Silent => (Rank::Blind, "is silent", "It missed many check-ins, so its machine is not watched.", "silent"),
                    sensors::Liveness::Late => (Rank::Mismatch, "is late", "It missed several check-ins.", "late"),
                    sensors::Liveness::Stalled => (Rank::Mismatch, "is stuck", "It answers, but reads nothing new.", "stalled"),
                    _ => continue,
                };
                items.push(Need {
                    rank, at: s.last_seen, what: format!("The sensor {} {what}", safe_text(&s.label, 40)), detail: None,
                    machine: safe_text(&s.host, 48), when: None, why: why.into(), code: code.into(),
                    link: ("Sensors".into(), "/sensors".into()), short: ("sensor not seeing", "sensors not seeing"), weight: 1,
                });
            }
        }
        Reading::Unavailable(why) => gaps.push(format!("sensors: {}", why.plain().trim_end_matches('.').to_lowercase())),
    }
    NeedList::new(items, gaps, input.now)
}

/// The five lines, from the home page's own verdicts.
pub fn lines(input: &HomeInput<'_>, model: &HomeModel, needs: &NeedList) -> Vec<Line> {
    let since = status_since(input);
    let problems = model.wrong.reasons.len() as u64;
    let wrong_fig = if model.wrong.verdict == Verdict::Unknown {
        Figure::unknown("problems found in health, sensor and model checks", &since)
    } else {
        Figure::count(problems, "problems found in health, sensor and model checks", &since)
    };
    let wrong = line_from("wrong", &model.wrong, "Nothing wrong", wrong_fig, ("Health checklist", "#checklist"));

    let counts = "things waiting for you, one per case or condition";
    let need = match (needs.total(), needs.complete()) {
        (0, true) => Line::new("needs", Tone::Ok, "Nothing waits", "No case, fix or sensor waits for you.", Figure::count(0, counts, "read just now"), ("Needs you", "/needs-you")),
        (0, false) => Line::new("needs", Tone::Unknown, "Can't tell", &format!("Not read: {}.", needs.gaps.first().map_or("", String::as_str)), Figure::unknown(counts, "read just now"), ("Needs you", "/needs-you")),
        (n, complete) => {
            let value = if complete { n.to_string() } else { format!("at least {n}") };
            let tail = if complete { "" } else { "; the list may be short" };
            Line::new("needs", Tone::Warn, &counted(n, "needs you", "need you"), &format!("{}{tail}.", capitalise(&needs.summary(if complete { 3 } else { 1 }))), Figure::text(&value, counts, "read just now"), ("Needs you", "/needs-you"))
        }
    };

    let decided = match model.auto_response_off {
        Some(true) => Line::new("decided", Tone::Info, "Nothing alone", "Automatic response is off: nothing is done without you.", Figure::text("Off", "automatic response", &since), ("Status record", EVIDENCE_STATUS)),
        Some(false) => Line::new("decided", Tone::Bad, "Acting alone", "The status record says the system may act on its own.", Figure::text("On", "automatic response", &since), ("Status record", EVIDENCE_STATUS)),
        None => Line::new("decided", Tone::Unknown, "Can't tell", "The status record does not say whether it acts alone.", Figure::unknown("automatic response", &since), ("Status record", EVIDENCE_STATUS)),
    };

    let sensors_claim = home::sensors_claim(input);
    let alive_fig = match input.sensors {
        Reading::Available(r) if !r.sensors.is_empty() => {
            let t = sensors::tally(r, input.now);
            Figure::text(&format!("{} of {}", t.reporting, t.total), "sensors checking in on time", &format!("sensor report {}", format_age(Some(input.now - r.generated_at))))
        }
        _ => Figure::unknown("sensors checking in on time", "no sensor report"),
    };
    let alive = line_from("alive", &sensors_claim, "All alive", alive_fig, ("Sensors", "/sensors"));

    let models_claim = home::models_claim(input);
    let model_fig = match input.models {
        Reading::Available(m) => Figure::count(m.roles.len() as u64, "AI jobs with a setup in charge", &format!("model record {}", format_age(Some(input.now - m.generated_at)))),
        Reading::Unavailable(_) => Figure::unknown("AI jobs with a setup in charge", "no model record"),
    };
    let model_line = line_from("model", &models_claim, "Tested", model_fig, ("Model", "/model"));
    vec![wrong, need, decided, alive, model_line]
}

fn capitalise(text: &str) -> String {
    let mut c = text.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().collect::<String>() + c.as_str())
}

/// Today's body: the five lines, then the old home page as it was.
pub fn render_today(input: &HomeInput<'_>, review: &Reading<CaseList>, details: Markup) -> Markup {
    let model = home::build(input);
    let needs = needs(input, review);
    html! {
        (render_lines(&lines(input, &model, &needs)))
        section.today-more aria-label="In more detail" {
            (home::render_home(input, details))
        }
    }
}

/// Today's body in two parts, for the Overview (Wave 30E): the five lines and, in more detail, the
/// fail-safe line, the three claims and what waits; then the health checklist, "More detail" and
/// `details`. Nothing of [`render_today`] is left out; the second part is placed lower down.
pub fn today_parts(input: &HomeInput<'_>, review: &Reading<CaseList>, details: Markup) -> TodayParts {
    let model = home::build(input);
    let needs = needs(input, review);
    let (first, rest) = home::render_home_parts(input, details);
    TodayParts {
        primary: html! {
            (render_lines(&lines(input, &model, &needs)))
            section.today-more aria-label="In more detail" { (first) }
        },
        details: rest,
    }
}
