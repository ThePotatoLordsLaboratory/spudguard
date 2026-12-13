//! The readiness checklist on the Overview (Wave 26C): what a site needs before it leans on
//! SpudGuard, each item marked from what this console can see, and the two containment stages
//! honestly on hold. It is a fold, closed by default; the Settings page links to it.
//!
//! An item this console cannot see is "Check yourself", never "Done". Stages A3 and A4 are
//! always HOLD here: they qualify only on the owner's own hardware and range, and nothing this
//! console reads can say they did.

use maud::{Markup, html};

use super::badge;
use super::charts::FleetMarks;
use crate::blackbox::BlackboxReading;
use crate::logic::Tone;

/// Where the checklist is.
pub const CHECKLIST_ANCHOR: &str = "/#readiness-checklist";

/// What the checklist is marked from.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChecklistFacts<'a> {
    /// How the sensors are doing, when known.
    pub marks: Option<FleetMarks>,
    /// The black boxes, when the manager's record could be read.
    pub blackbox: Option<&'a BlackboxReading>,
    /// Admin settings are set up on this console.
    pub admin_set_up: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    Done,
    Look,
    Unknown,
    Hold,
}

fn mark(m: Mark) -> Markup {
    match m {
        Mark::Done => badge(Tone::Ok, "Done"),
        Mark::Look => badge(Tone::Warn, "Look"),
        Mark::Unknown => badge(Tone::Unknown, "Check yourself"),
        Mark::Hold => badge(Tone::Info, "HOLD"),
    }
}

/// The items, marked.
fn items(f: &ChecklistFacts<'_>) -> Vec<(Mark, &'static str, &'static str)> {
    let sensors = match f.marks {
        Some(m) if m.ok > 0 && m.bad == 0 && m.look == 0 && m.unknown == 0 => Mark::Done,
        Some(m) if m.ok + m.bad + m.look > 0 => Mark::Look,
        _ => Mark::Unknown,
    };
    let boxes = match f.blackbox {
        Some(b) if b.reported && !b.rows.is_empty() && b.rows.iter().all(|r| r.state.as_deref() == Some("recording")) => Mark::Done,
        Some(b) if b.any() => Mark::Look,
        _ => Mark::Unknown,
    };
    let inspected = match f.blackbox.and_then(|b| b.last_audit.as_ref()) {
        Some(a) if a.status.as_deref() == Some("clean") && a.chain_ok == Some(true) => Mark::Done,
        Some(_) => Mark::Look,
        None => Mark::Unknown,
    };
    vec![
        (sensors, "Every sensor reports", "Each machine's sensor sent a record within its silence limit."),
        (boxes, "Every black box records", "Each sensor's recorder is on and has room."),
        (inspected, "A black box was inspected and came back clean", "A random inspection checked a recording's seal and chain."),
        (if f.admin_set_up { Mark::Done } else { Mark::Unknown }, "The admin unlock is set up", "Changes from this console wait for it."),
        (Mark::Unknown, "A test notification reached your phone", "Send one from Settings and look at the phone: a provider's yes is not delivery."),
        (Mark::Unknown, "A backup was restored once", "A restore you tried is the only proof a backup works."),
        (Mark::Hold, "Stage A3: approvals signed by a hardware key (FIDO2)", "Built; it qualifies only with your own keys. Until then no action is carried out by SpudGuard."),
        (Mark::Hold, "Stage A4: containment drills on an isolated range", "Built; it qualifies only on your own disposable guest and test network. Until then every action is advice."),
    ]
}

/// The checklist, as a fold.
pub fn checklist(f: &ChecklistFacts<'_>) -> Markup {
    let list = items(f);
    let done = list.iter().filter(|(m, ..)| *m == Mark::Done).count();
    html! {
        details.fold.ready-list id="readiness-checklist" {
            summary { "Readiness checklist " span.count { "(" (done) " of " (list.len()) " done)" } }
            div.fold-body {
                ul.ready-items {
                    @for (m, title, why) in &list {
                        li { (mark(*m)) " " strong { (title) } br; span.small { (why) } }
                    }
                }
                p.fine { "Marked from what this console can read now. \u{201c}Check yourself\u{201d} is something it cannot see; HOLD is a stage that stays off until you qualify it on your own hardware." }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a3_and_a4_are_always_on_hold_and_nothing_unseen_is_done() {
        let all_good = FleetMarks { ok: 3, look: 0, bad: 0, unknown: 0 };
        let html = checklist(&ChecklistFacts { marks: Some(all_good), blackbox: None, admin_set_up: true }).into_string();
        assert_eq!(html.matches(">HOLD<").count(), 2);
        assert!(html.contains("Stage A3") && html.contains("Stage A4") && html.contains("(2 of 8 done)"));
        assert!(html.contains("id=\"readiness-checklist\"") && !html.contains("<details class=\"fold ready-list\" id=\"readiness-checklist\" open"));
        let nothing = checklist(&ChecklistFacts::default()).into_string();
        assert!(nothing.contains("(0 of 8 done)"));
    }
}
