//! The live console's mode marker: one short word beside the name in the header ("Trial" for a
//! manager on trial), with its drawn mark, that opens one short explanation of what the mode
//! means and what is and is not happening for real (`UI-DESIGN.md` section 3, "The trial
//! marker"). It replaces the two-line banner every live page used to open with; the banner's
//! sentence about this console ([`crate::live::READ_ONLY`]) is kept unless the console
//! has separately configured actions to explain.
//!
//! The owner calls the manager's state a trial: the word "shadow" is not shown, except as the
//! stored code inside the explanation.

use maud::{Markup, html};

use super::{line_mark, safe_text};
use crate::live::{ActionsReading, ClosingMode, ClosingReading, LiveReading, Overview};
use crate::logic::Tone;

/// The manager's mode code for a manager on trial.
pub const TRIAL_CODE: &str = "shadow_live";

/// One line of what is and is not happening for real.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealLine {
    /// What it is about ("Phone messages").
    pub what: &'static str,
    /// Its state in words.
    pub words: String,
    /// Whether it happens for real.
    pub real: Option<bool>,
}

/// The marker as a page draws it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeMarker {
    /// The word beside the name: "Trial", or "Unknown" when the mode cannot be told.
    pub word: &'static str,
    /// Its tone (its drawn mark).
    pub tone: Tone,
    /// What the mode means, in one or two sentences.
    pub meaning: String,
    /// What is and is not happening for real, when the health record says.
    pub real: Vec<RealLine>,
    /// The stored code, shown in the explanation only.
    pub code: Option<String>,
}

fn switch(what: &'static str, value: Option<&str>, off: &str, on: &str) -> RealLine {
    match value {
        None => RealLine { what, words: "not said by the manager".into(), real: None },
        Some("none") => RealLine { what, words: off.into(), real: Some(false) },
        Some(_) => RealLine { what, words: on.into(), real: Some(true) },
    }
}

impl ModeMarker {
    /// The marker for a manager's health record, as read.
    pub fn from_health(health: &LiveReading<Overview>) -> Self {
        let unknown = |meaning: &str, code: Option<String>| ModeMarker {
            word: "Unknown",
            tone: Tone::Unknown,
            meaning: meaning.to_owned(),
            real: Vec::new(),
            code,
        };
        let o = match health {
            LiveReading::Available(o) => o,
            LiveReading::Busy => {
                return unknown("The manager was writing its health record, so its mode is not known on this page. Reload in a moment.", None);
            }
            LiveReading::Unavailable(code) => {
                return unknown("The manager's health record could not be read, so its mode is not known.", Some((*code).to_owned()));
            }
        };
        let stale = if o.is_live() { "" } else { " Its last health record is old, so this may have changed." };
        match o.mode.as_deref() {
            Some(TRIAL_CODE) => ModeMarker {
                word: "Trial",
                tone: Tone::Info,
                meaning: format!(
                    "The manager is on trial. It reads every input, builds cases and decides what it would do, and it records those decisions. It acts for real only where a line below says so.{stale}"
                ),
                real: real_lines(o),
                code: Some(TRIAL_CODE.to_owned()),
            },
            Some(other) => unknown(
                &format!("The manager reports a mode this console has no words for, so what it does for real is not known here.{stale}"),
                Some(safe_text(other, 40)),
            ),
            None => unknown(&format!("The manager's health record does not say its mode.{stale}"), None),
        }
    }

    /// The marker when no manager is connected.
    pub fn not_connected() -> Self {
        ModeMarker {
            word: "Unknown",
            tone: Tone::Unknown,
            meaning: "No manager is connected to this console, so its mode is not known.".into(),
            real: Vec::new(),
            code: None,
        }
    }

    /// The marker when the health record was not read in time for the page.
    pub fn not_read() -> Self {
        ModeMarker {
            word: "Unknown",
            tone: Tone::Unknown,
            meaning: "The console could not read the manager's health record in time, so its mode is not known on this page. Reload in a moment.".into(),
            real: Vec::new(),
            code: None,
        }
    }

    /// The marker in the header: a fold whose closed line is the word, and whose body explains it.
    pub fn render(&self) -> Markup {
        self.render_with_controls(false)
    }

    pub(super) fn render_with_controls(&self, enabled: bool) -> Markup {
        let explanation = if enabled {
            "Viewing the manager’s state does not change it. Separately enabled controls can send requests or save settings."
        } else {
            crate::live::READ_ONLY
        };
        html! {
            details.mode-marker id="mode" {
                summary class={ "mode-word " (self.tone.class()) } aria-label={ "Mode: " (self.word) ". What this means" } {
                    (line_mark(self.tone)) (self.word)
                }
                div.mode-body {
                    p { strong { (self.word) "." } " " (self.meaning) }
                    @if !self.real.is_empty() {
                        p.mode-real-head { "What happens for real:" }
                        ul.mode-real {
                            @for l in &self.real {
                                // Never good: the marker says what happens, and judges nothing. On a page
                                // that shows no good news, its own lines must not look like some.
                                @let tone = match l.real { Some(true) => Tone::Warn, Some(false) => Tone::Info, None => Tone::Unknown };
                                li class=(tone.class()) { (line_mark(tone)) (l.what) ": " (l.words) "." }
                            }
                        }
                    }
                    p { strong { "This console." } " " (explanation) }
                    @if let Some(c) = &self.code { p.fine { "Stored code: " code { (c) } } }
                }
            }
        }
    }
}

/// What is and is not happening for real, from the record's switches and its closing and action
/// reports.
fn real_lines(o: &Overview) -> Vec<RealLine> {
    let mut out = vec![
        switch("Phone messages", o.publication.as_deref(), "not sent; they wait in the outbox", "sent"),
        switch("Model review", o.model.as_deref(), "off", "on; its answers are advice and decide nothing by themselves"),
        switch("Changes to your machines", o.execution.as_deref(), "none are made", "on"),
    ];
    match &o.closing {
        ClosingReading::Reported(c) => out.push(match &c.mode {
            ClosingMode::Off => RealLine { what: "Closing cases without you", words: "off".into(), real: Some(false) },
            ClosingMode::Shadow => RealLine {
                what: "Closing cases without you",
                words: "in trial only; each decision is recorded and no case ends differently".into(),
                real: Some(false),
            },
            ClosingMode::Unknown(_) => RealLine { what: "Closing cases without you", words: "in a mode this console has no words for".into(), real: None },
        }),
        ClosingReading::Unreadable => out.push(RealLine { what: "Closing cases without you", words: "not readable in the health record".into(), real: None }),
        ClosingReading::Absent => {}
    }
    match &o.actions {
        ActionsReading::Off => out.push(RealLine { what: "Actions such as blocking an address", words: "off".into(), real: Some(false) }),
        ActionsReading::Reported { .. } => out.push(RealLine {
            what: "Actions such as blocking an address",
            words: "in trial only; what it would do is recorded and nothing is done".into(),
            real: Some(false),
        }),
        ActionsReading::Unreadable => out.push(RealLine { what: "Actions such as blocking an address", words: "not readable in the health record".into(), real: None }),
        ActionsReading::Absent => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overview(health: serde_json::Value) -> LiveReading<Overview> {
        LiveReading::Available(Overview::from_health(&health, 1_700_000_200.0))
    }

    #[test]
    fn a_manager_on_trial_is_marked_trial_and_says_what_is_real() {
        let m = ModeMarker::from_health(&overview(serde_json::json!({
            "generated_at": 1_700_000_190.0, "mode": "shadow_live", "publication": "none", "model": "gate", "execution": "none",
            "closing": {"mode": "shadow", "classes": {}}, "actions": {"mode": "off"},
        })));
        assert_eq!((m.word, m.tone), ("Trial", Tone::Info));
        let html = m.render().into_string();
        assert!(html.contains("Phone messages: not sent; they wait in the outbox."));
        assert!(html.contains("Model review: on; its answers are advice"));
        assert!(html.contains("Changes to your machines: none are made."));
        assert!(html.contains("Closing cases without you: in trial only"));
        assert!(html.contains("Actions such as blocking an address: off."));
        assert!(html.contains("Stored code: <code>shadow_live</code>"));
        assert_eq!(html.matches(crate::live::READ_ONLY).count(), 1);
        // What is off is information: no line of the marker is drawn as good.
        assert_eq!(html.matches("<li class=\"tone-info\">").count(), 4, "{html}");
        assert!(!html.contains("tone-ok") && !html.contains("mark-ok"), "{html}");
        // No one reads the word "shadow" outside the stored code.
        let outside_code = html.replace("<code>shadow_live</code>", "");
        assert!(!outside_code.to_lowercase().contains("shadow"), "{outside_code}");
    }

    #[test]
    fn a_mode_that_cannot_be_told_is_unknown_never_trial() {
        for (reading, code) in [
            (LiveReading::Busy, None),
            (LiveReading::Unavailable("health_unreadable"), Some("health_unreadable")),
            (overview(serde_json::json!({"generated_at": 1_700_000_190.0, "mode": "something_new"})), Some("something_new")),
            (overview(serde_json::json!({"generated_at": 1_700_000_190.0})), None),
        ] {
            let m = ModeMarker::from_health(&reading);
            assert_eq!((m.word, m.tone, m.code.as_deref()), ("Unknown", Tone::Unknown, code), "{reading:?}");
            assert!(m.real.is_empty());
        }
        let old = ModeMarker::from_health(&overview(serde_json::json!({"generated_at": 1_699_990_000.0, "mode": "shadow_live"})));
        assert!(old.word == "Trial" && old.meaning.contains("Its last health record is old"));
        for m in [ModeMarker::not_connected(), ModeMarker::not_read()] {
            assert!((m.word, m.tone) == ("Unknown", Tone::Unknown) && m.real.is_empty() && m.code.is_none());
        }
    }
}
