//! The Playbooks page: the sixteen compiled scenario playbooks as the manager's response lines
//! read them, the custom pack that was asked for (and what it would change), and the forms that
//! preview and ask for one.
//!
//! A custom pack may only tighten what is compiled: raise a severity floor, take a class of
//! action away, make line 4 ask the owner, or add a scenario that is advice only. The page never
//! runs anything and a pack gives no line the power to act: it is advice the manager reads. A
//! pack's text comes from a person's file, so every word of it is drawn as escaped text.

use maud::{Markup, html};
use spud_response::scenario_playbooks::custom::{EffectivePlaybookSet, PlaybookDiffReport, ScenarioChange, ScenarioDiff};
use spud_response::scenario_playbooks::{ResponseLine, ScenarioPlaybook, catalogue};

use super::desk::{Desk, asked_line};
use super::{badge, line_mark, notice, safe_text};
use crate::logic::Tone;
use crate::playbooks::{MAX_PACK_BYTES, PackFormat};

/// Where the custom pack's card is.
pub const PACK_ANCHOR: &str = "/playbooks#custom-pack";
/// What a playbook may do in this release, said on the page and on every scenario (Wave 30E):
/// the playbooks' own execution only. Notifications, trials and the manager's other features keep
/// their own states.
pub const WATCH_ONLY: &str = "Watch-only in v1.0.0";
/// The longest text of a pack drawn in one piece.
const TEXT_CHARS: usize = 160;

/// A code as words: `block_address` is "block address".
pub fn code_words(code: &str) -> String {
    safe_text(&code.replace('_', " "), 80)
}

/// The custom pack as the page knows it.
#[derive(Clone, Debug)]
pub enum PackNow<'a> {
    /// None was asked for, or its removal was.
    None,
    /// Whether one was asked for could not be read.
    NotKnown,
    /// One was asked for.
    Asked {
        /// Its name.
        name: &'a str,
        /// The digest of its kept file.
        sha256: &'a str,
        /// When it was asked for.
        at: i64,
        /// Its kept copy, validated again now, with what it changes; or the code of why not.
        kept: Result<(&'a EffectivePlaybookSet, &'a PlaybookDiffReport), &'static str>,
    },
}

/// What the page is drawn from.
#[derive(Clone, Debug)]
pub struct PlaybooksPage<'a> {
    /// Who looks.
    pub desk: Desk<'a>,
    /// The custom pack.
    pub pack: PackNow<'a>,
    /// Whether this console has an owner-only folder to keep a pack in.
    pub can_keep: bool,
}

impl PlaybooksPage<'_> {
    fn kept(&self) -> Option<(&EffectivePlaybookSet, &PlaybookDiffReport)> {
        match &self.pack {
            PackNow::Asked { kept: Ok((set, diff)), .. } => Some((set, diff)),
            _ => None,
        }
    }
}

fn classes(codes: &[&str]) -> Markup {
    html! {
        ul.cls {
            @if codes.is_empty() { li.none { "None" } }
            @for code in codes { li { (code_words(code)) } }
        }
    }
}

fn change_badge(change: &ScenarioChange) -> Markup {
    match change {
        ScenarioChange::Unchanged => html! {},
        ScenarioChange::Disabled => badge(Tone::Unknown, "Switched off by the pack"),
        ScenarioChange::Tightened(_) => badge(Tone::Info, "Tightened by the pack"),
        ScenarioChange::AdvisoryAdded => badge(Tone::Info, "Added by the pack: advice only"),
    }
}

fn changes(change: &ScenarioChange) -> Markup {
    html! {
        @if let ScenarioChange::Tightened(fields) = change {
            ul.changes {
                @for f in fields {
                    li { (line_mark(Tone::Info)) strong { (code_words(f.field)) } ": " (safe_text(&f.from, TEXT_CHARS)) " \u{2192} " (safe_text(&f.to, TEXT_CHARS)) }
                }
            }
        }
    }
}

fn list(title: &str, items: &[&str]) -> Markup {
    html! {
        @if !items.is_empty() {
            h4 { (title) }
            ul.ev-list { @for item in items { li { (safe_text(item, 300)) } } }
        }
    }
}

/// One compiled scenario, as it is in force with the pack (when one is kept).
fn scenario(p: &ScenarioPlaybook, set: Option<&EffectivePlaybookSet>, diff: Option<&ScenarioDiff>) -> Markup {
    let e = set.and_then(|s| s.by_id(p.id));
    let enabled = e.is_none_or(|e| e.enabled());
    let floor = e.map_or(p.severity_floor, |e| e.severity_floor());
    let mode = e.map_or(p.line4_yolo.mode, |e| e.yolo_mode());
    let line = |line: ResponseLine, compiled: &[spud_response::auto::ActionClass]| -> Vec<&'static str> {
        e.map_or(compiled, |e| e.permitted(line)).iter().map(|c| c.code()).collect()
    };
    let stops: Vec<&str> = p.line4_yolo.hard_stops.iter().map(|s| s.code()).collect();
    html! {
        li.sc.off[!enabled] id={ "sc-" (p.code) } {
            div.sc-head {
                h3 { (p.title) }
                span.status.tone-info { "From " (floor.as_str()) " severity" }
            }
            p.sc-code { code { (p.code) } " \u{b7} version " (p.version) @if let Some(d) = diff { " " (change_badge(&d.change)) } }
            @if !enabled { p.small { "This scenario is switched off. The rules below are shown for reference." } }
            @if let Some(d) = diff { (changes(&d.change)) }
            p.sc-limit { (badge(Tone::Info, WATCH_ONLY)) }
            dl.sc-lines {
                div {
                    dt { "Line 2 (Investigator) may suggest" }
                    dd { (classes(&line(ResponseLine::Line2Investigator, p.line2.may_propose))) }
                }
                div {
                    dt { "Line 3 (Reviewer) may approve" }
                    dd { (classes(&line(ResponseLine::Line3ActionReviewer, p.line3.permitted))) }
                }
                div {
                    dt { "Approval policy" }
                    dd {
                        p.small { "Line 4: " (code_words(mode.code())) }
                        (classes(&line(ResponseLine::Line4AutonomousYolo, p.line4_yolo.permitted)))
                    }
                }
            }
            details.fold {
                summary { "Signals, checks and hard stops" }
                div.fold-body {
                    h4 { "Signals that lead here" }
                    (classes(p.trigger_signals))
                    (list("What must also be true", p.required_corroboration))
                    (list("Harmless things that look the same", p.lookalike_disqualifiers))
                    (list("What line 2 looks at", p.line2.checks))
                    (list("What line 3 checks again", p.line3.checks))
                    @if let Some(e) = e {
                        @if !e.extra_checks().is_empty() {
                            h4 { "Checks the pack adds" }
                            ul.ev-list { @for item in e.extra_checks() { li { (safe_text(item, 300)) } } }
                        }
                    }
                    h4 { "What line 4 may never cross" }
                    (classes(&stops))
                    p.small { "These are the policy limits. Action would also require arming and a passed readiness check. Nothing on this page arms it. In v1.0.0 these playbooks are watch-only." }
                }
            }
        }
    }
}

/// The watch-only shield and the response coverage matrix (Wave 31 pass 2): a column a compiled
/// scenario, linked to its card, and a row a response line. A cell is filled when that line may
/// do something for that scenario: with a kept pack, as the pack leaves it in force
/// ([`EffectivePlaybookSet`], the lookup [`scenario`] makes); without one, as compiled. Line 1 has
/// no permission of its own, so its row is a reference only. Nothing here approves or runs
/// anything: every playbook is watch-only.
fn coverage(p: &PlaybooksPage<'_>) -> Markup {
    let kept = p.kept();
    let set = kept.map(|k| k.0);
    let view = match (&p.pack, set) {
        (_, Some(_)) => "As in force with the custom pack.",
        (PackNow::None, None) => "As compiled: no custom pack is asked for.",
        _ => "As compiled: whether a custom pack is in force is not known, so its changes are not shown.",
    };
    let cat = catalogue();
    // Each scenario: enabled, and whether lines 2, 3 and 4 may do anything for it.
    let cells: Vec<(bool, [bool; 3])> = cat
        .iter()
        .map(|pb| {
            let e = set.and_then(|s| s.by_id(pb.id));
            let enabled = e.is_none_or(|e| e.enabled());
            let any = |line: ResponseLine, compiled: &[spud_response::auto::ActionClass]| !e.map_or(compiled, |e| e.permitted(line)).is_empty();
            (enabled, [
                any(ResponseLine::Line2Investigator, pb.line2.may_propose),
                any(ResponseLine::Line3ActionReviewer, pb.line3.permitted),
                any(ResponseLine::Line4AutonomousYolo, pb.line4_yolo.permitted),
            ])
        })
        .collect();
    let on = cells.iter().filter(|(enabled, _)| *enabled).count();
    let count = |row: usize| cells.iter().filter(|(enabled, lines)| *enabled && lines.get(row).copied().unwrap_or(false)).count();
    let advisory = set.map_or(0, |s| s.advisory_scenarios().len());
    let rows: [(&str, Option<usize>); 4] = [("1 \u{b7} Triage", None), ("2 \u{b7} Investigator", Some(0)), ("3 \u{b7} Reviewer", Some(1)), ("4 \u{b7} Approval policy", Some(2))];
    html! {
        section.card.pb-coverage aria-labelledby="pb-coverage-h" {
            div.pb-shield {
                svg.shield viewBox="0 0 40 46" aria-hidden="true" focusable="false" {
                    path.shield-body d="M20 2 L37 8 V22 C37 33 29 40 20 44 C11 40 3 33 3 22 V8 Z" {}
                    path.shield-tick d="M12 23 L18 29 L29 16" {}
                }
                div {
                    h2 id="pb-coverage-h" { "Response coverage" }
                    p.pb-watch { strong { (WATCH_ONLY) "." } " " (cat.len()) " compiled scenarios, " (on) " switched on. No line runs a response." }
                }
            }
            p.small { (view) " A filled cell means the line may name a response for that scenario; it never means one was approved or run." }
            div.matrix-wrap {
                table.pb-matrix {
                    caption { "Which line may name a response, by scenario number" }
                    thead {
                        tr {
                            th scope="col" { "Line" }
                            @for (i, pb) in cat.iter().enumerate() {
                                th scope="col" { a href={ "#sc-" (pb.code) } aria-label=(pb.title) { (i + 1) } }
                            }
                            th scope="col" { "Count" }
                        }
                    }
                    tbody {
                        @for (name, row) in rows {
                            tr {
                                th scope="row" { (name) }
                                @for (enabled, lines) in &cells {
                                    @match row {
                                        None => td.cell-na { "N/A" },
                                        Some(_) if !*enabled => td.cell-off { "Off" },
                                        // Wave 32: a drawn dot or a quiet dash, the word kept for a screen reader.
                                        Some(r) => @if lines.get(r).copied().unwrap_or(false) {
                                            td.cell-yes { span.cell-dot aria-hidden="true" {} span.sr { "Yes" } }
                                        } @else {
                                            td.cell-no { span.cell-dash aria-hidden="true" { "\u{2014}" } span.sr { "No" } }
                                        },
                                    }
                                }
                                td.cell-count { @match row { None => "N/A", Some(r) => (count(r)) } }
                            }
                        }
                    }
                }
            }
            p.small { "Line 1 triages every alert and has no permission field of its own, so its row is a reference only. Counts are of the scenarios switched on." }
            @if advisory > 0 { p.small { (advisory) " advice-only scenarios the pack adds are not in the table: no line may propose or take an action for them." } }
            details.fold {
                summary { "The scenarios by number, with line 4's mode and hard stops" }
                ol.pb-key {
                    @for (pb, (enabled, _)) in cat.iter().zip(&cells) {
                        @let e = set.and_then(|s| s.by_id(pb.id));
                        @let mode = e.map_or(pb.line4_yolo.mode, |e| e.yolo_mode());
                        li {
                            a href={ "#sc-" (pb.code) } { (pb.title) }
                            @if !*enabled { " \u{b7} switched off" }
                            " \u{b7} line 4: " (code_words(mode.code())) ", " (pb.line4_yolo.hard_stops.len()) " hard stops"
                        }
                    }
                }
            }
        }
    }
}

/// What a pack changes, counted and listed: for the pack that was asked for and for a preview.
pub fn diff_summary(diff: &PlaybookDiffReport) -> Markup {
    let count = |f: fn(&ScenarioChange) -> bool| diff.scenarios.iter().filter(|s| f(&s.change)).count();
    let tightened = count(|c| matches!(c, ScenarioChange::Tightened(_)));
    let disabled = count(|c| matches!(c, ScenarioChange::Disabled));
    let added = count(|c| matches!(c, ScenarioChange::AdvisoryAdded));
    let unchanged = count(|c| matches!(c, ScenarioChange::Unchanged));
    html! {
        dl.mets {
            div { dt { "Tightened" } dd { (tightened) } }
            div { dt { "Switched off" } dd { (disabled) } }
            div { dt { "Advice added" } dd { (added) } }
            div { dt { "Unchanged" } dd { (unchanged) } }
        }
        ul.rows {
            @for s in diff.scenarios.iter().filter(|s| !matches!(s.change, ScenarioChange::Unchanged)) {
                li {
                    strong { (safe_text(&s.title, TEXT_CHARS)) } " " (change_badge(&s.change))
                    p.sc-code { code { (safe_text(&s.code, 80)) } }
                    (changes(&s.change))
                }
            }
        }
        @if tightened + disabled + added == 0 { p.small { "This pack changes nothing: every scenario stays as compiled." } }
    }
}

const SAMPLE_FIELD: &str = "schema = \"spudguard.custom-playbooks.v1\"\npack_name = \"my-site\"\npack_version = 1\n\n[[overrides]]\nscenario_code = \"external_brute_force_no_success\"\nseverity_floor = \"high\"";

fn pack_card(p: &PlaybooksPage<'_>) -> Markup {
    let draw = p.desk.admin();
    html! {
        section.card.pb-pack id="custom-pack" aria-labelledby="custom-pack-h" {
            div.ch { h2 id="custom-pack-h" { "Custom Playbook Pack" } span.status.tone-info { "Advice only: it runs nothing" } }
            @match &p.pack {
                PackNow::None => p { (line_mark(Tone::Info)) "No custom pack is asked for. Every scenario is as compiled." },
                PackNow::NotKnown => (notice(Tone::Unknown, "Not known.", "Whether a custom pack was asked for could not be read just now.")),
                PackNow::Asked { name, sha256, at, kept } => {
                    (asked_line(&format!("the pack \u{201c}{}\u{201d} ({}\u{2026})", safe_text(name, 64), safe_text(crate::owner_requests::short(sha256), 16)), *at))
                    @match kept {
                        Ok((_, diff)) => (diff_summary(diff)),
                        Err(code) => {
                            (notice(Tone::Unknown, "Its kept copy could not be read.", "So what it changes is not shown, and the scenarios below are as compiled."))
                            p.fine { "Code: " code { (code) } }
                        }
                    }
                }
            }
            p { "A pack can tighten the built-in rules or add advice. It can never loosen a safety rule." }
            ol.pb-steps.pack-steps {
                li { h3 { "1. Export and read" } p { "Download the current playbooks as TOML or JSON. Review the file before sharing it." } }
                li { h3 { "2. Paste your changes" } p { "Use a stricter rule for an existing scenario, or add a new scenario that gives advice only." } }
                li { h3 { "3. Preview the changes" } p { "Compare the old and new values. If they look right, you can ask the manager to use the pack." } }
            }
            p.acts {
                a.button href="/playbooks/export.toml" { "Export as TOML" }
                a.button href="/playbooks/export.json" { "Export as JSON" }
            }
            p.small { "An export holds the scenarios as they are in force. Operator notes are left out of it. Review the export before you share it." }
            details.fold open[matches!(p.desk.who, super::desk::Looker::Preview)] {
                summary { "Try or replace the pack" }
                div.fold-body {
                    p { "Paste a pack to see what it would change. Nothing is kept until you ask for it on the next page, and a pack that loosens anything compiled is refused with the reason." }
                    (p.desk.admin_note(PACK_ANCHOR))
                    @if let Some(d) = draw {
                        @if !p.can_keep { p.small { (line_mark(Tone::Info)) "No owner-only folder is set up on this console to keep a pack in, so a pack can be previewed but not asked for." } }
                        (d.post("/playbooks/preview", html! {
                            div.fields.pack-form {
                                div.all { (d.area("pack-text", "pack", "The pack", MAX_PACK_BYTES, SAMPLE_FIELD)) }
                                (d.select("pack-format", "format", "Format", &[(PackFormat::Toml.code(), "TOML"), (PackFormat::Json.code(), "JSON")], PackFormat::Toml.code()))
                            }
                            p.case-help { "At most 64 KiB. The pack is read on this console only." }
                            (d.main_button("Preview what it changes"))
                        }))
                        @if matches!(p.pack, PackNow::Asked { .. }) {
                            (d.post("/playbooks/apply", html! {
                                (d.request_id())
                                (d.hidden("action", "clear"))
                                (d.button("Ask to remove the custom pack"))
                            }))
                        }
                    }
                }
            }
        }
    }
}

/// The page body (Wave 30E): how playbooks work in plain words, the custom pack with its three
/// steps, then the sixteen compiled scenarios in the catalogue's order, then what a kept pack adds.
pub fn render(p: &PlaybooksPage<'_>) -> Markup {
    render_with(p, None)
}

/// [`render`], with the action playbooks (Wave 35G) at the top when the console has them: the
/// operating mode in force and each action playbook's switch, above the sixteen scenario floors,
/// which keep their watch-only marks.
pub fn render_with(p: &PlaybooksPage<'_>, actions: Option<Markup>) -> Markup {
    let kept = p.kept();
    let acting = actions.is_some();
    let diff_of = |code: &str| kept.and_then(|(_, diff)| diff.scenarios.iter().find(|s| s.code == code));
    let advisory = kept.map(|(set, _)| set.advisory_scenarios()).unwrap_or_default();
    html! {
        div.dash.playbook-page {
            @if let Some(a) = actions { (a) }
            section.card.pb-intro aria-labelledby="pb-what-h" {
                h2 id="pb-what-h" { "How playbooks work" }
                p { "A playbook tells SpudGuard what to check when it spots a pattern. Each line has a different job." }
                ol.pb-steps {
                    li {
                        h3 { "Line 2 \u{b7} Investigator AI" }
                        p { "Checks the evidence and may suggest an allowed response." }
                    }
                    li {
                        h3 { "Line 3 \u{b7} Reviewer AI" }
                        p { "Checks the evidence again and may approve the suggestion. Approval alone cannot run a response." }
                    }
                    li {
                        h3 { "Line 4 \u{b7} Approval guardrail" }
                        @if acting { p { strong { (WATCH_ONLY) "." } " No scenario playbook blocks anything. Action playbooks follow the operating mode shown above." } }
                        @else { p { strong { (WATCH_ONLY) "." } " No playbook blocks anything or runs a response automatically." } }
                    }
                }
                p.small { "In the rules, \u{201c}Line 2 may propose\u{201d} means it may suggest a response. \u{201c}Line 3 may pass\u{201d} means the suggestion passed review." }
                dl.mets {
                    div { dt { "Scenarios" } dd { (catalogue().len()) } }
                    div { dt { "Advice added" } dd { (advisory.len()) } }
                }
                p.pb-links {
                    a href="#custom-pack" { "Custom Playbook Pack" }
                    a href="#pb-list-h" { "Browse scenarios" }
                }
            }
            (coverage(p))
            (pack_card(p))
            section.pb-scenarios aria-labelledby="pb-list-h" {
                h2 id="pb-list-h" { "The scenarios" }
                ul.rows.sc-grid {
                    @for playbook in catalogue() { (scenario(playbook, kept.map(|k| k.0), diff_of(playbook.code))) }
                }
            }
            @if !advisory.is_empty() {
                section.card aria-labelledby="pb-advice-h" {
                    h2 id="pb-advice-h" { "Advice the pack adds" }
                    p.small { "A scenario of a pack is advice only: no line may propose or take an action for it." }
                    ul.rows.sc-grid {
                        @for a in advisory {
                            li.sc {
                                div.sc-head { h3 { (safe_text(&a.title, TEXT_CHARS)) } span.status.tone-info { "From " (a.severity_floor.as_str()) " severity" } }
                                p.sc-code { code { (safe_text(&a.code, 80)) } " \u{b7} advice only" }
                                @if !a.trigger_signals.is_empty() {
                                    ul.cls { @for s in &a.trigger_signals { li { (safe_text(s, 80)) } } }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// What a preview is drawn from.
#[derive(Clone, Debug)]
pub struct PreviewPage<'a> {
    /// Who looks (a session that is unlocked: nobody else gets here).
    pub desk: Desk<'a>,
    /// The pack's name.
    pub name: &'a str,
    /// What it changes.
    pub diff: &'a PlaybookDiffReport,
    /// The pack as it was sent, to ask for it with.
    pub text: &'a str,
    /// Its format.
    pub format: PackFormat,
    /// Whether this console can keep it.
    pub can_keep: bool,
}

/// The preview of a pack: what it would change, and the button that asks for it. Nothing was
/// kept to draw this page.
pub fn preview(p: &PreviewPage<'_>) -> Markup {
    html! {
        section.card aria-labelledby="pack-preview-h" {
            h2 id="pack-preview-h" { "What \u{201c}" (safe_text(p.name, 64)) "\u{201d} would change" }
            p { (badge(Tone::Ok, "Only tightens")) " Nothing in this pack loosens a compiled playbook. Nothing is kept yet." }
            p.small { "Compared with the built-in playbooks." }
            (diff_summary(p.diff))
            @if let Some(d) = p.desk.admin() {
                @if p.can_keep {
                    (d.post("/playbooks/apply", html! {
                        (d.request_id())
                        (d.hidden("action", "apply"))
                        (d.hidden("format", p.format.code()))
                        (d.hidden("pack", p.text))
                        p.case-help { "Asking keeps the pack in this console's owner-only folder and asks the manager to read it. The manager decides whether it takes effect." }
                        (d.main_button("Ask for this pack"))
                    }))
                } @else {
                    p.small { (line_mark(Tone::Info)) "No owner-only folder is set up on this console to keep a pack in, so it cannot be asked for from here." }
                }
            }
            p.fine { a href=(PACK_ANCHOR) { "Back to Playbooks without asking" } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::views::desk::{AdminLock, Looker};
    use spud_response::scenario_playbooks::custom::{dry_run_diff, export_sanitized_pack};

    const TIGHTER: &str = "schema = \"spudguard.custom-playbooks.v1\"\npack_name = \"<b>mine</b>\"\npack_version = 1\n\n[[overrides]]\nscenario_code = \"external_brute_force_no_success\"\nseverity_floor = \"critical\"\n";

    fn kept() -> (EffectivePlaybookSet, PlaybookDiffReport) {
        let set = crate::playbooks::checked(PackFormat::Toml, TIGHTER.as_bytes()).unwrap();
        let diff = dry_run_diff(export_sanitized_pack(&set, true).pack());
        (set, diff)
    }

    fn inert(html: &str) {
        for never in ["<script", " style=", "onclick", "javascript:", "http://", "https://", "<b>mine"] {
            assert!(!html.contains(never), "{never}");
        }
    }

    #[test]
    fn all_sixteen_scenarios_are_drawn_with_their_lines_and_nothing_to_press_by_default() {
        let html = render(&PlaybooksPage { desk: Desk::OFF, pack: PackNow::None, can_keep: false }).into_string();
        inert(&html);
        assert_eq!(html.matches("<li class=\"sc\" id=\"sc-").count(), 16);
        for said in ["external_brute_force_no_success", "Line 2 may propose", "Line 3 may pass", "Line 4: ", "What line 4 may never cross", "No custom pack is asked for.", "From medium severity"] {
            assert!(html.contains(said), "{said}");
        }
        assert!(html.contains("href=\"/playbooks/export.toml\"") && html.contains("Operator notes are left out of it"));
        // Wave 30E: the lines in plain words, watch-only said once above and on every scenario,
        // the pack's three steps, and each scenario's rows under their new names.
        for said in ["How playbooks work", "Line 2 \u{b7} Investigator AI", "Line 3 \u{b7} Reviewer AI", "Line 4 \u{b7} Approval guardrail",
            "Approval alone cannot run a response.", "Custom Playbook Pack", "1. Export and read", "2. Paste your changes", "3. Preview the changes",
            "It can never loosen a safety rule.", "In v1.0.0 these playbooks are watch-only."] {
            assert!(html.contains(said), "{said}");
        }
        // Wave 31 pass 2: and once more beside the shield over the coverage matrix.
        assert_eq!(html.matches("Watch-only in v1.0.0").count(), 2 + 16, "the legend, the shield and each scenario's mark");
        assert_eq!(html.matches("In v1.0.0 these playbooks are watch-only.").count(), 16, "each scenario's fold");
        assert_eq!(html.matches("<dt>Line 2 (Investigator) may suggest</dt>").count(), 16);
        assert_eq!(html.matches("<dt>Line 3 (Reviewer) may approve</dt>").count(), 16);
        assert_eq!(html.matches("<dt>Approval policy</dt>").count(), 16);
        assert!(html.contains("<div class=\"dash playbook-page\">") && html.contains("<ul class=\"rows sc-grid\">") && html.contains("<section class=\"card pb-pack\" id=\"custom-pack\""));
        assert!(html.contains("href=\"#custom-pack\"") && html.contains("href=\"#pb-list-h\""));
        // The intro first, then the pack, then the scenarios, in the catalogue's order.
        let at = |needle: &str| html.find(needle).unwrap();
        assert!(at("id=\"pb-what-h\"") < at("id=\"custom-pack\"") && at("id=\"custom-pack\"") < at("id=\"pb-list-h\""));
        let codes: Vec<usize> = catalogue().iter().map(|p| at(&format!("id=\"sc-{}\"", p.code))).collect();
        assert!(codes.windows(2).all(|w| w[0] < w[1]), "the catalogue's order");
        assert!(!html.contains("<form") && !html.contains("<textarea") && html.contains("This console takes no changes."));
    }

    #[test]
    fn a_kept_pack_shows_what_it_tightens_and_its_words_are_text() {
        let (set, diff) = kept();
        let pack = PackNow::Asked { name: set.pack_name(), sha256: &"ab".repeat(32), at: 1_700_000_000, kept: Ok((&set, &diff)) };
        let html = render(&PlaybooksPage { desk: Desk { who: Looker::Session("tok"), lock: AdminLock::Unlocked }, pack, can_keep: true }).into_string();
        inert(&html);
        assert!(html.contains("&lt;b&gt;mine&lt;/b&gt;") && html.contains("Tightened by the pack") && html.contains("From critical severity"));
        assert!(html.contains("<dt>Tightened</dt><dd>1</dd>") && html.contains("<dt>Unchanged</dt><dd>15</dd>"));
        // Unlocked: the preview form with the session's token, and the removal with a fresh id.
        assert!(html.contains("<form class=\"desk-form\" method=\"post\" action=\"/playbooks/preview\" autocomplete=\"off\"><input type=\"hidden\" name=\"csrf\" value=\"tok\">"));
        assert!(html.contains("action=\"/playbooks/apply\"") && html.contains("name=\"action\" value=\"clear\"") && html.contains("name=\"request_id\""));
        // A copy that cannot be read is said so, with its code, and nothing is guessed from it.
        let lost = PackNow::Asked { name: "mine", sha256: &"ab".repeat(32), at: 1_700_000_000, kept: Err("playbook_pack_unreadable") };
        let html = render(&PlaybooksPage { desk: Desk::OFF, pack: lost, can_keep: true }).into_string();
        assert!(html.contains("Its kept copy could not be read.") && html.contains("<code>playbook_pack_unreadable</code>") && !html.contains("Tightened by the pack"));
    }

    #[test]
    fn a_preview_carries_the_pack_escaped_and_asks_only_where_it_can_be_kept() {
        let (set, diff) = kept();
        let page = |can_keep| PreviewPage { desk: Desk { who: Looker::Session("tok"), lock: AdminLock::Unlocked }, name: set.pack_name(), diff: &diff, text: TIGHTER, format: PackFormat::Toml, can_keep };
        let html = preview(&page(true)).into_string();
        inert(&html);
        assert!(html.contains("name=\"pack\" value=\"schema = &quot;spudguard.custom-playbooks.v1&quot;") && html.contains("name=\"action\" value=\"apply\""));
        assert!(html.contains("Ask for this pack") && html.contains("Nothing is kept yet."));
        let nowhere = preview(&page(false)).into_string();
        assert!(!nowhere.contains("<form") && nowhere.contains("cannot be asked for from here"));
        // The demo: the look of it, nothing to press.
        let sample = render(&PlaybooksPage { desk: Desk::PREVIEW, pack: PackNow::None, can_keep: true }).into_string();
        assert!(!sample.contains("<form") && !sample.contains("<textarea") && sample.contains("aria-disabled=\"true\""));
    }
}
