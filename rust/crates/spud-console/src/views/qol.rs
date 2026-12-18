//! The cards of the six small things ([`crate::qol`]): away mode and a maintenance window, quiet
//! hours and a test notification on Settings; how far the backups can be trusted on the Brief and
//! the Backups page; a routine draft and the export of a case on its page; and the sheet for one
//! more sensor on Machines.
//!
//! A card that asks for something asks the manager through the change inbox and says so: what is
//! shown as "asked" is a request, never a state the console claims is in force. A note, a
//! machine's name and every word of an exported case are drawn as text.

use maud::{DOCTYPE, Markup, html};
use serde_json::Value as Json;

use super::desk::{Desk, Field, asked_line};
use super::{badge, line_mark, notice, safe_text};
use crate::bridges::{BackupFacts, BackupVerifyResult, NotifyTestResult};
use crate::changes::{AWAY_MODE, Asked, MAINTENANCE, QUIET_HOURS, ROUTINE_DRAFT};
use crate::logic::{Tone, format_time};
use crate::owner_requests::{MAX_AWAY_HOURS, MAX_MAINTENANCE_MINUTES, MAX_NOTE_CHARS, OwnerRequest, clock_words};
use crate::qol::{BackupConfidence, Confidence, SensorArch, SensorSheet, SheetRefusal, age_words};

/// Where the away and maintenance card is.
pub const AWAY_ANCHOR: &str = "/settings#away";
/// Where the quiet hours card is.
pub const QUIET_ANCHOR: &str = "/settings#quiet-hours";
/// Where the backups card is.
pub const BACKUPS_ANCHOR: &str = "/backups#backup-confidence";
/// Where the sheet for a new sensor is.
pub const SENSOR_ANCHOR: &str = "/machines#add-sensor";
/// What a routine draft is, said wherever one can be made or was made.
pub const DRAFT_ONLY: &str = "Draft only \u{2014} requires admin approval before taking effect";

/// The newest request for `setting`, read back as what it asks.
fn asked_for<'a>(asked: Option<&'a [Asked]>, setting: &str) -> Option<(&'a Asked, OwnerRequest)> {
    let a = asked?.iter().find(|a| a.setting == setting)?;
    OwnerRequest::parse(setting, &a.new_value).map(|r| (a, r))
}

/// "14:30 UTC on 2026-12-11".
fn until_words(at: f64) -> String {
    let full = format_time(Some(at));
    match (full.get(11..16), full.get(..10)) {
        (Some(clock), Some(day)) => format!("{clock} UTC on {day}"),
        _ => full,
    }
}

/// The calm notes of the Overview: away mode and a maintenance window that were asked for and
/// whose time has not passed. Each says it was asked, not that it is in force.
pub fn status_chips(asked: Option<&[Asked]>, now: f64) -> Vec<String> {
    let mut chips = Vec::new();
    if let Some((a, OwnerRequest::Away(Some((hours, _))))) = asked_for(asked, AWAY_MODE) {
        let until = a.at as f64 + f64::from(hours) * 3600.0;
        if until > now {
            chips.push(format!("Away mode asked for, until {}", until_words(until)));
        }
    }
    if let Some((a, OwnerRequest::Maintenance(Some((minutes, machine, _))))) = asked_for(asked, MAINTENANCE) {
        let until = a.at as f64 + f64::from(minutes) * 60.0;
        if until > now {
            let on = if machine.is_empty() { "the whole site".to_owned() } else { safe_text(&machine, 63) };
            chips.push(format!("Maintenance asked for on {on}, until {}", until_words(until)));
        }
    }
    chips
}

/// What the Settings cards are drawn from.
#[derive(Clone, Copy, Debug)]
pub struct SettingsCards<'a> {
    /// Who looks.
    pub desk: Desk<'a>,
    /// The newest requests in the change inbox; `None` when they could not be read.
    pub asked: Option<&'a [Asked]>,
    /// Whether a test notification can be sent from here.
    pub notify: bool,
    /// What the manager holds in force now, when it says (Wave 26C).
    pub ops: Option<&'a crate::ops_state::OpsState>,
    /// Now.
    pub now: f64,
}

fn not_read(asked: Option<&[Asked]>, desk: Desk<'_>) -> Markup {
    html! {
        @if asked.is_none() && !matches!(desk.who, super::desk::Looker::Preview | super::desk::Looker::Off) {
            p.small { (line_mark(Tone::Unknown)) "What was asked before could not be read just now." }
        }
    }
}

fn away_card(p: &SettingsCards<'_>) -> Markup {
    let draw = p.desk.admin();
    let away = asked_for(p.asked, AWAY_MODE);
    let maintenance = asked_for(p.asked, MAINTENANCE);
    html! {
        section.card id="away" aria-labelledby="away-h" {
            div.ch { h2 id="away-h" { "Away and maintenance" } span.status.tone-info { "A request to the manager" } }
            p { "Tell the manager you are not looking for a while, or that work on a machine will make noise. Neither closes a case, hides an alert or stops a check: what the manager does with it is its own to decide and to log." }
            (not_read(p.asked, p.desk))
            (p.desk.admin_note(AWAY_ANCHOR))
            div.two {
                div {
                    h3 { "Away mode" }
                    @if let Some((a, r)) = &away { (asked_line(&r.words(), a.at)) }
                    @if let Some(d) = draw {
                        (d.post("/settings/away", html! {
                            (d.request_id())
                            (d.hidden("state", "on"))
                            div.fields {
                                (d.field(&Field::number("away-hours", "hours", "For how long", "hours").value(Some("24")).help("1 to 336 hours (two weeks).")))
                                (d.field(&Field::text("away-note", "note", "Note (optional)", MAX_NOTE_CHARS)))
                            }
                            (d.main_button("Ask for away mode"))
                        }))
                        @if matches!(away, Some((_, OwnerRequest::Away(Some(_))))) {
                            (d.post("/settings/away", html! { (d.request_id()) (d.hidden("state", "off")) (d.button("I am back")) }))
                        }
                    }
                }
                div {
                    h3 { "Maintenance window" }
                    @if let Some((a, r)) = &maintenance { (asked_line(&r.words(), a.at)) }
                    @if let Some(d) = draw {
                        (d.post("/settings/maintenance", html! {
                            (d.request_id())
                            (d.hidden("state", "on"))
                            div.fields {
                                (d.field(&Field::number("maintenance-minutes", "minutes", "For how long", "minutes").value(Some("60")).help("1 to 480 minutes (eight hours).")))
                                (d.field(&Field::text("maintenance-machine", "machine", "Machine (empty: the whole site)", 63)))
                                div.all { (d.field(&Field::text("maintenance-note", "note", "Note (optional)", MAX_NOTE_CHARS))) }
                            }
                            (d.main_button("Ask for a maintenance window"))
                        }))
                        @if matches!(maintenance, Some((_, OwnerRequest::Maintenance(Some(_))))) {
                            (d.post("/settings/maintenance", html! { (d.request_id()) (d.hidden("state", "off")) (d.button("The work is over")) }))
                        }
                    }
                }
            }
            p.small { "At most " (MAX_AWAY_HOURS) " hours away and " (MAX_MAINTENANCE_MINUTES) " minutes of maintenance at a time. A note is plain text of at most " (MAX_NOTE_CHARS) " characters." }
        }
    }
}

fn quiet_card(p: &SettingsCards<'_>) -> Markup {
    let draw = p.desk.admin();
    let quiet = asked_for(p.asked, QUIET_HOURS);
    let (start, end, wake) = match &quiet {
        Some((_, OwnerRequest::Quiet(Some(q)))) => (clock_words(q.start), clock_words(q.end), q.wake_on_high),
        _ => ("22:00".to_owned(), "07:00".to_owned(), true),
    };
    html! {
        section.card id="quiet-hours" aria-labelledby="quiet-hours-h" {
            div.ch { h2 id="quiet-hours-h" { "Quiet hours" } span.status.tone-info { "A request to the manager" } }
            p { "Hours in which the phone is not woken for less than a high alert. " strong { "Critical alerts and a sensor that has been blinded can never be silenced" } ": they wake the phone at any hour, whatever is set here." }
            (not_read(p.asked, p.desk))
            @if let Some((a, r)) = &quiet { (asked_line(&r.words(), a.at)) }
            (crate::ops_state::quiet_in_force(p.ops, p.now))
            (p.desk.admin_note(QUIET_ANCHOR))
            @if let Some(d) = draw {
                (d.post("/settings/quiet-hours", html! {
                    (d.request_id())
                    (d.hidden("state", "on"))
                    div.fields {
                        (d.field(&Field::text("quiet-start", "start", "From (UTC)", 5).kind("time").value(Some(&start)).required()))
                        (d.field(&Field::text("quiet-end", "end", "Until (UTC)", 5).kind("time").value(Some(&end)).required()))
                    }
                    (d.check("wake_on_high", "A high alert still wakes the phone", wake))
                    (d.main_button("Ask for these quiet hours"))
                }))
                @if matches!(quiet, Some((_, OwnerRequest::Quiet(Some(_))))) {
                    (d.post("/settings/quiet-hours", html! { (d.request_id()) (d.hidden("state", "off")) (d.button("Ask for no quiet hours")) }))
                }
            }
            h3 id="notify-test" { "Test notification" }
            p { "Sends one message that says it is a test. " strong { "A provider that accepts the message has not delivered it" } ": only your phone showing it says that it arrived." }
            @if !p.notify {
                p.small { (line_mark(Tone::Info)) "This manager does not offer a test notification to the console." }
            } @else {
                // It sends a message out of the console, so it waits for the unlock as the
                // other forms that reach outside do.
                (p.desk.admin_note(QUIET_ANCHOR))
                @if let Some(d) = p.desk.admin() {
                    (d.post("/settings/notify-test", d.button("Send a test notification")))
                    p.small { "At most one every five seconds, ten a minute. Where it goes is the manager's setting and is not shown here." }
                }
            }
        }
    }
}

/// The two cards, for the Settings page.
pub fn settings_cards(p: &SettingsCards<'_>) -> Markup {
    html! { (away_card(p)) (quiet_card(p)) }
}

/// The title of the Settings page's fold of the two cards.
pub const SCHEDULES_TITLE: &str = "Schedules \u{2014} Away, maintenance & quiet hours";
/// A request this recent keeps the fold open, so the page a form comes back to shows it.
pub const JUST_ASKED_SECONDS: i64 = 600;

/// The two cards in one fold of the Settings page (Wave 30D). Its line says what is in force now
/// (as the manager's own notes say), else what was asked for and has not run out, else that none
/// is active; it is open while any is, or just after one was asked for. What was asked is said as
/// asked, never as in force.
pub fn schedules_fold(p: &SettingsCards<'_>) -> super::settings::FoldPart {
    let in_force = p.ops.map(|s| crate::ops_state::chips(s, p.now)).unwrap_or_default();
    let asked = status_chips(p.asked, p.now);
    let now = p.now.floor() as i64;
    let just_asked = p.asked.is_some_and(|list| {
        list.iter().any(|a| [AWAY_MODE, MAINTENANCE, QUIET_HOURS].contains(&a.setting.as_str()) && (0..JUST_ASKED_SECONDS).contains(&now.saturating_sub(a.at)))
    });
    let (status, note) = if !in_force.is_empty() {
        (badge(Tone::Info, "Active"), Some(in_force.join(" \u{b7} ")))
    } else if !asked.is_empty() {
        (badge(Tone::Info, "Asked for"), Some(asked.join(" \u{b7} ")))
    } else if p.ops.is_some() {
        (badge(Tone::Ok, super::settings::NONE_ACTIVE), None)
    } else {
        (badge(Tone::Unknown, "Not known"), Some("The manager does not say what is in force.".to_owned()))
    };
    super::settings::FoldPart {
        fold: crate::settings::PageFold::Schedules,
        title: SCHEDULES_TITLE.to_owned(),
        status,
        note,
        open: !in_force.is_empty() || !asked.is_empty() || just_asked,
        body: settings_cards(p),
    }
}

/// What a test notification gave.
pub fn notify_result(r: &NotifyTestResult) -> Markup {
    let provider = r.provider.as_deref().and_then(crate::bridges::label);
    html! {
        @if r.accepted {
            (notice(Tone::Info, "The provider accepted the message.", "That is not delivery. Look at your phone: only the message showing there says it arrived."))
        } @else {
            (notice(Tone::Warn, "The test notification was not accepted.", "Nothing reached a provider that took it."))
            p.fine { "Code: " code { (crate::bridges::code_or(r.error_code.as_deref(), "not_known")) } }
        }
        @if let Some(p) = provider { p.small { "Provider: " (p) "." } }
        p.fine { a href=(QUIET_ANCHOR) { "Back to Settings" } }
    }
}

// ------------------------------------------------------------------------------- the backups

const fn confidence_tone(level: Confidence) -> Tone {
    match level {
        Confidence::High => Tone::Ok,
        Confidence::Moderate => Tone::Info,
        Confidence::Degraded => Tone::Bad,
        Confidence::Unknown => Tone::Unknown,
    }
}

/// What the backups card is drawn from.
#[derive(Clone, Copy, Debug)]
pub struct BackupCard<'a> {
    /// Who looks.
    pub desk: Desk<'a>,
    /// What is known about the backups; `None` when nothing is reported.
    pub facts: Option<&'a BackupFacts>,
    /// Whether the backups can be checked from here.
    pub can_verify: bool,
    /// Whether the card links to the Backups page (it does not on that page).
    pub link: bool,
}

fn fact(label: &str, value: Option<String>) -> Markup {
    html! { div { dt { (label) } dd { @match value { Some(v) => (v), None => span.not-known { "Not known" } } } } }
}

/// How far the backups can be trusted, with the reasons. What was not measured is said to be not
/// known, and never counts for the backups.
pub fn backup_card(p: &BackupCard<'_>) -> Markup {
    let BackupConfidence { level, reasons } = crate::qol::backup_confidence(p.facts);
    html! {
        section.card id="backup-confidence" aria-labelledby="backup-confidence-h" {
            div.ch { h2 id="backup-confidence-h" { "Backup confidence" } @if p.link { a href="/backups" { "Backups" } } }
            p.conf { span.conf-level { (level.words()) } (badge(confidence_tone(level), level.words())) }
            ul.reasons-short { @for reason in &reasons { li { (reason) } } }
            @if let Some(f) = p.facts {
                dl.ev-facts {
                    (fact("Newest backup", f.newest_backup_age_secs.map(|s| format!("{} ago", age_words(s)))))
                    (fact("Last check", f.last_verify.map(|(s, held)| format!("{} ago, {}", age_words(s), if held { "every backup held" } else { "one did not hold" }))))
                    (fact("Restore tried", f.restore_tested_age_secs.map(|s| format!("{} ago", age_words(s)))))
                    (fact("Copy out of reach", f.independent_copy.map(|c| if c { "Yes".to_owned() } else { "No".to_owned() })))
                }
            }
            @if !p.link {
                @if !p.can_verify {
                    p.small { (line_mark(Tone::Info)) "This manager does not offer a check of the backups to the console." }
                } @else {
                    (p.desk.admin_note(BACKUPS_ANCHOR))
                    @if let Some(d) = p.desk.admin() {
                        (d.post("/backups/verify", d.button("Check the backups now")))
                        p.small { "Reads each backup and compares it with its digest. It changes nothing, and one check runs at a time." }
                    }
                }
            }
        }
    }
}

/// The Backups page: the card, and what the levels mean.
pub fn backups_page(p: &BackupCard<'_>) -> Markup {
    html! {
        div.dash {
            (backup_card(p))
            section.card aria-labelledby="backup-levels-h" {
                h2 id="backup-levels-h" { "What the levels mean" }
                ul.marks {
                    li { (badge(Tone::Ok, Confidence::High.words())) span { "Backed up within 26 hours, checked in the last 7 days, a restore tried in the last 90, and a copy kept where the machines cannot change it." } }
                    li { (badge(Tone::Info, Confidence::Moderate.words())) span { "The backups held when last checked, but one of those four is older or was never shown." } }
                    li { (badge(Tone::Bad, Confidence::Degraded.words())) span { "The newest backup is more than two days old, the last check failed, or nothing was checked for 30 days." } }
                    li { (badge(Tone::Unknown, Confidence::Unknown.words())) span { "Not enough was measured to say. What is not known is never counted as good." } }
                }
            }
        }
    }
}

/// What a check of the backups gave.
pub fn verify_result(r: &BackupVerifyResult) -> Markup {
    html! {
        @if let Some(code) = &r.error_code {
            (notice(Tone::Unknown, "The backups could not be checked.", "Nothing is known from this try, and nothing was changed."))
            p.fine { "Code: " code { (crate::bridges::code_or(Some(code), "not_known")) } }
        } @else if r.ok && r.failed == 0 && r.checked > 0 {
            (notice(Tone::Ok, "Every backup that was checked held.", &format!("{} checked against {} digest{}.", r.checked, if r.checked == 1 { "its" } else { "their" }, if r.checked == 1 { "" } else { "s" })))
        } @else if r.checked == 0 {
            (notice(Tone::Unknown, "No backup was checked.", "There was none to check, so nothing is known from this try."))
        } @else {
            (notice(Tone::Bad, "A backup did not hold.", &format!("{} of {} checked did not match.", r.failed, r.checked)))
        }
        p.fine { a href=(BACKUPS_ANCHOR) { "Back to Backups" } }
    }
}

// ----------------------------------------------------------------------------- on a case page

/// The routine draft and the export of one case, for its page.
pub fn case_part(desk: Desk<'_>, case: &str, asked: Option<&[Asked]>, export: bool) -> Markup {
    let back = format!("/cases/{case}#case-keep");
    let drafted = asked.and_then(|list| list.iter().find(|a| a.setting == ROUTINE_DRAFT)).filter(|a| {
        matches!(OwnerRequest::parse(ROUTINE_DRAFT, &a.new_value), Some(OwnerRequest::RoutineDraft { case: c, .. }) if c == case)
    });
    html! {
        section.card id="case-keep" aria-labelledby="case-keep-h" {
            h2 id="case-keep-h" { "Keep or reuse this case" }
            h3 { "Export" }
            @if export {
                p.acts {
                    a.button href={ "/cases/" (case) "/export.json" } { "Export as JSON" }
                    a.button href={ "/cases/" (case) "/export.html" } { "Export as a page" }
                }
                p.small { "The manager writes the document and leaves out what must not leave. Read it before you share it: a case can still name your machines." }
            } @else {
                p.small { (line_mark(Tone::Info)) "This manager does not offer the export of a case to the console." }
            }
            h3 { "Routine draft" }
            p { "If this is something that happens here and is harmless, say so in a note. The manager keeps it as a draft for a routine." }
            p.draft-only { (line_mark(Tone::Info)) (DRAFT_ONLY) "." }
            @if let Some(a) = drafted { (asked_line("a routine draft from this case", a.at)) }
            (desk.admin_note(&back))
            @if let Some(d) = desk.admin() {
                (d.post(&format!("/cases/{case}/routine-draft"), html! {
                    (d.request_id())
                    (d.field(&Field::text("draft-note", "note", "What is routine about it", MAX_NOTE_CHARS).required()))
                    (d.button("Save as a routine draft"))
                }))
            }
        }
    }
}

/// The page after a draft was asked for.
pub fn draft_asked(case: &str) -> Markup {
    html! {
        (notice(Tone::Info, "The draft was asked for.", "It is a draft: nothing closes, and no case is treated as routine because of it."))
        p.draft-only { (line_mark(Tone::Info)) (DRAFT_ONLY) "." }
        p.fine { a href={ "/cases/" (case) } { "Back to the case" } }
    }
}

// --------------------------------------------------------------------------- a case's document

/// Values drawn of one document at most.
const MAX_EXPORT_VALUES: usize = 4_000;
/// How deep a document is drawn.
const MAX_EXPORT_DEPTH: usize = 10;

fn export_value(v: &Json, depth: usize, left: &mut usize) -> Markup {
    if *left == 0 || depth > MAX_EXPORT_DEPTH {
        return html! { em { "(more, not shown here: the JSON export has all of it)" } };
    }
    *left -= 1;
    match v {
        Json::Null => html! { em { "not given" } },
        Json::Bool(b) => html! { (if *b { "yes" } else { "no" }) },
        Json::Number(n) => html! { (n.to_string()) },
        Json::String(s) => html! { (safe_text(s, 2_000)) },
        Json::Array(list) if list.is_empty() => html! { em { "none" } },
        Json::Array(list) => html! { ol { @for item in list { li { (export_value(item, depth + 1, left)) } } } },
        Json::Object(map) if map.is_empty() => html! { em { "none" } },
        Json::Object(map) => html! { dl { @for (k, item) in map { dt { (safe_text(&k.replace('_', " "), 80)) } dd { (export_value(item, depth + 1, left)) } } } },
    }
}

/// A case as one page to keep: plain, with no style, script, link or picture, so that it reads
/// the same wherever it is opened. `banner` is the console's own (the demo's "Sample data").
pub fn export_document(banner: Option<&str>, case: &str, document: &Json) -> String {
    let mut left = MAX_EXPORT_VALUES;
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="robots" content="noindex";
                title { "SpudGuard case " (safe_text(case, 68)) }
            }
            body {
                main id="main" {
                    @if let Some(b) = banner { p.banner role="status" { strong { (b) } } }
                    h1 { "Case " (safe_text(case, 68)) }
                    p { "Read-only. A copy of one case as the manager wrote it out. Review it before sharing: it can still name your machines and what happened on them." }
                    (export_value(document, 0, &mut left))
                }
            }
        }
    }
    .into_string()
}

// ------------------------------------------------------------------------------ a new sensor

/// What the "Add a sensor" fold is drawn from.
#[derive(Clone, Debug)]
pub struct AddSensor<'a> {
    /// The sheet that was asked for, or why it was not written; `None`: nothing was asked.
    pub sheet: Option<&'a Result<SensorSheet, SheetRefusal>>,
    /// The demo: the sheet is a sample.
    pub sample: bool,
}

fn commands(lines: &[String]) -> Markup {
    html! { @for line in lines { pre.cmd { code { (line) } } } }
}

/// The fold: a form that only reads (it writes out commands and runs none), and the sheet.
pub fn add_sensor(p: &AddSensor<'_>) -> Markup {
    let (arch, host) = match p.sheet {
        Some(Ok(sheet)) => (sheet.arch, sheet.hostname.as_str()),
        _ => (SensorArch::X86_64, ""),
    };
    html! {
        details.fold id="add-sensor" open[p.sheet.is_some()] {
            summary { "Add a sensor" }
            div.fold-body {
                p { "Writes out the three steps for one more sensor, to read and then run yourself. Nothing is run from this page, and no key or password is on the sheet: a sensor makes its own key and never sends it." }
                // The demo has nothing to press: it shows the sheet such a form writes.
                @if !p.sample {
                    form.sheet-form method="get" action="/machines" {
                        div {
                            label for="add-arch" { "Processor" }
                            select id="add-arch" name="add_arch" {
                                @for a in SensorArch::ALL { option value=(a.code()) selected[a == arch] { (a.code()) } }
                            }
                        }
                        div {
                            label for="add-host" { "The sensor's name" }
                            input id="add-host" type="text" name="add_host" value=(host) maxlength="63" required autocomplete="off" autocapitalize="none" spellcheck="false";
                        }
                        button.button type="submit" { "Write the steps" }
                    }
                }
                @match p.sheet {
                    None => {},
                    // The name that was typed is not drawn back: it was refused for what is in it.
                    Some(Err(refusal)) => (notice(Tone::Bad, "That sheet could not be written.", refusal.words())),
                    Some(Ok(sheet)) => {
                        @if p.sample { (notice(Tone::Info, "A sample sheet.", "Its gateway and its pin are made up. On your own console you choose the processor and name the sensor here.")) }
                        @if !sheet.complete { (notice(Tone::Unknown, "The gateway is not known to this console.", "Its address and pin are left as placeholders. Fill them in from the manager before running step 2.")) }
                        dl.ev-facts {
                            div { dt { "Sensor" } dd { code { (sheet.hostname) } } }
                            div { dt { "Release file" } dd { code { (sheet.asset_name) } } }
                            div { dt { "Gateway" } dd { code { (sheet.gateway) } } }
                        }
                        ol.steps {
                            li { h3 { "On the manager: see what would change, then add it" } (commands(&sheet.step1)) }
                            li { h3 { "On the new machine, as root: check the pin and the gateway, then start the sensor" } (commands(&sheet.step2)) p.small { "The first command starts nothing unless the sensor's settings name exactly this gateway and this pin." } }
                            li { h3 { "On the manager: see that it reports" } (commands(&sheet.step3)) }
                        }
                        @if sheet.complete {
                            @let qr_payload = format!("spudguard-enroll:v1;host={};sensor={};arch={}", sheet.gateway, sheet.hostname, sheet.arch.code());
                            @if let Some(qr_svg) = crate::qr::svg_markup(&qr_payload, "Sensor gateway enrollment summary QR code") {
                                details.fold id="sensor-qr" {
                                    summary { "Sensor gateway QR" }
                                    div.fold-body {
                                        p.fine { "Non-secret gateway and sensor target summary (no key or password is encoded)." }
                                        (qr_svg)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::views::desk::{AdminLock, Looker};

    const CASE: &str = "evt-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn unlocked() -> Desk<'static> {
        Desk { who: Looker::Session("tok"), lock: AdminLock::Unlocked }
    }

    fn asked(setting: &str, request: &OwnerRequest, at: i64) -> Asked {
        Asked { seq: 1, at, setting: setting.to_owned(), new_value: request.code().unwrap() }
    }

    #[test]
    fn the_settings_cards_ask_only_for_an_unlocked_session_and_say_what_never_sleeps() {
        let list = [asked(AWAY_MODE, &OwnerRequest::Away(Some((24, "<b>trip</b>".into()))), 1_700_000_000)];
        let page = |desk| settings_cards(&SettingsCards { desk, asked: Some(&list), notify: true, ops: None, now: 1_700_000_100.0 }).into_string();
        let open = page(unlocked());
        for action in ["/settings/away", "/settings/maintenance", "/settings/quiet-hours", "/settings/notify-test"] {
            assert!(open.contains(&format!("method=\"post\" action=\"{action}\"")), "{action}");
        }
        assert!(open.contains("Critical alerts and a sensor that has been blinded can never be silenced"));
        assert!(open.contains("A provider that accepts the message has not delivered it"));
        assert!(open.contains("inputmode=\"numeric\" pattern=\"[0-9]*\"") && open.contains("away for 24 hours") && open.contains("I am back"));
        assert!(!open.contains("<b>trip") && !open.contains(" style=") && !open.contains("<script"));
        // Locked: what was asked is still read, at full contrast, and nothing asks for a change.
        let locked = page(Desk { who: Looker::Session("tok"), lock: AdminLock::Locked });
        assert!(locked.contains("away for 24 hours") && locked.contains("Unlock admin settings"));
        // A test notification sends a message out of the console: it waits for the unlock too.
        for action in ["/settings/away", "/settings/maintenance", "/settings/quiet-hours", "/settings/notify-test"] {
            assert!(!locked.contains(action), "{action}");
        }
        assert!(!locked.contains("<form") && locked.contains("id=\"notify-test\"") && locked.contains("A provider that accepts the message has not delivered it"));
        // Signed in on a console without admin settings: said so, and nothing to press.
        let not_set_up = page(Desk { who: Looker::Session("tok"), lock: AdminLock::NotSetUp });
        assert!(!not_set_up.contains("<form") && not_set_up.contains("Admin settings are not set up on this console"));
        let off = page(Desk::OFF);
        assert!(!off.contains("<form") && !off.contains("<input"));
        // The demo: the look of it.
        let sample = page(Desk::PREVIEW);
        assert!(!sample.contains("<form") && !sample.contains("<input") && sample.contains("aria-disabled=\"true\""));
    }

    #[test]
    fn a_chip_is_drawn_only_while_what_was_asked_has_not_passed() {
        let at = 1_700_000_000;
        let list = [
            asked(AWAY_MODE, &OwnerRequest::Away(Some((2, String::new()))), at),
            asked(MAINTENANCE, &OwnerRequest::Maintenance(Some((30, "host1".into(), String::new()))), at),
        ];
        let during = status_chips(Some(&list), at as f64 + 600.0);
        assert_eq!(during.len(), 2, "{during:?}");
        assert!(during.iter().all(|c| c.contains("asked for")) && during.iter().any(|c| c.contains("host1")));
        // The window is over after 30 minutes, away after two hours.
        assert_eq!(status_chips(Some(&list), at as f64 + 3_000.0).len(), 1);
        assert!(status_chips(Some(&list), at as f64 + 7_300.0).is_empty());
        assert!(status_chips(None, at as f64).is_empty());
        let back = [asked(AWAY_MODE, &OwnerRequest::Away(None), at)];
        assert!(status_chips(Some(&back), at as f64 + 1.0).is_empty());
    }

    #[test]
    fn the_backups_card_never_calls_what_is_not_known_good() {
        let card = |facts: Option<&BackupFacts>, desk, link| backup_card(&BackupCard { desk, facts, can_verify: true, link }).into_string();
        let nothing = card(None, unlocked(), false);
        assert!(nothing.contains("<span class=\"conf-level\">Unknown</span>") && !nothing.contains(">High<"));
        let partial = BackupFacts { newest_backup_age_secs: Some(3_600), last_verify: Some((86_400, true)), restore_tested_age_secs: None, independent_copy: None };
        let html = card(Some(&partial), unlocked(), false);
        assert!(html.contains("Moderate") && !html.contains(">High<") && html.contains("Not known"));
        assert!(html.contains("method=\"post\" action=\"/backups/verify\""));
        // On the Brief the card links to the page and has nothing to press.
        let linked = card(Some(&partial), unlocked(), true);
        assert!(linked.contains("href=\"/backups\"") && !linked.contains("<form"));
        assert!(!card(Some(&partial), Desk { who: Looker::Session("tok"), lock: AdminLock::Locked }, false).contains("<form"));
        let failed = verify_result(&BackupVerifyResult { ok: false, checked: 3, failed: 1, error_code: None }).into_string();
        assert!(failed.contains("A backup did not hold.") && failed.contains("1 of 3"));
        assert!(verify_result(&BackupVerifyResult { ok: true, checked: 0, failed: 0, error_code: None }).into_string().contains("No backup was checked."));
        assert!(verify_result(&BackupVerifyResult { ok: true, checked: 2, failed: 0, error_code: Some("<x>".into()) }).into_string().contains("could not be checked"));
    }

    #[test]
    fn a_case_can_be_drafted_only_unlocked_and_its_document_is_plain_text() {
        let part = case_part(unlocked(), CASE, None, true).into_string();
        assert!(part.contains(DRAFT_ONLY) && part.contains(&format!("action=\"/cases/{CASE}/routine-draft\"")));
        assert!(part.contains(&format!("href=\"/cases/{CASE}/export.json\"")) && part.contains("Read it before you share it"));
        let locked = case_part(Desk { who: Looker::Session("tok"), lock: AdminLock::Locked }, CASE, None, false).into_string();
        assert!(!locked.contains("<form") && !locked.contains("/export.json") && locked.contains(DRAFT_ONLY));
        let doc = serde_json::json!({"case": {"title": "<script>alert(1)</script>", "tags": ["a", null, true, 3]}, "empty": {}, "list": []});
        let page = export_document(Some("Sample data."), CASE, &doc);
        assert!(page.starts_with("<!DOCTYPE html><html lang=\"en\">") && page.ends_with("</html>"));
        assert!(page.contains("<main id=\"main\"><p class=\"banner\" role=\"status\"><strong>Sample data.</strong></p><h1>Case evt-"));
        assert!(page.contains("Read-only. ") && page.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        for never in ["<script", " style=", "<link", "<img", "href=", "src="] {
            assert!(!page.contains(never), "{never}");
        }
        assert!(!export_document(None, CASE, &doc).contains("class=\"banner\""));
    }

    #[test]
    fn the_sheet_for_a_sensor_holds_commands_as_text_and_a_refusal_repeats_nothing() {
        let gateway = crate::bridges::SensorGateway { host: "gateway.example.test".into(), port: 8443, key_sha256: "ab".repeat(32) };
        let sheet = crate::qol::sensor_sheet("aarch64", "host-9", Some(&gateway));
        let html = add_sensor(&AddSensor { sheet: Some(&sheet), sample: false }).into_string();
        assert!(html.contains("<details class=\"fold\" id=\"add-sensor\" open>") && html.contains("<form class=\"sheet-form\" method=\"get\" action=\"/machines\">"));
        assert!(html.contains("spudctl fleet add") && html.contains("host-9") && html.contains(&"ab".repeat(32)) && html.contains("<option value=\"aarch64\" selected>"));
        assert!(!html.contains("method=\"post\"") && !html.contains(" style="));
        let refused = crate::qol::sensor_sheet("x86_64", "$(reboot)", None);
        let html = add_sensor(&AddSensor { sheet: Some(&refused), sample: false }).into_string();
        assert!(html.contains("That sheet could not be written.") && !html.contains("reboot") && !html.contains("spudctl fleet add"));
        // The demo's: the sheet, said to be a sample, and nothing to press.
        let sample = add_sensor(&AddSensor { sheet: Some(&sheet), sample: true }).into_string();
        assert!(sample.contains("A sample sheet.") && sample.contains("spudctl fleet add") && !sample.contains("<form") && !sample.contains("<button") && !sample.contains("<input"));
        let closed = add_sensor(&AddSensor { sheet: None, sample: false }).into_string();
        assert!(closed.starts_with("<details class=\"fold\" id=\"add-sensor\">") && !closed.contains("<ol"));
    }
}
