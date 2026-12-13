//! What is in force on the manager now (Wave 26C), read from its own state files by the program
//! that runs the console: an away period, a maintenance window, the quiet hours, and the routine
//! drafts that wait for an admin. The chips on every page and the Settings cards say what is in
//! force, not only what was asked for.
//!
//! Every reading is bounded by the reader ([`MAX_DRAFTS`] drafts, short words). Nothing here is
//! written anywhere: a draft is shown, never applied.

use maud::{Markup, html};

use crate::logic::{Tone, format_time};
use crate::views::{line_mark, safe_text};

/// Drafts shown, at most (the manager keeps at most 64).
pub const MAX_DRAFTS: usize = 64;

/// The quiet hours in force: UTC minutes of the day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuietWindow {
    /// Switched on.
    pub enabled: bool,
    /// First quiet minute, `0..1440`.
    pub start_utc_minute: u16,
    /// First minute after the window, `0..1440`.
    pub end_utc_minute: u16,
    /// A high alert still wakes the phone.
    pub wake_on_high: bool,
}

const DAY: i64 = 86_400;

impl QuietWindow {
    /// A window the manager could hold: minutes in range, and not empty when on.
    pub fn valid(&self) -> bool {
        self.start_utc_minute < 1440 && self.end_utc_minute < 1440 && (!self.enabled || self.start_utc_minute != self.end_utc_minute)
    }

    /// Whether `now` (seconds since 1970) is inside the window.
    pub fn holds(&self, now: f64) -> bool {
        if !self.enabled || !self.valid() || !now.is_finite() {
            return false;
        }
        let minute = ((now.floor() as i64).rem_euclid(DAY) / 60) as u16;
        let (s, e) = (self.start_utc_minute, self.end_utc_minute);
        if s < e { (s..e).contains(&minute) } else { minute >= s || minute < e }
    }

    /// When the window next lets messages through: its end, if `now` is inside it; else the end
    /// of the next one. `None` when it is off.
    pub fn next_release(&self, now: f64) -> Option<i64> {
        if !self.enabled || !self.valid() || !now.is_finite() {
            return None;
        }
        let now = now.floor() as i64;
        let day = now - now.rem_euclid(DAY);
        let end = i64::from(self.end_utc_minute) * 60;
        // The first end strictly after now.
        [day + end, day + DAY + end].into_iter().find(|t| *t > now)
    }

    /// When the window next begins, if `now` is outside it.
    pub fn next_start(&self, now: f64) -> Option<i64> {
        if !self.enabled || !self.valid() || !now.is_finite() || self.holds(now) {
            return None;
        }
        let now = now.floor() as i64;
        let day = now - now.rem_euclid(DAY);
        let start = i64::from(self.start_utc_minute) * 60;
        [day + start, day + DAY + start].into_iter().find(|t| *t > now)
    }
}

/// What the manager holds in force now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpsState {
    /// The end of the away period running now, seconds since 1970.
    pub away_until: Option<i64>,
    /// The end of the site-wide maintenance window running now.
    pub maintenance_until: Option<i64>,
    /// The quiet hours set from the console, when any are.
    pub quiet: Option<QuietWindow>,
    /// Codes of the notes the reader could not read: what they would say is unknown.
    pub unreadable: Vec<String>,
}

/// One routine draft waiting for an admin.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutineDraft {
    /// The request it came from.
    pub seq: u64,
    /// When it was asked, seconds since 1970.
    pub asked_at: i64,
    /// Who asked.
    pub actor: String,
    /// The case.
    pub case_id: String,
    /// The machine.
    pub host: String,
    /// The rule.
    pub rule: String,
    /// The note.
    pub note: String,
}

/// `HH:MM`.
fn hhmm(minute: u16) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

/// "2026-12-12 07:00 UTC".
fn utc_minute(t: i64) -> String {
    let full = format_time(Some(t as f64));
    full.get(..16).map_or(full.clone(), |d| format!("{d} UTC"))
}

/// The chips for what is in force now, in plain words.
pub fn chips(s: &OpsState, now: f64) -> Vec<String> {
    let now_s = now.floor() as i64;
    let mut out = Vec::new();
    if let Some(until) = s.away_until.filter(|u| *u > now_s) {
        out.push(format!("Away until {}", utc_minute(until)));
    }
    if let Some(until) = s.maintenance_until.filter(|u| *u > now_s) {
        out.push(format!("Maintenance until {}", utc_minute(until)));
    }
    if let Some(q) = s.quiet.filter(|q| q.holds(now))
        && let Some(release) = q.next_release(now)
    {
        out.push(format!("Quiet hours until {}", utc_minute(release)));
    }
    out
}

/// The quiet hours in force, for the Settings card: whether they hold now and when they next let
/// messages through, with the hint for reading a UTC time.
pub fn quiet_in_force(s: Option<&OpsState>, now: f64) -> Markup {
    let Some(s) = s else { return html! {} };
    html! {
        div.in-force {
            @match s.quiet {
                Some(q) if q.enabled && q.valid() => {
                    p {
                        strong { "In force: " } (hhmm(q.start_utc_minute)) "\u{2013}" (hhmm(q.end_utc_minute)) " UTC"
                        @if !q.wake_on_high { ", high alerts wait too" }
                        "."
                    }
                    @if q.holds(now) {
                        @if let Some(r) = q.next_release(now) {
                            p.small { (line_mark(Tone::Info)) "Quiet now. Held messages go out at " time datetime=(rfc3339(r)) { (utc_minute(r)) } "." }
                        }
                    } @else if let Some(start) = q.next_start(now) {
                        p.small { "Not quiet now. The next quiet hours begin at " time datetime=(rfc3339(start)) { (utc_minute(start)) } "." }
                    }
                    p.fine { "Times are UTC. Your local time is UTC plus your time zone's offset (for example UTC\u{2212}5 in New York in winter, UTC+1 in Berlin)." }
                }
                Some(_) => p.small { "In force: no quiet hours (switched off)." },
                None => p.small { "In force: none set from the console. The manager's own notification settings apply." },
            }
            @for code in &s.unreadable { p.small { (line_mark(Tone::Unknown)) "A note could not be read: " code { (safe_text(code, 48)) } "." } }
        }
    }
}

fn rfc3339(t: i64) -> String {
    let full = format_time(Some(t as f64));
    match (full.get(..10), full.get(11..19)) {
        (Some(d), Some(h)) => format!("{d}T{h}Z"),
        _ => String::new(),
    }
}

/// The drafts that wait for an admin, read-only.
pub fn drafts_card(drafts: &crate::live::LiveReading<Vec<RoutineDraft>>) -> Markup {
    use crate::live::LiveReading;
    html! {
        section.card id="routine-drafts" aria-labelledby="routine-drafts-h" {
            div.ch { h2 id="routine-drafts-h" { "Pending routine drafts" } span.status.tone-info { "Read only" } }
            p { "A case marked as routine from a phone is kept here as a draft. " strong { "Nothing applies a draft" } ": an admin reads it and, if it is right, writes the binding on the manager." }
            @match drafts {
                LiveReading::Available(list) if list.is_empty() => p.small { (line_mark(Tone::Ok)) "No draft is waiting." },
                LiveReading::Available(list) => {
                    p.small { (list.len().min(MAX_DRAFTS)) " waiting, newest first." }
                    div.table-wrap {
                        table.stack {
                            thead { tr { th scope="col" { "Asked" } th scope="col" { "Case" } th scope="col" { "Machine" } th scope="col" { "Rule" } th scope="col" { "Note" } th scope="col" { "By" } } }
                            tbody {
                                @for d in list.iter().rev().take(MAX_DRAFTS) {
                                    tr {
                                        td data-label="Asked" { (format_time(Some(d.asked_at as f64))) }
                                        td data-label="Case" { @if crate::answers::is_case_id(&d.case_id) { a href=(format!("/cases/{}", d.case_id)) { code { (d.case_id) } } } @else { code { (safe_text(&d.case_id, 64)) } } }
                                        td data-label="Machine" { (safe_text(&d.host, 64)) }
                                        td data-label="Rule" { code { (safe_text(&d.rule, 32)) } }
                                        td data-label="Note" { (safe_text(&d.note, 120)) }
                                        td data-label="By" { (safe_text(&d.actor, 48)) }
                                    }
                                }
                            }
                        }
                    }
                }
                LiveReading::Busy => p.small { (line_mark(Tone::Unknown)) "The drafts could not be read just now. Reload in a moment." },
                LiveReading::Unavailable(ROUTINE_DRAFTS_NOT_SUPPLIED) => p.small { (line_mark(Tone::Info)) "This manager does not show its drafts to the console." },
                LiveReading::Unavailable(code) => p.small { (line_mark(Tone::Unknown)) "The drafts could not be read: " code { (safe_text(code, 48)) } "." },
            }
        }
    }
}

/// The drafts card in one fold of the Settings page (Wave 30D): its line counts the drafts that
/// wait, and it is open while any does.
pub fn drafts_fold(drafts: &crate::live::LiveReading<Vec<RoutineDraft>>) -> crate::views::settings::FoldPart {
    use crate::live::LiveReading;
    use crate::views::badge;
    let (title, status, open) = match drafts {
        LiveReading::Available(list) => {
            let n = list.len().min(MAX_DRAFTS);
            let status = if n == 0 { badge(Tone::Ok, "None waiting") } else { badge(Tone::Warn, &format!("{n} waiting for an admin")) };
            (format!("Pending routine drafts ({n})"), status, n > 0)
        }
        LiveReading::Unavailable(ROUTINE_DRAFTS_NOT_SUPPLIED) => ("Pending routine drafts".to_owned(), badge(Tone::Info, "Not shown by this manager"), false),
        _ => ("Pending routine drafts".to_owned(), badge(Tone::Unknown, "Not read just now"), false),
    };
    crate::views::settings::FoldPart { fold: crate::settings::PageFold::Drafts, title, status, note: None, open, body: drafts_card(drafts) }
}

/// What [`crate::live::LiveSource::routine_drafts`] answers by default.
pub const ROUTINE_DRAFTS_NOT_SUPPLIED: &str = "routine_drafts_not_supplied";
/// What [`crate::live::LiveSource::ops_state`] answers by default.
pub const OPS_STATE_NOT_SUPPLIED: &str = "ops_state_not_supplied";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::LiveReading;

    // 2026-12-12 00:00:00 UTC.
    const MIDNIGHT: f64 = 1_797_033_600.0;

    #[test]
    fn a_window_over_midnight_holds_and_releases_at_its_end() {
        let q = QuietWindow { enabled: true, start_utc_minute: 22 * 60, end_utc_minute: 7 * 60, wake_on_high: true };
        assert!(q.holds(MIDNIGHT + 3_600.0) && !q.holds(MIDNIGHT + 12.0 * 3_600.0) && q.holds(MIDNIGHT + 23.0 * 3_600.0));
        assert_eq!(q.next_release(MIDNIGHT + 3_600.0), Some(MIDNIGHT as i64 + 7 * 3_600));
        assert_eq!(q.next_release(MIDNIGHT + 23.0 * 3_600.0), Some(MIDNIGHT as i64 + DAY + 7 * 3_600));
        assert_eq!(q.next_start(MIDNIGHT + 12.0 * 3_600.0), Some(MIDNIGHT as i64 + 22 * 3_600));
        assert_eq!(q.next_start(MIDNIGHT + 3_600.0), None);
        let off = QuietWindow { enabled: false, ..q };
        assert_eq!((off.holds(MIDNIGHT + 3_600.0), off.next_release(MIDNIGHT)), (false, None));
        let s = OpsState { away_until: Some(MIDNIGHT as i64 + 7_200), maintenance_until: Some(MIDNIGHT as i64 - 1), quiet: Some(q), unreadable: vec![] };
        assert_eq!(chips(&s, MIDNIGHT + 3_600.0), vec!["Away until 2026-12-12 02:00 UTC".to_owned(), "Quiet hours until 2026-12-12 07:00 UTC".to_owned()]);
        let card = quiet_in_force(Some(&s), MIDNIGHT + 3_600.0).into_string();
        assert!(card.contains("22:00\u{2013}07:00 UTC") && card.contains("<time datetime=\"2026-12-12T07:00:00Z\">2026-12-12 07:00 UTC</time>") && card.contains("time zone"));
    }

    #[test]
    fn drafts_are_listed_read_only_and_escaped() {
        let d = RoutineDraft { seq: 1, asked_at: MIDNIGHT as i64, actor: "<i>owner</i>".into(), case_id: "case-1".into(), host: "files.example".into(), rule: "5402".into(), note: "nightly <job>".into() };
        let html = drafts_card(&LiveReading::Available(vec![d])).into_string();
        assert!(html.contains("nightly &lt;job&gt;") && !html.contains("<i>owner") && !html.contains("<form") && html.contains("Nothing applies a draft"));
        assert!(drafts_card(&LiveReading::Available(vec![])).into_string().contains("No draft is waiting"));
        assert!(drafts_card(&LiveReading::Unavailable(ROUTINE_DRAFTS_NOT_SUPPLIED)).into_string().contains("does not show its drafts"));
    }
}
