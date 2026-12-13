//! The sensors' black boxes (Wave 26C): each one's storage as a `<meter>` on the Machines page,
//! with the one-press random inspection; their coverage and recording gaps as a card on the
//! Overview; and the newest random inspection's receipt on the Brief.
//!
//! Everything here is read from the manager's health record ([`crate::blackbox`]) and drawn
//! escaped. A page with no black box to speak of draws none of these cards.
//!
//! Wave 30A: the pull of one named sensor's black box, and the Black-box pulls page
//! ([`search_page`]) that lists the newest pulls and searches what they brought back. Nothing a
//! sensor recorded is drawn while the admin settings are locked; when they are unlocked only the
//! bridge's short, redacted summaries are drawn, escaped once more here.

use maud::{Markup, html};

use super::admin::ADMIN_ANCHOR;
use super::desk::{Desk, Draw};
use super::{badge, line_mark, long_name, named_meter, notice, safe_text, stat};
use crate::blackbox::{BlackboxReading, LastAudit, StorageRow};
use crate::bridges::{BLACKBOX_SOURCES, BlackboxMachine, BlackboxPullSummary, BlackboxSearchPage, BlackboxSearchQuery, MAX_SEARCH_SCAN, MAX_SEARCH_TEXT, SpotAuditReceipt};
use crate::logic::{Tone, format_bytes, format_time};

/// Where the black boxes are on the Machines page.
pub const BLACKBOX_ANCHOR: &str = "/machines#black-boxes";
/// The Black-box pulls page: the newest pulls, and the search of what they brought back.
pub const SEARCH_PATH: &str = "/machines/blackbox";
/// Where the pull of one named sensor's black box is asked for.
pub const PULL_PATH: &str = "/machines/blackbox-pull";
/// The windows of a pull as the form offers them: the seconds, then the words.
pub const PULL_WINDOWS: [(&str, &str); 4] = [("300", "5 min"), ("900", "15 min"), ("1800", "30 min"), ("3600", "60 min")];
/// The window chosen first.
const DEFAULT_WINDOW: &str = "1800";

/// A device as drawn: the site's name as it is, a 64-hex id cut to its first twelve digits.
fn device(d: &str) -> String {
    match d.get(..12) {
        Some(head) if d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()) => format!("{head}\u{2026}"),
        _ => safe_text(d, 48),
    }
}

/// The site's name for a device when the bridge gave one, else the device as drawn.
fn name_of(d: &str, machines: &[BlackboxMachine]) -> String {
    machines.iter().find(|m| m.device == d).and_then(|m| m.label.as_deref()).map_or_else(|| device(d), |l| safe_text(l, 48))
}

/// A black box's machine as drawn: the site's name the reading carries
/// ([`BlackboxReading::apply_labels`]), else the bridge's ([`name_of`]), else the device.
fn shown(label: Option<&str>, d: &str, machines: &[BlackboxMachine]) -> String {
    label.map_or_else(|| name_of(d, machines), |l| safe_text(l, 48))
}

/// The sensors a pull may name, as a form's choices: the bridge's list when it gave one, else
/// the rows of the health record that name a device by its id.
fn pull_choices(machines: &[BlackboxMachine], rows: &[StorageRow]) -> Vec<(String, String)> {
    let words = |d: &str, label: Option<&str>| match label {
        Some(l) => format!("{} ({})", safe_text(l, 48), device(d)),
        None => device(d),
    };
    if machines.is_empty() {
        rows.iter().filter(|r| crate::validate::is_sha256_hex(&r.device)).map(|r| (r.device.clone(), words(&r.device, r.label.as_deref()))).collect()
    } else {
        machines.iter().filter(|m| crate::validate::is_sha256_hex(&m.device)).map(|m| (m.device.clone(), words(&m.device, m.label.as_deref()))).collect()
    }
}

/// The fields and the button of the pull of one sensor's black box.
fn pull_form(d: Draw<'_>, choices: &[(String, String)]) -> Markup {
    let options: Vec<(&str, &str)> = choices.iter().map(|(v, w)| (v.as_str(), w.as_str())).collect();
    let first = options.first().map_or("", |o| o.0);
    html! {
        @if options.is_empty() { p.small { (line_mark(Tone::Info)) "No sensor has reported a black box yet, so there is nothing to pull." } }
        @else {
            (d.post(PULL_PATH, html! {
                div.fields {
                    (d.select("bb-pull-device", "device", "Machine", &options, first))
                    (d.select("bb-pull-window", "window", "Window, ending now", &PULL_WINDOWS, DEFAULT_WINDOW))
                }
                (d.main_button("Pull selected black box"))
            }))
        }
    }
}

fn when(ms: Option<u64>) -> String {
    format_time(ms.map(|m| m as f64 / 1000.0))
}

/// What a box's recorder reported (Wave 30E round 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Recorder {
    /// Recording now.
    Recording,
    /// A state the sensor reports for a box that keeps no new routine records.
    Stopped,
    /// No state, or a word this console does not know: never counted as not recording.
    Unknown,
}

/// The sensor's box states (`spud-agent/src/blackbox.rs`, D6). `clear_wanted` still records: the
/// box is past its report share of the cap and asks the manager for a clear, but writes on.
/// `full_waiting` (at the cap: new routine records are dropped) and `paused_free_space` (under the
/// free-space floor) do not record. Any other word, or none, cannot be judged here.
fn recorder(r: &StorageRow) -> Recorder {
    match r.state.as_deref() {
        Some("recording" | "clear_wanted") => Recorder::Recording,
        Some("full_waiting" | "paused_free_space") => Recorder::Stopped,
        _ => Recorder::Unknown,
    }
}

/// A row's recorder state as a badge: recording, stopped in words, or unknown.
fn state_badge(r: &StorageRow) -> Markup {
    match (recorder(r), r.state.as_deref()) {
        (Recorder::Recording, Some("clear_wanted")) => html! { (badge(Tone::Ok, "Recording")) " " (badge(Tone::Info, "Asks for a clear")) },
        (Recorder::Recording, _) => badge(Tone::Ok, "Recording"),
        (Recorder::Stopped, Some("full_waiting")) => badge(Tone::Warn, "Not recording: full, waiting for a clear"),
        (Recorder::Stopped, _) => badge(Tone::Warn, "Not recording: low disk space"),
        (Recorder::Unknown, Some(s)) => badge(Tone::Unknown, &format!("State unknown: {}", safe_text(s, 32))),
        (Recorder::Unknown, None) => badge(Tone::Unknown, "State not reported"),
    }
}

fn status_badge(status: Option<&str>) -> Markup {
    match status {
        Some("clean") => badge(Tone::Ok, "Clean"),
        Some("pending") => badge(Tone::Info, "Under way"),
        Some(other) => badge(Tone::Bad, &safe_text(other, 24)),
        None => badge(Tone::Unknown, "Not inspected"),
    }
}

/// One sensor's row: its storage as a meter, and what needs the owner's eye.
fn row(r: &StorageRow, machines: &[BlackboxMachine]) -> Markup {
    let pct = match (r.used_mib, r.cap_mib) {
        (Some(u), Some(c)) => Some((u as f64 * 100.0 / c as f64).min(100.0)),
        _ => r.fill_percent.map(|f| f as f64),
    };
    let detail = match (r.used_mib, r.cap_mib) {
        (Some(u), Some(c)) => format!("{u} of {c} MiB"),
        _ => r.fill_percent.map_or_else(|| "size not reported".to_owned(), |f| format!("{f}% full")),
    };
    // Wave 30E: the name once, titled on its own span when long (never on the number beside it).
    let shown_name = shown(r.label.as_deref(), &r.device, machines);
    html! {
        li.bb-row {
            (named_meter(&shown_name, pct, &detail, long_name(&shown_name)))
            p.small.bb-marks {
                (state_badge(r))
                @if r.fill_percent.is_some_and(|f| f >= 90) { " " (badge(Tone::Bad, "Nearly full")) }
                @if r.held { " " (badge(Tone::Info, "Held for a case")) }
                @if r.pending_pull { " " (badge(Tone::Info, "Pull waiting")) }
                " " (status_badge(r.last_audit_status.as_deref()))
                @if let Some(m) = &r.mode { " " span.fine { (safe_text(m, 32)) } }
            }
        }
    }
}

/// The Machines page's card: every black box's storage, and the random inspection.
pub fn storage_card(r: &BlackboxReading, desk: Desk<'_>, can_audit: bool) -> Markup {
    storage_card_with(r, desk, can_audit, &[])
}

/// [`storage_card`] with the sensors the bridge listed ([`crate::bridges::BlackboxAuditUiBridge::list_boxes`]):
/// each row then carries the site's name for its sensor, and an unlocked session may pull the
/// black box of one sensor it names and open the Black-box pulls page.
pub fn storage_card_with(r: &BlackboxReading, desk: Desk<'_>, can_audit: bool, machines: &[BlackboxMachine]) -> Markup {
    if !r.any() {
        return html! {};
    }
    html! {
        section.card.blackboxes id="black-boxes" aria-labelledby="black-boxes-h" {
            div.ch { h2 id="black-boxes-h" { "Black boxes" } (coverage_badge(r)) }
            p { "Each sensor keeps a sealed recording of what it saw, so a quiet day can be checked afterwards. These bars use each recorder’s reported capacity. The per-sensor budgets above show planned limits. A mark appears above 90% full." }
            @if let Some(code) = &r.storage_error { (notice(Tone::Unknown, "The manager could not read its black-box list.", &format!("Code: {}. What it read before is below.", safe_text(code, 48)))) }
            @if let Some(code) = &r.audit_error { (notice(Tone::Warn, "The last random inspection could not be finished.", &format!("Code: {}.", safe_text(code, 48)))) }
            @if let Some(s) = r.summary {
                p.small { (s.sensors) " sensors with a black box \u{b7} " (s.needs_attention) " to look at \u{b7} " (s.held) " held \u{b7} " (s.pending_pull) " pulls waiting" @if s.omitted > 0 { " \u{b7} " (s.omitted) " more not listed" } }
            }
            @if r.rows.is_empty() { p.small { (line_mark(Tone::Info)) "No sensor has reported a black box yet." } }
            @else { ul.bb-rows { @for x in &r.rows { (row(x, machines)) } } }
            @if let Some(a) = &r.last_audit { p.small { "Newest inspection: " (shown(a.label.as_deref(), &a.device, machines)) ", " (when(a.completed_ms.or(a.created_ms))) " " (status_badge(a.status.as_deref())) } }
            @if can_audit {
                @if let Some(d) = desk.admin() {
                    (d.post("/machines/blackbox-audit", html! { (d.main_button("Pull random black box for inspection")) }))
                    p.small { "One sensor is picked at random by the manager; its recording is pulled and its seal and chain are checked. You see the receipt; nothing the sensor recorded is shown here." }
                    div.bb-pick {
                        h3 { "Pull a specific machine\u{2019}s black box" }
                        (pull_form(d, &pull_choices(machines, &r.rows)))
                        @if let Draw::Form(_) = d { p { a.button href=(SEARCH_PATH) { "Browse & search pulled black-box records \u{2192}" } } }
                    }
                } @else { (desk.admin_note(BLACKBOX_ANCHOR)) }
            }
        }
    }
}

/// The listed black boxes by what their recorders reported (Wave 30E round 1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    /// Recording now.
    pub recording: u64,
    /// Reported in a state that records nothing new: full, or paused for disk space.
    pub stopped: u64,
    /// No state reported, or one this console does not know: never counted as stopped.
    pub unknown: u64,
}

impl Listed {
    fn of(rows: &[StorageRow]) -> Self {
        rows.iter().fold(Self::default(), |mut l, x| {
            let n = match recorder(x) {
                Recorder::Recording => &mut l.recording,
                Recorder::Stopped => &mut l.stopped,
                Recorder::Unknown => &mut l.unknown,
            };
            *n = n.saturating_add(1);
            l
        })
    }

    /// Every listed box.
    pub fn total(&self) -> u64 {
        self.recording.saturating_add(self.stopped).saturating_add(self.unknown)
    }
}

/// The listed black boxes (Wave 30E): how many record now, how many reported that they do not,
/// and how many could not be told. `None` when the manager reports none, lists none, or could not
/// read its list: no share is made of a list that is not there. Over the listed rows only, never
/// the whole fleet.
pub fn listed_recording(r: &BlackboxReading) -> Option<Listed> {
    if !r.reported || r.rows.is_empty() || r.storage_error.is_some() {
        return None;
    }
    Some(Listed::of(&r.rows))
}

/// Every sensor with a black box (the manager's count when it gives one), how many of them are
/// listed, how many of the listed ones reported that they are not recording now, and how many
/// of the listed ones could not be told.
struct Coverage {
    total: u64,
    listed: u64,
    gaps: u64,
    unknown: u64,
}

impl Coverage {
    /// Sensors the manager counted but did not list.
    fn omitted(&self) -> u64 {
        self.total.saturating_sub(self.listed)
    }
}

fn coverage(r: &BlackboxReading) -> Coverage {
    let listed = r.rows.len() as u64;
    let total = r.summary.map_or(listed, |s| s.sensors.max(listed));
    let l = Listed::of(&r.rows);
    Coverage { total, listed, gaps: l.stopped, unknown: l.unknown }
}

fn coverage_badge(r: &BlackboxReading) -> Markup {
    let c = coverage(r);
    match (c.total, c.gaps, c.unknown) {
        (0, _, _) => badge(Tone::Unknown, "None reported"),
        // A state not reported, or not known here, is not a box that stopped.
        (_, 0, u) if u > 0 => badge(Tone::Unknown, &format!("{u} state unknown")),
        // What is not listed is not known to be recording.
        (_, 0, _) if c.omitted() > 0 => badge(Tone::Ok, "All listed recording"),
        (_, 0, _) => badge(Tone::Ok, "All recording"),
        (_, n, _) => badge(Tone::Warn, &format!("{n} not recording")),
    }
}

/// The Overview's card: how many sensors keep a black box, of how many named, how many are not
/// recording now and how many are nearly full. A count taken from the listed rows says so when
/// the list is shorter than the fleet; the manager's own count over every sensor is preferred.
pub fn coverage_card(r: &BlackboxReading, named: Option<u64>) -> Markup {
    if !r.any() {
        return html! {};
    }
    let c = coverage(r);
    let covered = match named {
        Some(n) if n > 0 => format!("{} of {n}", c.total),
        _ => c.total.to_string(),
    };
    let capped = c.omitted() > 0;
    let among = capped.then_some("among listed sensors");
    // Over every sensor when the manager counted it; else over the listed ones, and said so.
    let (full, full_note) = match r.summary.and_then(|s| s.fill_90_percent) {
        Some(n) => (n, None),
        None => (r.rows.iter().filter(|x| x.fill_percent.is_some_and(|f| f >= 90)).count() as u64, among),
    };
    html! {
        section.card.bb-coverage aria-labelledby="bb-coverage-h" {
            div.ch { h2 id="bb-coverage-h" { "Black-box coverage & recording gaps" } (coverage_badge(r)) }
            div.stats {
                (stat("Sensors with a black box", &covered, None, Some(if named.is_some_and(|n| c.total < n) { Tone::Warn } else { Tone::Ok }), Some(BLACKBOX_ANCHOR)))
                (stat("Not recording now", &c.gaps.to_string(), among, Some(if c.gaps == 0 { Tone::Ok } else { Tone::Warn }), Some(BLACKBOX_ANCHOR)))
                @if c.unknown > 0 { (stat("Recorder state unknown", &c.unknown.to_string(), Some("not reported, or not known here"), Some(Tone::Unknown), Some(BLACKBOX_ANCHOR))) }
                (stat("Nearly full", &full.to_string(), full_note, Some(if full == 0 { Tone::Ok } else { Tone::Bad }), Some(BLACKBOX_ANCHOR)))
            }
            @if capped { p.small { (line_mark(Tone::Info)) (c.omitted()) @if c.omitted() == 1 { " more sensor not listed" } @else { " more sensors not listed" } "; " (c.listed) " are shown." } }
            @if r.storage_error.is_some() { p.small { (line_mark(Tone::Unknown)) "The manager could not read its list just now: these counts may be old." } }
        }
    }
}

/// The Overview's card on a health record that is not current (Wave 30E round 1): the same
/// heading, and no count of what records now. An old record's recorder states are not shown as
/// now, as the Recovery figure beside it does not show them.
pub fn stale_coverage_card(r: &BlackboxReading) -> Markup {
    if !r.any() {
        return html! {};
    }
    html! {
        section.card.bb-coverage aria-labelledby="bb-coverage-h" {
            div.ch { h2 id="bb-coverage-h" { "Black-box coverage & recording gaps" } (badge(Tone::Unknown, "Can't tell")) }
            p.small { (line_mark(Tone::Unknown)) "The manager's health record is not current, so whether each black box is recording now is not shown. " a href=(BLACKBOX_ANCHOR) { "Every black box" } }
        }
    }
}

fn receipt_rows(a: &LastAudit) -> Markup {
    html! {
        dl.kv {
            div { dt { "Inspection" } dd { code { (safe_text(&a.audit_id, 64)) } } }
            div { dt { "Sensor" } dd { (shown(a.label.as_deref(), &a.device, &[])) } }
            div { dt { "Why" } dd { @match a.trigger.as_deref() { Some("quiet_day") => "A quiet day, picked at random", Some("operator") | Some("random") => "Asked for from the console", Some(t) => (safe_text(t, 32)), None => "Not reported" } } }
            @if let Some(day) = &a.utc_day { div { dt { "For the day" } dd { (safe_text(day, 16)) " (UTC)" } } }
            div { dt { "Outcome" } dd { (status_badge(a.status.as_deref())) } }
            div { dt { "Findings" } dd { (a.findings.map_or_else(|| "Not reported".to_owned(), |n| n.to_string())) } }
            div { dt { "Hash chain" } dd { @match a.chain_ok { Some(true) => (badge(Tone::Ok, "Whole")), Some(false) => (badge(Tone::Bad, "Broken")), None => (badge(Tone::Unknown, "Not checked yet")) } } }
            div { dt { "Started" } dd { (when(a.created_ms)) } }
            div { dt { "Finished" } dd { @if a.completed_ms.is_some() { (when(a.completed_ms)) } @else { "Still under way" } } }
        }
    }
}

/// The Brief's card: the newest random inspection, as a receipt.
pub fn receipt_card(r: &BlackboxReading) -> Markup {
    if !r.any() {
        return html! {};
    }
    html! {
        section.card.bb-receipt aria-labelledby="bb-receipt-h" {
            div.ch { h2 id="bb-receipt-h" { "Quiet-day random inspection receipt" } }
            @match &r.last_audit {
                Some(a) => {
                    p.small { "On a day with no attack, the manager picks a sensor at random and checks its black box: that its recording is sealed, whole and says what the sensor sent." }
                    (receipt_rows(a))
                }
                None => p.small { (line_mark(Tone::Info)) "No black box has been inspected yet. The first quiet day after the inspection is switched on picks one." },
            }
            p.fine { a href=(BLACKBOX_ANCHOR) { "Every black box" } }
        }
    }
}

/// The address of the Black-box pulls page filtered to one pull.
fn pull_href(pull_id: &str) -> String {
    format!("{SEARCH_PATH}?pull_id={}", crate::display::percent_encode(pull_id))
}

/// What asking for a random inspection gave.
pub fn spot_audit_receipt(r: &SpotAuditReceipt) -> Markup {
    receipt_of(r, true)
}

/// What asking for the pull of one named sensor's black box gave.
pub fn device_pull_receipt(r: &SpotAuditReceipt) -> Markup {
    receipt_of(r, false)
}

fn receipt_of(r: &SpotAuditReceipt, random: bool) -> Markup {
    html! {
        @if random { (notice(Tone::Ok, "Inspection asked for.", "A sensor was picked at random; its black box is being pulled and checked. The outcome is on the Brief and the Machines page once it is back.")) }
        @else { (notice(Tone::Ok, "Pull asked for.", "The black box of the machine you chose is being pulled and checked. The outcome is on the Black-box pulls page and the Machines page once it is back.")) }
        dl.kv {
            div { dt { "Inspection" } dd { code { (safe_text(&r.audit_id, 64)) } } }
            div { dt { "Pull" } dd { code { (safe_text(&r.pull_id, 64)) } } }
            div { dt { "Sensor" } dd { (device(&r.machine)) } }
            // A count of 0 is a count the bridge did not give: an inspection was asked for, so at
            // least one sensor could be picked.
            @if random && r.eligible > 0 { div { dt { "Picked from" } dd { (r.eligible) @if r.eligible == 1 { " sensor" } @else { " sensors" } } } }
            div { dt { "The pull lapses in" } dd { "about " ((r.expires_in_secs / 60).max(1)) " minutes" } }
        }
        p.fine {
            a href=(BLACKBOX_ANCHOR) { "Back to the black boxes" }
            " \u{b7} "
            a href=(pull_href(&r.pull_id)) { "View & search pulled records \u{2192}" }
        }
    }
}

// ------------------------------------------------------------- the Black-box pulls page (30A)

/// What the Black-box pulls page shows.
#[derive(Clone, Copy, Debug)]
pub enum SearchView<'a> {
    /// The admin settings are not unlocked on this device: the unlock prompt alone, nothing a
    /// sensor recorded, no pull and no search.
    Locked,
    /// The manager could not answer (its code).
    Failed(&'a str),
    /// Unlocked: the pull of one sensor, the newest pulls and the search.
    Shown {
        /// The session's CSRF token, for the pull's form.
        csrf: &'a str,
        /// What the bridge read.
        page: &'a BlackboxSearchPage,
        /// What was looked for, as checked.
        query: &'a BlackboxSearchQuery,
    },
}

/// The Black-box pulls page.
pub fn search_page(v: &SearchView<'_>) -> Markup {
    html! {
        p.fine { a href=(BLACKBOX_ANCHOR) { "\u{2190} Back to the black boxes" } }
        @match v {
            SearchView::Locked => {
                section.card.bb-locked aria-labelledby="bb-locked-h" {
                    div.ch { h2 id="bb-locked-h" { "Admin unlock needed" } }
                    p { (line_mark(Tone::Info)) "What a black box recorded is shown only while the admin settings are unlocked on this device. " a href=(ADMIN_ANCHOR) { "Unlock admin settings" } " to pull a black box or search what was pulled." }
                }
            }
            SearchView::Failed(code) => {
                (notice(Tone::Unknown, "The manager could not read its pulls just now.", &format!("Code: {}. Nothing was changed.", safe_text(code, 48))))
            }
            SearchView::Shown { csrf, page, query } => {
                section.card.bb-pull id="bb-pull" aria-labelledby="bb-pull-h" {
                    div.ch { h2 id="bb-pull-h" { "Pull a machine\u{2019}s black box" } }
                    p.small { "The sensor sends what its black box recorded over the window chosen, ending now, and the manager checks its seal and chain as for a random inspection. One pull per sensor at a time." }
                    (pull_form(Draw::Form(csrf), &pull_choices(&page.machines, &[])))
                }
                (recent_card(page))
                (search_card(page, query))
            }
        }
    }
}

fn pull_state(state: &str) -> Markup {
    match state {
        "pending" => badge(Tone::Info, "Pending"),
        "completed" => badge(Tone::Ok, "Completed"),
        "expired" => badge(Tone::Warn, "Expired"),
        "refused" => badge(Tone::Bad, "Refused"),
        other => badge(Tone::Unknown, &safe_text(other, 24)),
    }
}

fn verdict(p: &BlackboxPullSummary) -> Markup {
    let findings = p.findings_count.unwrap_or(0);
    match p.audit_status.as_deref() {
        None => badge(Tone::Unknown, "Not inspected"),
        Some("pending") => badge(Tone::Info, "Pending"),
        Some(_) if p.chain_ok == Some(false) => badge(Tone::Bad, "Chain broken"),
        Some("clean") if findings == 0 => badge(Tone::Ok, "Clean"),
        Some(_) if findings > 0 => badge(Tone::Bad, &format!("Findings: {findings}")),
        Some(other) => badge(Tone::Bad, &format!("Findings ({})", safe_text(other, 24))),
    }
}

fn when_ms(ms: u64) -> String {
    format_time(Some(ms as f64 / 1000.0))
}

/// The newest pulls.
fn recent_card(page: &BlackboxSearchPage) -> Markup {
    html! {
        section.card.bb-recent id="bb-recent" aria-labelledby="bb-recent-h" {
            div.ch { h2 id="bb-recent-h" { "Recent pulls" } }
            @if page.recent_pulls.is_empty() { p.small { (line_mark(Tone::Info)) "No black box has been pulled yet." } }
            @else {
                table.stack {
                    thead { tr {
                        th scope="col" { "Pull" }
                        th scope="col" { "Machine" }
                        th scope="col" { "State" }
                        th scope="col" { "Records & size" }
                        th scope="col" { "Inspection" }
                        th scope="col" { "Records" }
                    } }
                    tbody {
                        @for p in &page.recent_pulls {
                            @let label = self::shown(p.label.as_deref(), &p.device, &page.machines);
                            tr {
                                th scope="row" { code { (safe_text(&p.pull_id, 72)) } br; span.fine { (when_ms(p.created_ms)) } }
                                td data-label="Machine" title=[long_name(&label)] { (label) }
                                td data-label="State" { (pull_state(&p.state)) @if let Some(r) = &p.reason { " " span.fine { (safe_text(r, 32)) } } }
                                td data-label="Records & size" { (p.shipped_records) @if p.shipped_records == 1 { " record" } @else { " records" } " \u{b7} " (format_bytes(Some(p.shipped_bytes as f64))) }
                                td data-label="Inspection" { (verdict(p)) }
                                td data-label="Records" { a href=(pull_href(&p.pull_id)) { "Filter records" } }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// A select of the search's form, its first choice "any".
fn choice(id: &str, name: &str, label: &str, any: &str, current: Option<&str>, options: &[(String, String)]) -> Markup {
    html! {
        div.filter-field {
            label for=(id) { (label) }
            select id=(id) name=(name) {
                option value="" selected[current.is_none()] { (any) }
                @for (value, words) in options { option value=(value) selected[current == Some(value.as_str())] { (words) } }
            }
        }
    }
}

/// The address of a page of the search, with what was looked for.
fn page_href(query: &BlackboxSearchQuery, offset: usize) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (key, value) in [("device", &query.device), ("pull_id", &query.pull_id), ("source", &query.source), ("q", &query.q)] {
        if let Some(v) = value {
            parts.push(format!("{key}={}", crate::display::percent_encode(v)));
        }
    }
    if offset > 0 {
        parts.push(format!("offset={offset}"));
    }
    if parts.is_empty() { SEARCH_PATH.to_owned() } else { format!("{SEARCH_PATH}?{}", parts.join("&")) }
}

/// How a pull's records are kept: each event once, under the first pull that brought it.
pub const FIRST_COPY_NOTE: &str = "Each event is stored once under the first pull that collected it, so a later overlapping pull only lists newly seen records.";

/// The search and one page of what it found.
fn search_card(page: &BlackboxSearchPage, query: &BlackboxSearchQuery) -> Markup {
    let mut machines = pull_choices(&page.machines, &[]);
    // A machine asked for by its link that no longer reports a black box stays chosen, named as
    // the records or pulls found name it, else by its id.
    if let Some(chosen) = query.device.as_deref().filter(|c| !machines.iter().any(|(v, _)| v == c)) {
        let label = page.rows.iter().filter(|r| r.device == chosen).find_map(|r| r.label.as_deref())
            .or_else(|| page.recent_pulls.iter().filter(|p| p.device == chosen).find_map(|p| p.label.as_deref()));
        machines.push((chosen.to_owned(), label.map_or_else(|| device(chosen), |l| format!("{} ({})", safe_text(l, 48), device(chosen)))));
    }
    let mut pulls: Vec<(String, String)> = page.recent_pulls.iter().map(|p| (p.pull_id.clone(), safe_text(&p.pull_id, 72))).collect();
    // A pull asked for by its link that is no longer among the newest stays chosen.
    if let Some(chosen) = query.pull_id.as_deref().filter(|c| !pulls.iter().any(|(v, _)| v == c)) {
        pulls.push((chosen.to_owned(), safe_text(chosen, 72)));
    }
    let sources: Vec<(String, String)> = BLACKBOX_SOURCES.iter().map(|s| ((*s).to_owned(), (*s).to_owned())).collect();
    let shown = page.rows.len();
    html! {
        section.card.bb-search id="bb-search" aria-labelledby="bb-search-h" {
            div.ch { h2 id="bb-search-h" { "Search pulled records" } }
            p.small { "Only fields known to be harmless are shown, cut short; anything that looks like a password, a token or a key is replaced by [redacted]. Searching changes nothing on a sensor or in its black box." }
            form.case-search method="get" action=(SEARCH_PATH) role="search" aria-label="Search pulled black-box records" {
                div.filter-fields {
                    (choice("bb-device", "device", "Machine", "Any machine", query.device.as_deref(), &machines))
                    (choice("bb-pull-id", "pull_id", "Pull", "Any pull", query.pull_id.as_deref(), &pulls))
                    (choice("bb-source", "source", "Source", "Any source", query.source.as_deref(), &sources))
                }
                p.fine.bb-first-copy { (FIRST_COPY_NOTE) }
                label for="bb-q" { "Keyword" }
                div.search-row {
                    input id="bb-q" type="search" name="q" value=[query.q.as_deref()] maxlength=(MAX_SEARCH_TEXT)
                        autocomplete="off" autocapitalize="off" spellcheck="false" enterkeyhint="search";
                    button type="submit" { "Search" }
                }
                p.fine { a href=(SEARCH_PATH) { "Reset" } }
            }
            p.small.bb-count { "Showing " (shown) " of " (page.total_matched) " matched (scanned " (page.total_scanned) " newest records)." }
            @if page.scan_capped {
                (notice(Tone::Info, "Only the newest records were searched.", &format!("At most {MAX_SEARCH_SCAN} pulled records are looked at in one search. Choose a machine or a pull to reach older ones.")))
            }
            @if page.rows.is_empty() { p.small { (line_mark(Tone::Info)) "No pulled record matches." } }
            @else {
                table.stack.bb-results {
                    thead { tr {
                        th scope="col" { "Time (UTC)" }
                        th scope="col" { "Machine" }
                        th scope="col" { "Source" }
                        th scope="col" { "Kind" }
                        th scope="col" { "Summary" }
                    } }
                    tbody {
                        @for r in &page.rows {
                            @let label = self::shown(r.label.as_deref(), &r.device, &page.machines);
                            tr {
                                th scope="row" { (when_ms(r.received_ms)) }
                                td data-label="Machine" title=[long_name(&label)] { (label) }
                                td data-label="Source" { (badge(Tone::Info, &safe_text(&r.source, 16))) }
                                td data-label="Kind" { code { (safe_text(&r.kind, 48)) } }
                                td.bb-sum data-label="Summary" { (safe_text(&r.summary, crate::bridges::MAX_RECORD_SUMMARY)) }
                            }
                        }
                    }
                }
            }
            @if query.offset > 0 || page.has_more {
                nav.pager aria-label="Pages of pulled records" {
                    @if query.offset > 0 { a href=(page_href(query, query.offset.saturating_sub(query.limit))) { "\u{2190} Newer" } } @else { span {} }
                    @if page.has_more { a href=(page_href(query, query.offset.saturating_add(query.limit))) { "Older \u{2192}" } }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::views::desk::{AdminLock, Looker};
    use serde_json::json;

    fn reading() -> BlackboxReading {
        BlackboxReading::from_health(&json!({"feeds": {"agents": {
            "blackbox_storage": [
                {"device": "<b>files</b>", "used_mib": 92, "cap_mib": 100, "fill_percent": 92, "state": "recording", "mode": "retain_until_clear", "held": true, "pending_pull": false, "last_audit_status": "clean"},
                {"device": "a".repeat(64), "used_mib": 10, "cap_mib": 100, "fill_percent": 10, "state": "paused_free_space", "mode": "overwrite_oldest", "held": false, "pending_pull": true, "last_audit_status": null},
            ],
            "blackbox_storage_summary": {"sensors": 2, "shown": 2, "omitted": 0, "held": 1, "pending_pull": 1, "fill_90_percent": 1, "needs_attention": 2},
            "last_blackbox_audit": {"audit_id": "aud-1", "device": "desk.example", "trigger_kind": "quiet_day", "utc_day": "2026-12-11", "status": "clean", "findings": 0, "chain_ok": true, "created_ms": 1_765_400_000_000u64, "completed_ms": 1_765_400_060_000u64},
        }}}))
    }

    #[test]
    fn every_black_box_is_a_meter_with_no_inline_width_and_the_press_needs_the_unlock() {
        let r = reading();
        let unlocked = Desk { who: Looker::Session("tok"), lock: AdminLock::Unlocked };
        let html = storage_card(&r, unlocked, true).into_string();
        assert_eq!(html.matches("<meter ").count(), 2);
        assert!(html.contains("value=\"92.0\"") && html.contains("92 of 100 MiB") && html.contains("aaaaaaaaaaaa\u{2026}"));
        assert!(html.contains("action=\"/machines/blackbox-audit\"") && html.contains(">Pull random black box for inspection</button>"));
        assert!(html.contains("Nearly full") && html.contains("Held for a case") && html.contains("Pull waiting") && html.contains("1 not recording"));
        assert!(!html.contains(" style=") && !html.contains("<b>files") && html.contains("&lt;b&gt;files"));
        // Locked, or switched off: nothing to press.
        let locked = storage_card(&r, Desk { who: Looker::Session("tok"), lock: AdminLock::Locked }, true).into_string();
        assert!(!locked.contains("<form") && locked.contains("<meter "));
        assert!(!storage_card(&r, unlocked, false).into_string().contains("blackbox-audit"));
        // Nothing reported: no card at all.
        assert_eq!(storage_card(&BlackboxReading::default(), unlocked, true).into_string(), "");
    }

    #[test]
    fn the_overview_counts_coverage_and_gaps_and_the_brief_shows_the_receipt() {
        let r = reading();
        let kpi = coverage_card(&r, Some(3)).into_string();
        assert!(kpi.contains("Black-box coverage &amp; recording gaps") && kpi.contains("2 of 3") && kpi.contains("Not recording now"));
        let receipt = receipt_card(&r).into_string();
        assert!(receipt.contains("Quiet-day random inspection receipt") && receipt.contains("aud-1") && receipt.contains("A quiet day, picked at random") && receipt.contains("Whole"));
        assert!(receipt.contains("2025-12-10 20:54:20 UTC") && receipt.contains("2025-12-10 20:53:20 UTC"));
        let none = BlackboxReading { reported: true, ..Default::default() };
        assert!(receipt_card(&none).into_string().contains("No black box has been inspected yet"));
        assert_eq!(coverage_card(&BlackboxReading::default(), Some(3)).into_string(), "");
        let r = spot_audit_receipt(&SpotAuditReceipt { audit_id: "a<1>".into(), pull_id: "p1".into(), machine: "desk.example".into(), expires_in_secs: 600, eligible: 3 }).into_string();
        assert!(r.contains("a&lt;1&gt;") && r.contains("about 10 minutes") && r.contains("Picked from") && r.contains("3 sensors"));
    }

    /// L2: a receipt without the count of sensors it was picked from has no such row, never
    /// "Picked from: 0 sensors".
    #[test]
    fn a_receipt_without_the_count_has_no_picked_from_row() {
        let base = SpotAuditReceipt { audit_id: "a1".into(), pull_id: "p1".into(), machine: "desk.example".into(), expires_in_secs: 600, eligible: 0 };
        let none = spot_audit_receipt(&base).into_string();
        assert!(!none.contains("Picked from") && !none.contains("0 sensors") && none.contains("desk.example"), "{none}");
        let one = spot_audit_receipt(&SpotAuditReceipt { eligible: 1, ..base }).into_string();
        assert!(one.contains("Picked from") && one.contains(">1 sensor<"), "{one}");
    }

    fn machines() -> Vec<BlackboxMachine> {
        vec![
            BlackboxMachine { device: "a".repeat(64), label: Some("web-<1>.example".into()), used_mib: Some(10), cap_mib: Some(100), state: Some("recording".into()), pending_pull: false },
            BlackboxMachine { device: "b".repeat(64), label: None, ..Default::default() },
        ]
    }

    fn no_script_no_style(html: &str, what: &str) {
        for never in ["<script", " style=", "<style", "javascript:"] {
            assert!(!html.contains(never), "{never} in {what}: {html}");
        }
    }

    /// Wave 30A: an unlocked session names a sensor to pull and reaches the search; a row is
    /// drawn with the site's name; a locked one or the demo reaches neither.
    #[test]
    fn an_unlocked_session_may_pull_a_named_sensor_and_reach_the_search() {
        let r = reading();
        let unlocked = Desk { who: Looker::Session("tok"), lock: AdminLock::Unlocked };
        let html = storage_card_with(&r, unlocked, true, &machines()).into_string();
        no_script_no_style(&html, "storage card");
        assert!(html.contains("Pull random black box for inspection") && html.contains("action=\"/machines/blackbox-audit\""), "{html}");
        assert!(html.contains("action=\"/machines/blackbox-pull\"") && html.contains(">Pull selected black box</button>"), "{html}");
        assert!(html.contains("<select id=\"bb-pull-device\" name=\"device\">") && html.contains(&format!("<option value=\"{}\" selected>web-&lt;1&gt;.example (aaaaaaaaaaaa\u{2026})</option>", "a".repeat(64))), "{html}");
        assert!(html.contains(&format!("<option value=\"{}\">bbbbbbbbbbbb\u{2026}</option>", "b".repeat(64))), "{html}");
        for (secs, words) in PULL_WINDOWS {
            assert!(html.contains(&format!("value=\"{secs}\"")) && html.contains(words), "{secs}");
        }
        assert!(html.contains("href=\"/machines/blackbox\"") && html.contains("Browse &amp; search pulled black-box records"), "{html}");
        // The meter of the sensor the site names carries its name, not its id.
        assert!(html.contains("web-&lt;1&gt;.example") && !html.contains("web-<1>"), "{html}");
        // Without the bridge's list, the ids of the health record are the choices.
        let bare = storage_card(&r, unlocked, true).into_string();
        assert!(bare.contains(&format!("<option value=\"{}\" selected>aaaaaaaaaaaa\u{2026}</option>", "a".repeat(64))) && !bare.contains("&lt;b&gt;files&lt;/b&gt;</option>"), "{bare}");
        // Locked: neither form nor link.
        let locked = storage_card_with(&r, Desk { who: Looker::Session("tok"), lock: AdminLock::Locked }, true, &machines()).into_string();
        assert!(!locked.contains("<form") && !locked.contains("blackbox-pull") && !locked.contains("href=\"/machines/blackbox\""), "{locked}");
        // The demo: a sample with nothing to press and no link to records.
        let demo = storage_card_with(&r, Desk::PREVIEW, true, &[]).into_string();
        assert!(!demo.contains("<form") && demo.contains("Pull selected black box") && !demo.contains("href=\"/machines/blackbox\""), "{demo}");
    }

    /// Owner, 2026-12-12: the black boxes need the device or VM name. A signed-in session that
    /// has not unlocked admin sees the site's names on every row, on the newest inspection and on
    /// the Brief's receipt, escaped, and still nothing to press and no link to pulled records.
    #[test]
    fn a_locked_session_and_the_brief_see_the_sites_names_escaped_and_nothing_to_press() {
        let hex = "7a80c4c5709c".repeat(5) + "abcd";
        let mut r = BlackboxReading::from_health(&json!({"feeds": {"agents": {
            "blackbox_storage": [
                {"device": hex, "used_mib": 10, "cap_mib": 100, "state": "recording"},
                {"device": "b".repeat(64), "used_mib": 5, "cap_mib": 100, "state": "recording"},
            ],
            "last_blackbox_audit": {"audit_id": "aud-9", "device": hex, "status": "clean", "completed_ms": 1_765_400_060_000u64},
        }}}));
        r.apply_labels(&std::collections::BTreeMap::from([(hex.clone(), "web01".to_owned()), ("b".repeat(64), "<b>host</b>\u{7}".to_owned())]));
        let locked = Desk { who: Looker::Session("tok"), lock: AdminLock::Locked };
        let html = storage_card_with(&r, locked, true, &[]).into_string();
        no_script_no_style(&html, "locked storage card");
        assert!(html.contains("Newest inspection: web01, "), "{html}");
        assert!(html.contains("&lt;b&gt;host&lt;/b&gt;") && !html.contains("<b>host") && !html.contains('\u{7}'), "{html}");
        assert!(!html.contains("7a80c4c5709c") && !html.contains("bbbbbbbbbbbb"), "{html}");
        assert!(!html.contains("<form") && !html.contains("blackbox-pull") && !html.contains("href=\"/machines/blackbox\""), "{html}");
        assert_eq!(html.matches("<meter ").count(), 2);
        // The Brief's receipt names the machine too.
        let brief = receipt_card(&r).into_string();
        assert!(brief.contains("<dt>Sensor</dt><dd>web01</dd>") && !brief.contains("7a80c4c5709c"), "{brief}");
        // Unlocked without the bridge's list: the choices carry the site's name and the id.
        let unlocked = storage_card(&r, Desk { who: Looker::Session("tok"), lock: AdminLock::Unlocked }, true).into_string();
        assert!(unlocked.contains(&format!("<option value=\"{hex}\" selected>web01 (7a80c4c5709c\u{2026})</option>")), "{unlocked}");
        // No name: the id, cut short, as before.
        let bare = receipt_card(&BlackboxReading::from_health(&json!({"feeds": {"agents": {"last_blackbox_audit": {"audit_id": "a", "device": hex}}}}))).into_string();
        assert!(bare.contains("7a80c4c5709c\u{2026}"), "{bare}");
    }

    #[test]
    fn both_receipts_link_to_the_records_of_their_pull() {
        let base = SpotAuditReceipt { audit_id: "audit-1".into(), pull_id: "pull-0a1b".into(), machine: "web01".into(), expires_in_secs: 1800, eligible: 1 };
        for (html, random) in [(spot_audit_receipt(&base).into_string(), true), (device_pull_receipt(&base).into_string(), false)] {
            no_script_no_style(&html, "receipt");
            assert!(html.contains("href=\"/machines/blackbox?pull_id=pull-0a1b\"") && html.contains("View &amp; search pulled records"), "{html}");
            assert!(html.contains("href=\"/machines#black-boxes\"") && html.contains("Back to the black boxes"), "{html}");
            assert_eq!(html.contains("picked at random"), random, "{html}");
            assert_eq!(html.contains("Picked from"), random, "{html}");
        }
    }

    fn page() -> BlackboxSearchPage {
        let pull = |id: &str, state: &str, status: Option<&str>, chain: Option<bool>, findings: Option<u64>| BlackboxPullSummary {
            pull_id: id.into(),
            device: "a".repeat(64),
            label: Some("web01".into()),
            state: state.into(),
            shipped_records: 3,
            shipped_bytes: 4096,
            created_ms: 1_765_400_000_000,
            updated_ms: 1_765_400_060_000,
            audit_status: status.map(str::to_owned),
            chain_ok: chain,
            findings_count: findings,
            ..Default::default()
        };
        BlackboxSearchPage {
            machines: machines(),
            recent_pulls: vec![
                pull("pull-1", "completed", Some("clean"), Some(true), Some(0)),
                pull("pull-2", "completed", Some("findings"), Some(true), Some(2)),
                pull("pull-3", "pending", Some("pending"), None, None),
                pull("pull-4", "expired", None, None, None),
            ],
            rows: vec![crate::bridges::BlackboxRecordRow {
                id: 7,
                received_ms: 1_765_400_030_000,
                device: "b".repeat(64),
                label: None,
                pull_id: "pull-1".into(),
                original_event_id: "evt-1".into(),
                source: "journal".into(),
                kind: "<i>login</i>".into(),
                summary: "message=<script>alert(1)</script> \u{202e}x".into(),
            }],
            total_scanned: 2_000,
            total_matched: 120,
            scan_capped: true,
            has_more: true,
        }
    }

    #[test]
    fn the_pulls_page_shows_nothing_recorded_while_locked() {
        let locked = search_page(&SearchView::Locked).into_string();
        no_script_no_style(&locked, "locked");
        assert!(locked.contains("href=\"/settings#admin-access\"") && locked.contains("Unlock admin settings"), "{locked}");
        for never in ["<form", "<table", "Recent pulls", "Search pulled records", "pull-", "name=\"q\""] {
            assert!(!locked.contains(never), "{never}: {locked}");
        }
        let failed = search_page(&SearchView::Failed("database_busy")).into_string();
        assert!(failed.contains("database_busy") && !failed.contains("<form"), "{failed}");
    }

    #[test]
    fn the_pulls_page_lists_the_pulls_and_one_escaped_page_of_records() {
        let p = page();
        let query = BlackboxSearchQuery { device: Some("b".repeat(64)), q: Some("a b&c".into()), offset: 50, ..Default::default() };
        let html = search_page(&SearchView::Shown { csrf: "tok", page: &p, query: &query }).into_string();
        no_script_no_style(&html, "pulls page");
        // The pull of one sensor.
        assert!(html.contains("action=\"/machines/blackbox-pull\"") && html.contains("name=\"csrf\" value=\"tok\"") && html.contains(">Pull selected black box</button>"), "{html}");
        // The newest pulls, their state and their inspection.
        for word in ["Recent pulls", "Completed", "Pending", "Expired", "Clean", "Findings: 2", "4.0 KiB", "3 records", "href=\"/machines/blackbox?pull_id=pull-2\"", "Filter records"] {
            assert!(html.contains(word), "{word}: {html}");
        }
        // The search, its form a GET of this page.
        assert!(html.contains("method=\"get\" action=\"/machines/blackbox\"") && html.contains("name=\"q\" value=\"a b&amp;c\""), "{html}");
        assert!(html.contains(&format!("<option value=\"{}\" selected>bbbbbbbbbbbb\u{2026}</option>", "b".repeat(64))), "{html}");
        for s in BLACKBOX_SOURCES {
            assert!(html.contains(&format!("<option value=\"{s}\">{s}</option>")), "{s}");
        }
        assert!(html.contains("Showing 1 of 120 matched (scanned 2000 newest records).") && html.contains("Only the newest records were searched."), "{html}");
        // What the bridge gave is escaped, and a character that hides text is shown replaced.
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && html.contains("&lt;i&gt;login&lt;/i&gt;") && html.contains('\u{fffd}') && !html.contains('\u{202e}'), "{html}");
        // Both pages around this one keep what was looked for.
        let keep = format!("device={}&amp;q=a%20b%26c", "b".repeat(64));
        assert!(html.contains(&format!("href=\"/machines/blackbox?{keep}\"")) && html.contains(&format!("href=\"/machines/blackbox?{keep}&amp;offset=100\"")), "{html}");
        // Nothing to show.
        let empty = BlackboxSearchPage { machines: vec![], ..Default::default() };
        let none = search_page(&SearchView::Shown { csrf: "tok", page: &empty, query: &BlackboxSearchQuery::default() }).into_string();
        assert!(none.contains("No black box has been pulled yet.") && none.contains("No pulled record matches.") && none.contains("nothing to pull") && !none.contains("class=\"pager\""), "{none}");
    }

    /// 30A Low #1 and Medium #3: a machine asked for by its link that no longer reports a black
    /// box stays chosen (by the name the records give it, else its id), so the pages around keep
    /// it; and the page says that each event is kept once, under the first pull that brought it.
    #[test]
    fn a_machine_no_longer_listed_stays_chosen_and_the_first_copy_rule_is_said() {
        let gone = "9".repeat(64);
        let query = BlackboxSearchQuery { device: Some(gone.clone()), offset: 50, ..Default::default() };
        let p = page();
        assert!(!p.machines.iter().any(|m| m.device == gone));
        let html = search_page(&SearchView::Shown { csrf: "tok", page: &p, query: &query }).into_string();
        no_script_no_style(&html, "gone machine");
        assert!(html.contains(&format!("<option value=\"{gone}\" selected>999999999999\u{2026}</option>")), "{html}");
        assert!(html.contains(&format!("href=\"/machines/blackbox?device={gone}\"")), "{html}");
        assert!(html.contains(FIRST_COPY_NOTE), "{html}");
        // Named by the records found for it, escaped.
        let mut named = page();
        named.rows[0].device = gone.clone();
        named.rows[0].label = Some("<old>vm".into());
        let html = search_page(&SearchView::Shown { csrf: "tok", page: &named, query: &query }).into_string();
        assert!(html.contains(&format!("<option value=\"{gone}\" selected>&lt;old&gt;vm (999999999999\u{2026})</option>")), "{html}");
        // The machine is chosen, not "any machine".
        assert!(html.contains("<option value=\"\">Any machine</option>"), "{html}");
    }

    fn fleet(sensors: u64, listed: usize, full_listed: usize, summary: Option<serde_json::Value>) -> BlackboxReading {
        let rows: Vec<serde_json::Value> = (0..listed)
            .map(|i| {
                let fill = if i < full_listed { 95 } else { 10 };
                json!({"device": format!("sensor-{i}.example"), "used_mib": fill, "cap_mib": 100, "fill_percent": fill, "state": "recording", "mode": "overwrite_oldest", "held": false, "pending_pull": false, "last_audit_status": "clean"})
            })
            .collect();
        let mut agents = json!({"blackbox_storage": rows});
        if let Some(mut s) = summary {
            s["sensors"] = json!(sensors);
            s["shown"] = json!(listed);
            s["omitted"] = json!(sensors.saturating_sub(listed as u64));
            agents["blackbox_storage_summary"] = s;
        }
        BlackboxReading::from_health(&json!({"feeds": {"agents": agents}}))
    }

    /// The figure of a stat: its label, then its value and its note, if any.
    fn figure(html: &str, label: &str) -> String {
        let at = html.find(&format!("<dt>{label}</dt>")).unwrap_or_else(|| panic!("no {label} in {html}"));
        let rest = &html[at..];
        let end = rest.find("</dd>").unwrap();
        let mut text = String::new();
        let mut inside = false;
        for ch in rest[..end].chars() {
            match ch {
                '<' => inside = true,
                '>' => inside = false,
                c if !inside => text.push(c),
                _ => {}
            }
        }
        text
    }

    /// 28E-M2: "Nearly full" counts every sensor when the manager counted it, and a count taken
    /// from a list shorter than the fleet says so, with how many were left out.
    #[test]
    fn the_coverage_counts_say_whether_they_cover_the_fleet_or_the_listed_sensors() {
        // 20 sensors, 16 listed (all recording, 4 of them nearly full), 20 nearly full over all.
        let capped = coverage_card(&fleet(20, 16, 4, Some(json!({"held": 0, "pending_pull": 0, "fill_90_percent": 20, "needs_attention": 20}))), None).into_string();
        assert_eq!(figure(&capped, "Nearly full"), "Nearly full20");
        assert_eq!(figure(&capped, "Not recording now"), "Not recording now0among listed sensors");
        assert!(capped.contains("4 more sensors not listed; 16 are shown."), "{capped}");
        assert!(capped.contains("All listed recording") && !capped.contains(">All recording<"), "{capped}");
        assert_eq!(figure(&capped, "Sensors with a black box"), "Sensors with a black box20");
        // The complete list: no note and nothing left out.
        let whole = coverage_card(&fleet(3, 3, 1, Some(json!({"held": 0, "pending_pull": 0, "fill_90_percent": 1, "needs_attention": 1}))), Some(3)).into_string();
        assert_eq!(figure(&whole, "Nearly full"), "Nearly full1");
        assert_eq!(figure(&whole, "Not recording now"), "Not recording now0");
        assert!(!whole.contains("not listed") && !whole.contains("among listed") && whole.contains(">All recording<"), "{whole}");
        // No summary at all: the rows are all there is, and nothing claims to be left out.
        let bare = coverage_card(&fleet(0, 2, 1, None), None).into_string();
        assert_eq!(figure(&bare, "Nearly full"), "Nearly full1");
        assert!(!bare.contains("not listed") && !bare.contains("among listed"), "{bare}");
        // An older summary without the fleet's count of full boxes: never drawn as 0; the listed
        // rows give it, and say they are the listed ones.
        let older = coverage_card(&fleet(20, 16, 4, Some(json!({"held": 0, "pending_pull": 0, "needs_attention": 4}))), None).into_string();
        assert_eq!(figure(&older, "Nearly full"), "Nearly full4among listed sensors");
        assert!(older.contains("4 more sensors not listed"), "{older}");
        let parsed = fleet(20, 16, 4, Some(json!({"held": 0, "pending_pull": 0, "needs_attention": 4})));
        assert_eq!(parsed.summary.map(|s| s.fill_90_percent), Some(None));
        // One left out is one sensor.
        let one = coverage_card(&fleet(4, 3, 0, Some(json!({"fill_90_percent": 0}))), None).into_string();
        assert!(one.contains("1 more sensor not listed; 3 are shown."), "{one}");
    }

    /// Wave 30E round 1 (High #1): a box with no state, or with a word this console does not
    /// know, is counted as "state unknown", never as not recording; only `full_waiting` and
    /// `paused_free_space` are, and `clear_wanted` still records.
    #[test]
    fn a_missing_or_unknown_recorder_state_is_never_counted_as_not_recording() {
        let row = |d: &str, state: Option<&str>| json!({"device": d, "used_mib": 10, "cap_mib": 100, "fill_percent": 10, "state": state, "mode": "overwrite_oldest", "held": false, "pending_pull": false, "last_audit_status": "clean"});
        let of = |rows: Vec<serde_json::Value>| BlackboxReading::from_health(&json!({"feeds": {"agents": {"blackbox_storage": rows}}}));
        // Recording, and two that cannot be told: none is a gap.
        let unknown = of(vec![row("on.example", Some("recording")), row("none.example", None), row("odd.example", Some("mystery_state"))]);
        assert_eq!(listed_recording(&unknown), Some(Listed { recording: 1, stopped: 0, unknown: 2 }));
        let card = coverage_card(&unknown, Some(3)).into_string();
        assert_eq!(figure(&card, "Not recording now"), "Not recording now0");
        assert_eq!(figure(&card, "Recorder state unknown"), "Recorder state unknown2not reported, or not known here");
        assert!(card.contains("<span class=\"status tone-unknown\">") && card.contains("2 state unknown"), "{card}");
        assert!(!card.contains("not recording<") && !card.contains("tone-warn") && !card.contains(">All recording<"), "{card}");
        let boxes = storage_card(&unknown, Desk::OFF, false).into_string();
        assert!(boxes.contains("State not reported") && boxes.contains("State unknown: mystery_state") && boxes.contains("2 state unknown"), "{boxes}");
        assert!(!boxes.contains("tone-warn") && !boxes.contains("not recording"), "{boxes}");
        // The sensor's two stopped states are gaps, the unknown ones are still not; asking for a
        // clear is still recording.
        let mixed = of(vec![
            row("full.example", Some("full_waiting")),
            row("disk.example", Some("paused_free_space")),
            row("wants.example", Some("clear_wanted")),
            row("none.example", None),
            row("odd.example", Some("mystery_state")),
        ]);
        assert_eq!(listed_recording(&mixed), Some(Listed { recording: 1, stopped: 2, unknown: 2 }));
        let card = coverage_card(&mixed, None).into_string();
        assert_eq!(figure(&card, "Not recording now"), "Not recording now2");
        assert_eq!(figure(&card, "Recorder state unknown"), "Recorder state unknown2not reported, or not known here");
        assert!(card.contains("2 not recording"), "{card}");
        let boxes = storage_card(&mixed, Desk::OFF, false).into_string();
        assert!(boxes.contains("Not recording: full, waiting for a clear") && boxes.contains("Not recording: low disk space") && boxes.contains("Asks for a clear"), "{boxes}");
        // Every box known: no unknown figure is drawn.
        assert!(!coverage_card(&reading(), Some(3)).into_string().contains("Recorder state unknown"));
    }

    /// Wave 30E round 1 (Medium #3): on a record that is not current the Overview's card says it
    /// cannot tell, and counts no gap.
    #[test]
    fn the_stale_coverage_card_counts_no_gap() {
        let html = stale_coverage_card(&reading()).into_string();
        assert!(html.contains("Can&#39;t tell") || html.contains("Can't tell"), "{html}");
        assert!(html.contains("is not current") && !html.contains("Not recording now") && !html.contains("not recording"), "{html}");
        no_script_no_style(&html, "stale coverage");
        assert_eq!(stale_coverage_card(&BlackboxReading::default()).into_string(), "");
    }

    /// Wave 30E: a machine's name in a storage row, a recent pull and a found record is drawn as
    /// one style; a long one is titled from the same bounded text, on the name alone, never on the
    /// number beside it; a short one carries no title.
    #[test]
    fn a_long_machine_name_is_titled_on_itself_alone() {
        const LONG: &str = "a-machine-with-a-rather-long-name.example";
        let mut r = reading();
        r.rows[0].label = Some(LONG.into());
        let html = storage_card(&r, Desk::OFF, false).into_string();
        assert!(html.contains(&format!("<div class=\"meter-label\"><span title=\"{LONG}\">{LONG}</span><span class=\"num\">92 of 100 MiB</span></div>")), "{html}");
        assert!(html.contains("<div class=\"meter-label\"><span>aaaaaaaaaaaa\u{2026}</span>"), "a short name has no title: {html}");
        assert_eq!(listed_recording(&r), Some(Listed { recording: 1, stopped: 1, unknown: 0 }));
        assert_eq!(listed_recording(&BlackboxReading::default()), None);
        let mut p = page();
        p.recent_pulls[0].label = Some(LONG.into());
        p.rows[0].label = Some(LONG.into());
        let html = search_page(&SearchView::Shown { csrf: "tok", page: &p, query: &BlackboxSearchQuery::default() }).into_string();
        assert_eq!(html.matches(&format!("<td data-label=\"Machine\" title=\"{LONG}\">{LONG}</td>")).count(), 2, "{html}");
        assert!(html.contains("<td data-label=\"Machine\">web01</td>"), "a short name has no title: {html}");
    }
}
