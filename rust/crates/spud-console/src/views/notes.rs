//! "Worth knowing" on Today, and "Room, backups and waiting" in the manager's detail: the newer
//! health keys and the daily brief's quiet lines ([`crate::manager_notes`]).
//!
//! The short answer first: one plain line each, only for what there is to say, under a heading
//! that says none of them needs the owner. What needs the owner (disk space low, a high or
//! critical case waiting to be stored, an announced change that did not match) is on Needs you,
//! not here. The folders the sensors cannot watch are not seen, so they are on Needs you too; the
//! manager's detail keeps the standing line, there every day until it is fixed. A manager that sends none of these keys, and a brief without these lines, add
//! nothing: no heading, no empty card.

use maud::{Markup, html};

use super::{card, kv, line_mark, safe_text};
use crate::logic::{Tone, UNAVAILABLE, format_age, format_bytes, format_duration, format_time};
use crate::manager_notes::{BriefNotes, HealthNotes, InputWaiting, hole_words};

/// A place on disk in words.
pub fn place_words(name: &str) -> &'static str {
    match name {
        "state" => "where the manager keeps its state",
        "backups" => "where the backups go",
        _ => "another place the manager watches",
    }
}

/// An input in words, inside a sentence.
pub fn input_sentence_words(name: &str) -> String {
    match name {
        "main" => "the imported alert file".to_owned(),
        "agents" => "the sensors' input".to_owned(),
        other => format!("the input {}", safe_text(crate::live::input_words(other), 32)),
    }
}

fn clock(t: f64) -> String {
    let full = format_time(Some(t));
    full.get(11..16).map_or(full.clone(), |hm| format!("{hm} UTC"))
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The standing coverage line: "12 sensors cannot watch 36 folders they are set to watch (...).
/// This lasts until it is fixed."
pub fn coverage_line(h: &HealthNotes) -> Option<String> {
    let c = h.coverage.as_ref()?;
    if c.sensors == 0 {
        return c.readers_down.filter(|n| *n > 0).map(|n| format!("The root reader is not working on {}.", plural(n, "sensor", "sensors")));
    }
    let reasons: Vec<String> = c.by_reason.iter().filter(|(_, n)| *n > 0).map(|(r, n)| format!("{n} {}", hole_words(r))).collect();
    let mut line = format!(
        "{} cannot watch {} they are set to watch ({}). This lasts until it is fixed.",
        plural(c.sensors, "sensor", "sensors"),
        plural(c.folders(), "folder", "folders"),
        if reasons.is_empty() { "the reasons were not reported".to_owned() } else { reasons.join(", ") },
    );
    if let Some(down) = c.readers_down.filter(|n| *n > 0) {
        line.push_str(&format!(" The root reader is not working on {}.", plural(down, "sensor", "sensors")));
    }
    Some(line)
}

fn waiting_line(w: &InputWaiting) -> Option<String> {
    if !w.waiting {
        return None;
    }
    Some(format!(
        // No promise that nothing is lost: an input that waits can still record gaps (a file cut
        // short or replaced under it), and this line does not look at them.
        "{} has waited {} for room to store what it reads. It reads on when there is room.",
        capital(&input_sentence_words(&w.input)),
        format_duration(w.seconds.map(|s| s as f64)),
    ))
}

fn capital(text: &str) -> String {
    let mut c = text.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().collect::<String>() + c.as_str())
}

/// Today's "Worth knowing" lines, each with its tone: what the health record says now, then the
/// brief's quiet lines of its day.
pub fn quiet_lines(h: Option<&HealthNotes>, b: Option<&BriefNotes>) -> Vec<(Tone, String)> {
    let mut out = Vec::new();
    if let Some(h) = h {
        // Folders the sensors cannot watch are not here: what is not watched is not seen, so it is
        // on Needs you, sensor by sensor. The standing line stays in the manager's detail.
        if h.paused_now == Some(true) {
            let since = h.paused_since.map_or_else(String::new, |t| format!(" since {}", clock(t)));
            let backup = if h.backup.as_ref().and_then(|b| b.running) == Some(true) { " A backup is running." } else { "" };
            out.push((Tone::Warn, format!("The manager is standing back{since} because the machine it runs on is busy; it reads on when there is room.{backup}")));
        } else if let Some(b) = &h.backup
            && b.running == Some(true)
        {
            out.push((Tone::Info, "A backup of the manager's state is running now.".to_owned()));
        }
        if let Some(b) = &h.backup
            && b.running != Some(true)
        {
            match b.finished_seconds_ago {
                Some(s) if s > 2 * 86_400 => out.push((Tone::Warn, format!("The last backup of the manager's state finished {}.", format_age(Some(s as f64))))),
                Some(_) => {}
                None => out.push((Tone::Unknown, "When the last backup finished is not known.".to_owned())),
            }
        }
        for p in h.disk.iter().flat_map(|d| d.places.iter()) {
            match p.state.as_str() {
                "warning" => out.push((Tone::Warn, format!(
                    "Disk: {} free {}. The manager says so below 15%.",
                    p.free_percent.map_or_else(|| UNAVAILABLE.to_owned(), |f| format!("{f}%")),
                    place_words(&p.name),
                ))),
                "unknown" | "other" => out.push((Tone::Unknown, format!("Disk: the free space {} could not be read.", place_words(&p.name)))),
                _ => {}
            }
        }
        for w in h.waiting.iter().filter(|w| !w.urgent()) {
            if let Some(line) = waiting_line(w) {
                out.push((Tone::Warn, line));
            }
        }
        if let Some(c) = &h.caps
            && let Some(over) = c.over_any.filter(|n| *n > 0)
        {
            out.push((Tone::Info, format!(
                "Caps on closing: {} today past a cap (at most {} a machine and {} a rule a day). In practice they close nothing.",
                plural(over, "would-close was", "would-closes were"),
                c.per_machine.map_or_else(|| UNAVAILABLE.to_owned(), |n| n.to_string()),
                c.per_rule.map_or_else(|| UNAVAILABLE.to_owned(), |n| n.to_string()),
            )));
        }
    }
    if let Some(b) = b {
        let day = b.day.clone().map_or_else(|| "the brief's day".to_owned(), |d| safe_text(&d, 10));
        if let Some((count, machines)) = b.done_as_announced.filter(|(c, _)| *c > 0) {
            let on = machines.map_or_else(|| "a number of machines not reported".to_owned(), |m| plural(m, "machine", "machines"));
            out.push((Tone::Ok, format!("Done as announced on {day}: {}, on {on}.", plural(count, "change", "changes"))));
        }
        if let Some(matched) = b.announced_matched.filter(|n| *n > 0) {
            out.push((Tone::Ok, format!("Announced changes that matched on {day}: {matched}.")));
        }
        if let Some((total, folder)) = b.not_compared.filter(|(t, _)| *t > 0) {
            let mut why = Vec::new();
            if folder > 0 {
                why.push(format!("{folder} because the sensor sends no content for that folder"));
            }
            if total > folder {
                why.push(format!("{} because the sensor could not read their content", total - folder));
            }
            out.push((Tone::Info, format!("{} could not be compared on {day}: {}.", plural(total, "announced change", "announced changes"), why.join(", "))));
        }
        // The console's own words, then the machines as what they are (labelled), never inside
        // the sentence.
        if !b.delivering_again.is_empty() {
            let names: Vec<String> = b.delivering_again.iter().map(|n| safe_text(n, crate::manager_notes::NAME_CHARS)).collect();
            let n = names.len() as u64;
            // Of that day: whether it delivers now is said by today's lines.
            out.push((Tone::Info, format!("{} silent for part of {day} and delivered again that day. {}: {}.",
                plural(n, "sensor was", "sensors were"), if n == 1 { "Machine" } else { "Machines" }, names.join(", "))));
        }
        // The fact only: a re-read cannot bring back a file that came and went in between.
        if let Some(n) = b.recovered_losses.filter(|n| *n > 0) {
            out.push((Tone::Info, format!("{} lost file-change records on {day} and read the folders again.", plural(n, "sensor", "sensors"))));
        }
        if let Some(s) = b.stood_back_for_backup.filter(|s| *s > 0) {
            out.push((Tone::Info, format!("The manager stood back for {} on {day} while the backup ran.", format_duration(Some(s as f64)))));
        }
        if let Some(over) = b.caps_over.filter(|n| *n > 0) {
            out.push((Tone::Info, format!("Caps on closing on {day}: {} past a cap. In practice they close nothing.", plural(over, "would-close was", "would-closes were"))));
        }
    }
    out
}

/// The "Worth knowing" card, or nothing when there is nothing to say.
pub fn render_quiet(lines: &[(Tone, String)]) -> Markup {
    if lines.is_empty() {
        return html! {};
    }
    html! {
        section.card.worth-knowing #worth-knowing aria-label="Worth knowing" {
            header.card-head { h2 { "Worth knowing" } p.card-sub { "None of these needs you now." } }
            ul.quiet-lines { @for (tone, line) in lines { li { (line_mark(*tone)) (line) } } }
        }
    }
}

/// "Room, backups and waiting" in the manager's detail, or nothing for a manager that sends none
/// of it.
pub fn detail_card(h: &HealthNotes, now: f64) -> Markup {
    if h.disk.is_none() && h.backup.is_none() && h.waiting.is_empty() && h.paused_since.is_none() && h.caps.is_none() && h.coverage.is_none() {
        return html! {};
    }
    let mut rows: Vec<(&str, Markup)> = Vec::new();
    if let Some(d) = &h.disk {
        let places = if d.places.is_empty() {
            html! { "Room enough everywhere it looks (15% or more free)." }
        } else {
            html! { @for p in &d.places {
                div { (capital(place_words(&p.name))) ": "
                    @match p.state.as_str() {
                        "low" => "low, under 5% free",
                        "warning" => "under 15% free",
                        _ => "not known",
                    }
                    @if let (Some(free), Some(size)) = (p.free_bytes, p.size_bytes) { " (" (format_bytes(Some(free as f64))) " of " (format_bytes(Some(size as f64))) ")" }
                }
            } }
        };
        rows.push(("Disk space", places));
        rows.push(("Disk last looked at", html! { (format_age(d.checked_at.map(|t| now - t))) @if let Some(f) = d.failures.filter(|f| *f > 0) { " · " (f) " looks failed" } }));
    }
    if let Some(b) = &h.backup {
        rows.push(("Backup", html! {
            @match b.running { Some(true) => "Running now", Some(false) => "Not running", None => (UNAVAILABLE) }
            " · last finished " (format_age(b.finished_seconds_ago.map(|s| s as f64)))
        }));
    }
    if h.paused_since.is_some() || h.paused_now.is_some() {
        rows.push(("Standing back", html! {
            @match (h.paused_now, h.paused_since) {
                (Some(true), Some(t)) => { "Yes, since " (format_time(Some(t))) }
                (Some(true), None) => "Yes, since a time not reported",
                _ => "No",
            }
        }));
    }
    for w in &h.waiting {
        rows.push(("Input waiting for room", html! {
            (capital(&input_sentence_words(&w.input))) ": "
            @if w.waiting { "waiting " (format_duration(w.seconds.map(|s| s as f64))) } @else { "not waiting now" }
            @if let Some(level) = &w.highest_level { " · highest level waiting: " (safe_text(level, 16)) }
            @if let Some(n) = w.urgent_ahead.filter(|n| *n > 0) { " · " (n) " high or critical stored ahead from the room kept for them" }
        }));
    }
    if let Some(c) = &h.caps {
        rows.push(("Caps on closing (practice)", html! {
            "At most " (c.per_machine.map_or_else(|| UNAVAILABLE.to_owned(), |n| n.to_string())) " a machine and "
            (c.per_rule.map_or_else(|| UNAVAILABLE.to_owned(), |n| n.to_string())) " a rule a day; past a cap today: "
            (c.over_any.map_or_else(|| UNAVAILABLE.to_owned(), |n| n.to_string())) ". They close nothing in practice."
            @for m in &c.machines { div.fine { "Machine past it: " code.wrap { (safe_text(&m.name, crate::manager_notes::NAME_CHARS)) } " (" (m.would_close.map_or_else(|| UNAVAILABLE.to_owned(), |n| n.to_string())) ")" } }
            @for r in &c.rules { div.fine { "Rule past it: " code.wrap { (safe_text(&r.name, crate::manager_notes::NAME_CHARS)) } " (" (r.would_close.map_or_else(|| UNAVAILABLE.to_owned(), |n| n.to_string())) ")" } }
        }));
    }
    if let Some(line) = coverage_line(h) {
        rows.push(("Folders the sensors cannot watch", html! { (line) }));
    }
    card("Room, backups and waiting", Some("From the manager's health record"), kv(rows))
}
