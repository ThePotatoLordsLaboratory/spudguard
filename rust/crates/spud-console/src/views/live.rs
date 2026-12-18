//! Pages for a live-shadow manager state: overview, cases, notifications, source.
//!
//! Every value comes from a manager that is still running and from stored alerts, so all text is
//! untrusted: it reaches the page only through maud (escaped) and [`safe_text`]. A store that is
//! busy, or data that cannot be read, is said so plainly and is never shown as empty or healthy.
//! A health record older than the stale limit is shown with a warning above it and its numbers are
//! labelled as of the time they were written.

use maud::{Markup, html};

use super::{badge, card, kv, notice, safe_text, stat};
use crate::live::{
    AgentAgeing, AgentAgeingReading, AgentAnnouncementsReading, AgentCases, AgentCasesMode, AgentCasesReading,
    AgentDeviceHealth, AgentDeviceView, AgentDevices, AgentDevicesReading, AgentEventTime, AgentEventTimeReading,
    AgentNativeReading, AgentRoutineBindingsReading, Closing, ClosingClassView, ClosingDeferredReading, ClosingMode,
    ClosingProgressReading, ClosingReading, FeedView, Freshness, LiveCase, LiveDevice, LiveInput,
    LiveNotificationQuery, LiveNotifications, LiveReading, LiveSourceReport, Overview, STALE_AFTER_SECONDS,
};
use crate::logic::{
    Tone, UNAVAILABLE, format_age, format_bytes, format_duration, format_time, severity_tone, state_label, state_tone,
};

fn count(value: Option<u64>) -> String {
    value.map_or_else(|| UNAVAILABLE.to_owned(), |n| n.to_string())
}

fn unreadable<T>(reading: &LiveReading<T>, what: &str) -> Option<Markup> {
    match reading {
        LiveReading::Available(_) => None,
        LiveReading::Busy => Some(notice(
            Tone::Warn,
            "Store busy.",
            &format!(
                "The manager was writing, and this page does not wait for it. {what} not shown. Reload in a moment."
            ),
        )),
        LiveReading::Unavailable(code) => Some(html! {
            (notice(Tone::Unknown, &format!("{what}: unknown."), &format!("The data {}.", crate::live::not_read_words(code))))
            p.fine { "Code: " code { (code) } }
        }),
    }
}

fn switch(name: &str, value: Option<&str>) -> Markup {
    let (tone, text) = match value {
        None => (Tone::Unknown, "Not reported".to_owned()),
        Some("none") => (Tone::Ok, "Off".to_owned()),
        Some(other) => (Tone::Warn, format!("On ({})", safe_text(other, 40))),
    };
    html! { div.kv-row { dt { (name) } dd { (badge(tone, &text)) } } }
}

fn code_or_none(value: Option<&str>) -> Markup {
    match value {
        Some(c) => html! { (badge(Tone::Bad, &safe_text(c, 64))) },
        None => html! { "None" },
    }
}

/// Live overview of the manager's own health record.
pub fn render_overview(reading: &LiveReading<Overview>) -> Markup {
    let Some(o) = (match reading {
        LiveReading::Available(o) => Some(o),
        _ => None,
    }) else {
        return html! {
            (unreadable(reading, "The health record").unwrap_or_default())
            p.fine { "The overview comes from the manager's health record only." }
            (nav_links())
        };
    };
    let (headline, age_text) = match o.freshness {
        Freshness::Fresh { age } => (
            notice(
                Tone::Ok,
                "Health record is current.",
                &format!("Written {}. The manager reports on itself about every upkeep pass.", format_age(Some(age))),
            ),
            format_age(Some(age)),
        ),
        Freshness::Stale { age } => (
            notice(
                Tone::Bad,
                "STALE: this record is not live.",
                &format!(
                    "It was written {}, more than {} minutes ago. The manager may have stopped. Everything below is as of {}, not now.",
                    format_age(Some(age)),
                    (STALE_AFTER_SECONDS / 60.0).round(),
                    format_time(o.generated_at)
                ),
            ),
            format_age(Some(age)),
        ),
        Freshness::Unknown => (
            notice(
                Tone::Bad,
                "Not live: the record has no usable time.",
                "It has no timestamp, or its time is ahead of this clock. Do not read it as current.",
            ),
            UNAVAILABLE.to_owned(),
        ),
    };
    let stale = !o.is_live();
    let scope = if stale { "As of the last record (stale)" } else { "From the manager's health record" };
    let class = if stale { "stale-values" } else { "live-values" };
    html! {
        (headline)
        @if o.mode.as_deref() != Some("shadow_live") {
            (notice(Tone::Warn, "Unexpected mode.", &format!("The record reports mode {}.", o.mode.as_deref().map_or_else(|| "not reported".to_owned(), |m| safe_text(m, 40)))))
        }
        div class=(class) {
            (card("What is on", Some(scope), html! {
                dl.kv {
                    (switch("Notification publication", o.publication.as_deref()))
                    (switch("Model review", o.model.as_deref()))
                    (switch("Enforcement", o.execution.as_deref()))
                }
                p.fine { "Shadow means no phone alerts, no model calls and no host changes unless one of these says On." }
            }))
            (card("Source and lag", Some(scope), html! {
                div.stats {
                    (stat("Record age", &age_text, o.generated_at.map(|t| format_time(Some(t))).as_deref(), Some(if stale { Tone::Bad } else { Tone::Ok }), None))
                    @if o.finishing_replaced_file == Some(true) {
                        (stat("Behind the source", "Finishing an older file", Some("The alert file was replaced; the old one is read to its end first."), Some(Tone::Info), None))
                    } @else {
                        (stat("Behind the source", &o.bytes_behind.map_or_else(|| UNAVAILABLE.to_owned(), |b| format_bytes(Some(b as f64))), Some("Bytes not yet read"), Some(match o.bytes_behind { Some(0) => Tone::Ok, Some(_) => Tone::Info, None => Tone::Unknown }), Some("/source")))
                    }
                }
                (kv(vec![
                    ("Read position in the alert file", html! { (count(o.source_offset)) " bytes" }),
                ]))
                @if !o.counters.is_empty() {
                    h3 { "Counted since the state began" }
                    (counters(&o.counters))
                }
            }))
            @if let Some(m) = cases_from_agent_records(&o.agent_cases, scope) { (m) }
            @if let Some(m) = closing_by_class(&o.closing, scope) { (m) }
            (card("Hot queue: the working store", Some(scope), html! {
                div.stats {
                    (stat("Hot cases", &count(o.hot_cases), o.hot_capacity.map(|c| format!("of {c} slots")).as_deref(), None, Some("/case-list?store=hot")))
                    (stat("Hot queue size", &o.hot_bytes.map_or_else(|| UNAVAILABLE.to_owned(), |b| format_bytes(Some(b as f64))), None, None, None))
                }
                @if !o.hot_by_state.is_empty() { (counters_labelled(&o.hot_by_state)) }
                p.fine { "Finished cases stay hot for " (o.hot_hold_seconds.map_or_else(|| UNAVAILABLE.to_owned(), |s| format_duration(Some(s as f64)))) ", then move to the archive." }
            }))
            (card("Pauses and waits", Some(scope), html! {
                (kv(vec![
                    ("Reading paused (no room)", html! { (count(o.paused_polls)) " times" }),
                    ("Store waited for (busy or failing)", html! { (count(o.store_waits)) " times" }),
                    ("A batch is being held", match o.holding_batch {
                        Some(true) => badge(Tone::Warn, "Yes: waiting for the store"),
                        Some(false) => badge(Tone::Ok, "No"),
                        None => badge(Tone::Unknown, UNAVAILABLE),
                    }),
                    ("Records skipped after a long wait", html! { (count(o.skipped_after_wait)) }),
                ]))
            }))
            (card("Errors", Some(scope), html! {
                (kv(vec![
                    ("Last error", code_or_none(o.last_error.as_deref())),
                    ("Last failed upkeep step", code_or_none(o.last_upkeep_error.as_deref())),
                    ("Upkeep passes with a failure", html! { (count(o.upkeep_failures)) }),
                ]))
            }))
            (card("Archive and long-term store", Some(scope), html! {
                div.stats {
                    (stat("Waiting to be sealed", &count(o.cold_waiting), None, None, Some("/case-list?store=archived")))
                    (stat("Sealed cases", &count(o.sealed_records), o.sealed_parts.map(|p| format!("in {p} part(s), limit {}", o.part_limit.map_or_else(|| UNAVAILABLE.to_owned(), |l| l.to_string()))).as_deref(), None, Some("/case-list?store=sealed")))
                }
                (kv(vec![
                    ("Archive file", html! { (o.cold_archive_bytes.map_or_else(|| UNAVAILABLE.to_owned(), |b| format_bytes(Some(b as f64)))) }),
                    ("Sealed parts total", html! { (o.sealed_bytes.map_or_else(|| UNAVAILABLE.to_owned(), |b| format_bytes(Some(b as f64)))) }),
                ]))
            }))
            (card("Notifications", Some(scope), html! {
                (kv(vec![
                    ("Sent since start", html! { (count(o.notifications_sent)) }),
                    ("Failed since start", html! { (count(o.notifications_failed)) }),
                    ("Batches recorded, never sent", html! { (count(o.would_notify_batches)) }),
                ]))
                @if !o.notifications_by_state.is_empty() { (counters_labelled(&o.notifications_by_state)) }
                p.fine { a href="/notifications" { "Open the outbox" } }
            }))
            (card("Extra inputs", Some(scope), html! {
                // "None configured" only for a list that is there and empty.
                @if !o.feeds_read { p { "Not reported." } }
                @else if o.feeds.is_empty() { p { "None configured." } }
                @for f in &o.feeds { (feed(f)) }
            }))
            @if let Some(m) = devices_from_health(&o.agent_devices, scope, o.notes.watch_totals, matches!(o.freshness, Freshness::Fresh { .. })) { (m) }
            (super::notes::detail_card(&o.notes, o.generated_at.unwrap_or(0.0) + match o.freshness { Freshness::Fresh { age } | Freshness::Stale { age } => age, Freshness::Unknown => 0.0 }))
            @if let Some(m) = keeping_old_agent_records(&o.agent_ageing, scope) { (m) }
            @if let Some(w) = &o.brief_writer { (brief_writer_card(w, scope)) }
        }
        (nav_links())
    }
}

fn counters(rows: &[(String, u64)]) -> Markup {
    html! { dl.kv { @for (k, v) in rows { div.kv-row { dt { (safe_text(k, 40)) } dd.num { (v) } } } } }
}

fn counters_labelled(rows: &[(String, u64)]) -> Markup {
    html! { p.fine { @for (i, (k, v)) in rows.iter().enumerate() { @if i > 0 { " · " } (state_text(k)) ": " (v) } } }
}

fn state_text(state: &str) -> String {
    match state {
        "pending" | "processing" | "needs_review" | "incomplete" => state_label(state).to_owned(),
        other => safe_text(other, 40),
    }
}

fn feed(f: &FeedView) -> Markup {
    let sensor_bad = f.sensor_state.as_deref().is_some_and(|s| matches!(s, "blind" | "faulted" | "dead" | "stopped"));
    let sensor_warn = f.sensor_state.as_deref() == Some("degraded");
    let tone = match (f.state.as_deref(), f.last_error.is_some(), sensor_bad, sensor_warn) {
        (_, true, _, _) | (Some("error"), _, _, _) | (_, _, true, _) => Tone::Bad,
        (Some("stale"), _, _, _) | (_, _, _, true) => Tone::Warn,
        (Some("following"), _, _, _) => Tone::Ok,
        (Some(_), _, _, _) => Tone::Info,
        (None, _, _, _) => Tone::Unknown,
    };
    let mut rows = vec![(
        "Behind the file",
        html! { (f.bytes_behind.map_or_else(|| UNAVAILABLE.to_owned(), |b| format_bytes(Some(b as f64)))) },
    )];
    if f.file_age_seconds.is_some() {
        rows.push((
            "Upstream file age",
            html! {
                (format_duration(f.file_age_seconds))
                @if let Some(lim) = f.stale_after_seconds { " · limit " (format_duration(Some(lim as f64))) }
            },
        ));
    }
    if let Some(heard) = f.receiver_heard_seconds {
        rows.push(("Receiver last heard something", html! { (format_age(Some(heard as f64))) }));
    }
    if let Some(sensor_st) = f.sensor_state.as_deref() {
        let s_tone = match sensor_st {
            "running" | "quiet" => Tone::Ok,
            "degraded" => Tone::Warn,
            "blind" | "faulted" | "dead" | "stopped" => Tone::Bad,
            _ => Tone::Unknown,
        };
        rows.push((
            "Network sensor status",
            html! {
                (badge(s_tone, &safe_text(sensor_st, 32)))
                @if let Some(age) = f.sensor_age_seconds { " · " (format_age(Some(age as f64))) }
            },
        ));
    }
    if f.alerts_admitted.is_some() || f.alerts_refused.is_some() || f.alerts_dropped_overflow.is_some() {
        let adm = f.alerts_admitted.unwrap_or(0);
        let refu = f.alerts_refused.unwrap_or(0);
        let ovf = f.alerts_dropped_overflow.unwrap_or(0);
        rows.push((
            "Wire anomaly alerts",
            html! {
                (adm) " admitted"
                @if refu > 0 { ", " (badge(Tone::Warn, &format!("{refu} refused"))) }
                @if ovf > 0 { ", " (badge(Tone::Warn, &format!("{ovf} overflow-dropped"))) }
                @if let Some(err) = f.last_alert_error.as_deref() { " · last: " code { (safe_text(err, 48)) } }
            },
        ));
    }
    rows.extend([
        ("Lines read", html! { (count(f.lines_read)) }),
        ("Cases admitted", html! { (count(f.admitted)) }),
        ("Lines rejected", html! { (f.rejected_total()) @if !f.rejected.is_empty() { " (" @for (i, (k, v)) in f.rejected.iter().enumerate() { @if i > 0 { ", " } (safe_text(k, 48)) " " (v) } ")" } }),
        ("Polls paused", html! { (count(f.paused_polls)) @if let Some(r) = &f.pause_reason { " · last: " (safe_text(r, 64)) } }),
        ("Gaps recorded", html! { (count(f.gaps)) }),
        ("Last error", code_or_none(f.last_error.as_deref())),
    ]);
    let heading = match f.name.strip_prefix("netsensor:").filter(|s| !s.is_empty()) {
        Some(id) => format!("Network sensor · {}", safe_text(id, 32)),
        None => safe_text(crate::live::input_words(&f.name), 40),
    };
    html! {
        div.host {
            div.host-head { h3 { (heading) } (badge(tone, &f.state.as_deref().map_or_else(|| "Not reported".to_owned(), |s| safe_text(s, 40)))) }
            (kv(rows))
        }
    }
}

fn nav_links() -> Markup {
    html! {
        p.jump {
            a href="/case-list" { "Cases" } " · " a href="/notifications" { "Notifications" } " · " a href="/source" { "Source" }
        }
    }
}

// ---------------------------------------------------------------- agent cases

fn mode_text(mode: AgentCasesMode) -> &'static str {
    match mode {
        AgentCasesMode::Off => "Off",
        AgentCasesMode::Shadow => "Shadow: decides but creates nothing",
        AgentCasesMode::On => "On: creates cases",
    }
}

fn mode_tone(mode: AgentCasesMode) -> Tone {
    match mode {
        AgentCasesMode::Off => Tone::Ok,
        AgentCasesMode::Shadow => Tone::Info,
        AgentCasesMode::On => Tone::Warn,
    }
}

/// The page's words for one outcome. A name this build does not know is shown as it is, so a
/// newer manager's outcome is never dropped.
fn outcome_text(name: &str) -> String {
    match name {
        "evidence_only" => "Evidence only".to_owned(),
        "no_match" => "No rule matched".to_owned(),
        "routine" => "Routine".to_owned(),
        "case" => "Becomes a case".to_owned(),
        "would_be_case" => "Would be a case (shadow)".to_owned(),
        "unclassified" => "Unclassified".to_owned(),
        other => safe_text(other, 40),
    }
}

/// The page's words for one evidence-only code. Codes are the manager's own names.
fn code_text(name: &str) -> String {
    match name {
        "other" => "Other (over the per-code limit)".to_owned(),
        other => safe_text(other, 48),
    }
}

fn labelled_counts(rows: &[(String, u64)], label: fn(&str) -> String) -> Markup {
    html! { dl.kv { @for (k, v) in rows { div.kv-row { dt { (label(k)) } dd.num { (v) } } } } }
}

fn counts_or_unavailable(rows: Option<&[(String, u64)]>, label: fn(&str) -> String) -> Markup {
    match rows {
        Some(rows) => labelled_counts(rows, label),
        None => html! { p.fine { "Not available." } },
    }
}

/// Whether the step holds its place, why, and how often it has.
fn hold_text(c: &AgentCases) -> Markup {
    match c.holding {
        Some(true) => html! {
            (badge(Tone::Warn, "Yes: holding its place"))
            " · " (c.hold_reason.as_deref().map_or_else(|| "reason not reported".to_owned(), |r| safe_text(r, 64)))
            @if let Some(n) = c.holds_since_start { " · held " (n) " time(s) since the manager started" }
        },
        Some(false) => html! { (badge(Tone::Ok, "No")) },
        None => html! { (badge(Tone::Unknown, UNAVAILABLE)) },
    }
}

fn agent_cases_body(c: &AgentCases) -> Markup {
    if c.mode == AgentCasesMode::Off {
        return html! {
            p {
                (badge(Tone::Ok, mode_text(c.mode)))
                " Nothing is decided from sensor records, so they add no cases."
            }
        };
    }
    html! {
        (kv(vec![
            ("Mode", badge(mode_tone(c.mode), mode_text(c.mode))),
            ("Records waiting to be decided", html! { (count(c.undecided)) }),
            ("Records decided", html! { (count(c.decided)) }),
        ]))
        h3 { "Outcomes of the records decided" }
        (counts_or_unavailable(c.outcomes.as_deref(), outcome_text))
        h3 { "Records counted evidence only, by code" }
        (counts_or_unavailable(c.codes.as_deref(), code_text))
        (kv(vec![
            ("Devices the site file does not name", html! { (count(c.unmapped_devices)) }),
            ("Records from those devices", html! { (count(c.unmapped_records)) }),
            ("Holding its place", hold_text(c)),
            ("Last error", code_or_none(c.last_error.as_deref())),
        ]))
        @if let Some(m) = routine_bindings(c) { (m) }
        @if let Some(m) = announcements(c) { (m) }
        (event_time_section(c))
        (native_section(c))
        h3 { "Admission of the cases it created" }
        (kv(vec![
            ("Cases waiting for admission", html! { (count(c.admission.pending)) }),
            ("Cases admitted to the case store", html! { (count(c.admission.admitted)) }),
            ("Admissions that found the case already there", html! { (count(c.admission.duplicates)) }),
            ("Cases the store refused", html! { (count(c.admission.refused)) }),
        ]))
    }
}

/// The page's words for one kind of routine binding. A kind this build does not know is shown by
/// its code, so a newer manager's kind is never dropped.
pub(crate) fn binding_kind_text(kind: &str) -> String {
    match kind {
        "integration" => "Integration accounts".to_owned(),
        "session" => "Service-account sessions".to_owned(),
        "admin_ssh" => "Approved administrator SSH sessions".to_owned(),
        "admin_sudo" => "Approved administrator sudo sessions".to_owned(),
        "audit_host" => "Audit commands of one machine".to_owned(),
        "package" => "Package manager".to_owned(),
        "service_sudo" => "Scheduled service-account sudo jobs".to_owned(),
        other => safe_text(other, 48),
    }
}

/// The site's routine bindings and what matched today. Absent on an older manager.
fn routine_bindings(c: &AgentCases) -> Option<Markup> {
    let absent = c.routine_bindings == AgentRoutineBindingsReading::Absent && c.routine_bindings_today.is_none();
    if absent {
        return None;
    }
    let totals = match &c.routine_bindings {
        AgentRoutineBindingsReading::Absent => html! {},
        AgentRoutineBindingsReading::Unreadable => html! { p.fine { "Not available." } },
        AgentRoutineBindingsReading::Reported(b) => kv(vec![
            ("Routine bindings in the site file", html! { (count(b.count)) }),
            ("Bindings that matched nothing in seven days", html! { (count(b.unmatched_7_days)) }),
        ]),
    };
    let today = match c.routine_bindings_today.as_deref() {
        Some([]) => html! { p.fine { "No routine binding matched a record today." } },
        Some(rows) => labelled_counts(rows, binding_kind_text),
        None => html! { p.fine { "Not available." } },
    };
    Some(html! {
        h3 { "Routine bindings" }
        (totals)
        p.fine { "Matches today, by kind of binding" }
        (today)
        p.fine { "A binding that matches nothing may be wrong, or no longer needed." }
    })
}

/// The owner's announcements of planned file changes. Absent on an older manager.
fn announcements(c: &AgentCases) -> Option<Markup> {
    let report = match &c.announcements {
        AgentAnnouncementsReading::Absent => return None,
        AgentAnnouncementsReading::Unreadable => {
            return Some(html! {
                h3 { "Announced changes" }
                p.fine { "Not available." }
            });
        }
        AgentAnnouncementsReading::Reported(a) => a,
    };
    let mismatch = match report.mismatch {
        Some(0) => badge(Tone::Ok, "None"),
        Some(n) => badge(Tone::Warn, &n.to_string()),
        None => badge(Tone::Unknown, UNAVAILABLE),
    };
    Some(html! {
        h3 { "Announced changes" }
        (kv(vec![
            ("Announcements in force", html! { (count(report.live)) }),
            ("Changes that matched an announcement", html! { (count(report.announced)) }),
            ("Changes that did not match", mismatch),
            ("Announcement note", code_or_none(report.note_error.as_deref())),
        ]))
        p.fine { "A change you announced beforehand and that matches is expected. One with another content, or after the window, did not match: look at that file. A note that cannot be read means no announcement is in force." }
    })
}

/// Event time: the wait, the records waiting, and the records out of order. Absent on an older
/// manager, which is said by showing nothing.
fn event_time_section(c: &AgentCases) -> Markup {
    let counts = || {
        kv(vec![
            ("Records late or out of order", html! { (count(c.late_records)) }),
            ("Records ahead of the manager's clock", html! { (count(c.ahead_records)) }),
            ("Records forced (judged before their turn)", html! { (count(c.forced_records)) }),
        ])
    };
    match &c.event_time {
        AgentEventTimeReading::Absent => html! {},
        AgentEventTimeReading::Unreadable => html! {
            h3 { "Event time" }
            p.fine { "Not available." }
            (counts())
        },
        AgentEventTimeReading::Reported(e) => {
            let wait = match e.reorder_seconds {
                Some(s) => format!("{s} seconds"),
                None => UNAVAILABLE.to_owned(),
            };
            html! {
                h3 { "Event time" }
                (kv(vec![
                    ("Reorder wait", html! { (wait) }),
                    ("Records waiting for the wait to pass", html! { (count(e.held)) }),
                    ("Records late or out of order", html! { (count(c.late_records)) }),
                    ("Records ahead of the manager's clock", html! { (count(c.ahead_records)) }),
                    ("Records forced (judged before their turn)", html! { (count(c.forced_records)) }),
                ]))
                p.fine { "A record waits up to the reorder wait so that one machine's records are judged in the order they happened." }
                p.fine { "Late: the record arrived further behind its machine's newest record than the wait allows. It is judged on its own and takes no part in counting rules." }
                p.fine { "Ahead: the machine's clock is ahead of the manager's. Check its time service." }
                p.fine { "Forced: more records were waiting than could be held, so some were judged early." }
                @if let Some(m) = engine_counts(e) { (m) }
            }
        }
    }
}

/// The engine's own event-time totals, when it reported any of them.
fn engine_counts(e: &AgentEventTime) -> Option<Markup> {
    let reported = e.late_events.is_some()
        || e.forced_releases.is_some()
        || e.asset_evictions.is_some()
        || e.ahead_events.is_some()
        || e.ignored_results.is_some()
        || e.engine_errors.is_some()
        || e.read_through.is_some()
        || e.decided_beyond_position.is_some();
    if !reported {
        return None;
    }
    let mut rows: Vec<(&str, Markup)> = Vec::new();
    if e.read_through.is_some() || e.decided_beyond_position.is_some() {
        rows.push(("Records read through", html! { (count(e.read_through)) }));
        rows.push(("Records decided ahead of a held one", html! { (count(e.decided_beyond_position)) }));
    }
    rows.push(("Records the engine saw arrive late", html! { (count(e.late_events)) }));
    rows.push(("Records released before their wait passed", html! { (count(e.forced_releases)) }));
    rows.push(("Machine identities dropped to make room", html! { (count(e.asset_evictions)) }));
    rows.push(("Records the engine saw ahead of the clock", html! { (count(e.ahead_events)) }));
    rows.push(("Rule results ignored", html! { (count(e.ignored_results)) }));
    rows.push(("Engine errors", html! { (count(e.engine_errors)) }));
    Some(html! {
        h3 { "The engine's own counts since its state began" }
        (kv(rows))
    })
}

/// The second, built-in rule set. Absent on an older manager.
fn native_section(c: &AgentCases) -> Markup {
    match &c.native {
        AgentNativeReading::Absent => html! {},
        AgentNativeReading::Unreadable => html! {
            h3 { "Second rule set" }
            p.fine { "Not available." }
        },
        AgentNativeReading::Reported(n) => html! {
            h3 { "Second rule set" }
            (kv(vec![
                ("Findings", html! { (count(n.findings)) }),
                ("Cases only it named", html! { (count(n.named)) }),
                ("Lines whose text could not be read", html! { (count(n.unreadable_lines)) }),
                ("Errors", html! { (count(n.errors)) }),
            ]))
            p.fine { "The second, built-in rule set looked at every record. \"Cases only it named\" counts the cases it raised that the site's own rules did not." }
            p.fine { "A line whose text could not be read (too long, or cut) becomes a case at medium, at most one a minute per machine and program: someone could hide a command behind a very long line." }
        },
    }
}

/// The deciding step's own report. Absent on an older manager, which is said by showing nothing.
fn cases_from_agent_records(reading: &AgentCasesReading, scope: &str) -> Option<Markup> {
    match reading {
        AgentCasesReading::Absent => None,
        AgentCasesReading::Unreadable => Some(card(
            "Cases from sensor records",
            Some(scope),
            notice(
                Tone::Unknown,
                "Not available.",
                "The health record's sensor cases member is there but could not be read. This page shows no guess.",
            ),
        )),
        AgentCasesReading::Reported(c) => Some(card("Cases from sensor records", Some(scope), agent_cases_body(c))),
    }
}

// ---------------------------------------------------------------- closing

fn closing_mode_text(mode: &ClosingMode) -> String {
    match mode {
        ClosingMode::Off => "Off: no way of closing is tried".to_owned(),
        ClosingMode::Shadow => "Shadow: records every decision and closes nothing".to_owned(),
        ClosingMode::Unknown(code) => format!("Unknown mode: {}", safe_text(code, 32)),
    }
}

fn closing_mode_tone(mode: &ClosingMode) -> Tone {
    match mode {
        ClosingMode::Off => Tone::Ok,
        ClosingMode::Shadow => Tone::Info,
        ClosingMode::Unknown(_) => Tone::Unknown,
    }
}

/// The page's words for one way of closing. A class this build does not know is shown by its
/// code, so a newer manager's class is never dropped.
pub(crate) fn closing_class_text(code: &str) -> String {
    match code {
        "site_binding" => "Matched one of your exact routine bindings".to_owned(),
        "repeat_of_closed" => "A repeat of a case already handled".to_owned(),
        "model_expected" => "A model judged it expected activity".to_owned(),
        "unreviewed_after_a_day" => "Low or medium and not looked at within a day (would end as incomplete)".to_owned(),
        other => safe_text(other, 48),
    }
}

/// A never-list kind as a label, saying nothing about any one case: it heads a count of holds
/// that rest on what the record says or on what it does not say.
pub(crate) fn never_label(kind: &str) -> String {
    match kind {
        "never_high_or_critical" => "High or critical".to_owned(),
        "never_first_appearance" => "First time on this machine".to_owned(),
        "never_keys_tasks_services_or_accounts" => "Keys, scheduled tasks, services, login or account files".to_owned(),
        "never_login_by_no_login_account" => "Login by an account that should never log in".to_owned(),
        "never_root_shell_without_session" => "Root shell outside a login session".to_owned(),
        "never_about_the_sensors" => "About the sensors themselves".to_owned(),
        "never_self_test" => "A test alert the system sent itself".to_owned(),
        "never_protected_machine" => "Protected machine".to_owned(),
        "never_unmapped_machine" => "Not matched to a machine the site names".to_owned(),
        "never_model_unsure_or_disagreed" => "A model unsure or disagreeing".to_owned(),
        "never_reopened_before" => "Reopened after an earlier automatic closing".to_owned(),
        "never_unrecognised_rule" => "A rule this program does not know".to_owned(),
        other => safe_text(other, 64),
    }
}

/// What the record says when a never-list kind holds on what it says (basis "fact"), in a
/// sentence. Only for holds the manager says rest on a supplied fact.
pub(crate) fn never_fact(kind: &str) -> String {
    match kind {
        "never_high_or_critical" => "It is rated high or critical.".to_owned(),
        "never_first_appearance" => "It is the first time this was seen on this machine, or with a new account, command, address or path there; a record that does not name its machine and rule counts as first too.".to_owned(),
        "never_keys_tasks_services_or_accounts" => "Its rule is about file or account changes, or the record says it changes keys, scheduled tasks, services, or login or account files.".to_owned(),
        "never_login_by_no_login_account" => "Its rule is the one for a login by an account that should never log in.".to_owned(),
        "never_root_shell_without_session" => "Its rule, or one folded into it, is the one for a root shell outside any login session.".to_owned(),
        "never_about_the_sensors" => "Its rule is about the sensors' own health, or the record says it is about the sensors (a gap, a silent device, a failing source or an unreadable line).".to_owned(),
        "never_self_test" => "It is a test alert the system sent itself.".to_owned(),
        "never_protected_machine" => "The site file marks its machine as protected.".to_owned(),
        "never_unmapped_machine" => "The record could not be matched to a machine the site file names.".to_owned(),
        "never_model_unsure_or_disagreed" => "A model was unsure, declined to decide, or disagreed with the rule.".to_owned(),
        "never_reopened_before" => "It was reopened after an earlier automatic closing.".to_owned(),
        "never_unrecognised_rule" => "Its rule carries no category this program knows how to judge.".to_owned(),
        other => format!("A reason this console has no words for ({}).", safe_text(other, 64)),
    }
}

/// For a never-list kind that can rest on a fact the record does not supply, what is not known,
/// as the end of "whether ...". `None` for a kind that always rests on a supplied fact.
pub(crate) fn never_unknown_clause(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "never_first_appearance" => "it is the first time this was seen on this machine",
        "never_keys_tasks_services_or_accounts" => {
            "it changes keys, scheduled tasks, services, or login or account files"
        }
        "never_login_by_no_login_account" => "the account that logged in is one that should never log in",
        "never_root_shell_without_session" => "a root shell was opened outside any login session",
        "never_about_the_sensors" => "it is about the sensors themselves",
        "never_protected_machine" => "its machine is a protected one",
        "never_model_unsure_or_disagreed" => "a model was unsure or disagreed with the rule",
        _ => return None,
    })
}

/// A hold that rests on what the record does not say: never a positive sentence.
pub(crate) fn never_unknown(kind: &str) -> String {
    match never_unknown_clause(kind) {
        Some(clause) => format!("The record does not say whether {clause}, so no fixed rule may close it."),
        None => "The record does not supply a fact this reason needs, so no fixed rule may close it.".to_owned(),
    }
}

/// A hold whose basis the manager does not say (an older manager): either form may be true, so
/// the sentence says both and claims neither. For a kind that always rests on a supplied fact,
/// its fact sentence.
pub(crate) fn never_either(kind: &str) -> String {
    match never_unknown_clause(kind) {
        Some(clause) => format!(
            "Either the record says so or it does not say whether {clause}; this manager does not tell which. No fixed rule may close it either way."
        ),
        None => never_fact(kind),
    }
}

/// The page's words for one reason a case could not be decided.
fn not_decided_text(reason: &str) -> String {
    match reason {
        "case_id_invalid" => "The case had no usable id".to_owned(),
        "rule_id_not_numeric" => "The rule id is not a number".to_owned(),
        "rule_level_missing" => "The rule had no level".to_owned(),
        "rule_facts_invalid" => "The rule's facts could not be read".to_owned(),
        "severity_missing" => "The severity was missing".to_owned(),
        "digest_invalid" => "The record's digest did not match".to_owned(),
        "addresses_invalid" => "The addresses could not be read".to_owned(),
        other => safe_text(other, 64),
    }
}

/// A day number (whole days since 1970-01-01, UTC) as a date.
fn day_text(day: Option<u64>) -> String {
    let Some(day) = day else { return UNAVAILABLE.to_owned() };
    let Ok(secs) = i64::try_from(day.saturating_mul(86_400)) else { return UNAVAILABLE.to_owned() };
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(t) => format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day()),
        Err(_) => UNAVAILABLE.to_owned(),
    }
}

/// The day a class's stored mode began. A class with no stored mode was never started.
fn trial_began(class: &ClosingClassView) -> String {
    if class.stored_mode.is_none() && class.since_day.is_none() {
        "Not started yet".to_owned()
    } else {
        day_text(class.since_day)
    }
}

/// A mode stored in the closing ledger.
fn stored_mode_text(mode: Option<&str>) -> Markup {
    match mode {
        Some("off") => badge(Tone::Ok, "Off"),
        Some("shadow") => badge(Tone::Info, "Shadow (trial)"),
        Some("live") => badge(Tone::Warn, "Live: closes cases"),
        Some(other) => badge(Tone::Unknown, &safe_text(other, 24)),
        None => html! { "Not started yet" },
    }
}

/// One row per way of closing: its plain name, stored mode, the day its trial began, and what it
/// would have closed today.
fn closing_classes_table(c: &Closing) -> Markup {
    let Some(classes) = &c.classes else { return html! { p.fine { "Not available." } } };
    if classes.is_empty() {
        return html! { p.fine { "No way of closing was reported." } };
    }
    html! {
        table.stack {
            thead { tr { th { "Way of closing" } th { "Stored mode" } th { "Trial began" } th { "Would have closed today" } } }
            tbody { @for class in classes {
                tr {
                    td data-label="Way of closing" { (closing_class_text(&class.code)) }
                    td data-label="Stored mode" { (stored_mode_text(class.stored_mode.as_deref())) }
                    td data-label="Trial began" { (trial_began(class)) }
                    td data-label="Would have closed today" { (count(class.would_close_today)) }
                }
            } }
        }
    }
}

/// Counts with the page's words, saying "none" when the manager reported an empty list and
/// "not available" when it reported nothing this console can read.
fn closing_counts(rows: Option<&[(String, u64)]>, label: fn(&str) -> String, none: &str) -> Markup {
    match rows {
        Some([]) => html! { p.fine { (none) } },
        Some(rows) => labelled_counts(rows, label),
        None => html! { p.fine { "Not available." } },
    }
}

/// How many of how many, with a unit: "3 of 17 days". Unknown when either side was not reported.
fn of_total(elapsed: Option<u64>, needed: Option<u64>, unit: &str) -> String {
    match (elapsed, needed) {
        (Some(elapsed), Some(needed)) => format!("{elapsed} of {} {unit}", elapsed.saturating_add(needed)),
        _ => UNAVAILABLE.to_owned(),
    }
}

fn progress_days(class: &ClosingClassView) -> String {
    match &class.progress {
        ClosingProgressReading::Reported(p) => of_total(p.days_in_mode, p.days_needed, "days"),
        ClosingProgressReading::Unreadable => UNAVAILABLE.to_owned(),
        ClosingProgressReading::Absent => "Not reported".to_owned(),
    }
}

fn progress_decisions(class: &ClosingClassView) -> String {
    match &class.progress {
        ClosingProgressReading::Reported(p) => of_total(p.would_close, p.would_close_needed, "would-close decisions"),
        ClosingProgressReading::Unreadable => UNAVAILABLE.to_owned(),
        ClosingProgressReading::Absent => "Not reported".to_owned(),
    }
}

fn progress_disputed(class: &ClosingClassView) -> Markup {
    match &class.progress {
        ClosingProgressReading::Reported(p) => match p.disputed {
            Some(0) => badge(Tone::Ok, "None"),
            Some(n) => badge(Tone::Warn, &n.to_string()),
            None => badge(Tone::Unknown, UNAVAILABLE),
        },
        ClosingProgressReading::Unreadable => badge(Tone::Unknown, UNAVAILABLE),
        ClosingProgressReading::Absent => html! { "Not reported" },
    }
}

/// "a", "a and b", or "a, b and c".
fn join_and(parts: &[String]) -> String {
    match parts.split_last() {
        None => String::new(),
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

/// One plain sentence: what is still missing before this way of closing may be switched on.
fn closing_missing_text(class: &ClosingClassView) -> String {
    let progress = match &class.progress {
        ClosingProgressReading::Reported(p) => p,
        ClosingProgressReading::Unreadable => return "Not available.".to_owned(),
        ClosingProgressReading::Absent => return "Not reported.".to_owned(),
    };
    if let Some(disputed) = progress.disputed.filter(|n| *n > 0) {
        return format!("It needs no disputed decisions: {disputed} were disputed.");
    }
    let mut missing: Vec<String> = Vec::new();
    if let Some(n) = progress.days_needed.filter(|n| *n > 0) {
        missing.push(format!("{n} more day{}", if n == 1 { "" } else { "s" }));
    }
    if let Some(n) = progress.would_close_needed.filter(|n| *n > 0) {
        missing.push(format!("{n} more decision{}", if n == 1 { "" } else { "s" }));
    }
    if let Some(n) = progress.agreed_needed.filter(|n| *n > 0) {
        missing.push(format!("{n} more agreed sample{}", if n == 1 { "" } else { "s" }));
    }
    if missing.is_empty() {
        return if progress.counts_met == Some(false) {
            "Not being counted towards going live: it is switched off, or already switched on.".to_owned()
        } else {
            "Its conditions are met.".to_owned()
        };
    }
    let mut text = format!("Needs {}", join_and(&missing));
    if progress.disputed == Some(0) {
        text.push_str(" with none disputed");
    }
    text.push('.');
    text
}

/// How far each way of closing is from being switched on. Shown only when the manager reported
/// progress for at least one class: an older manager says nothing, and so does this page.
fn closing_progress_table(c: &Closing) -> Option<Markup> {
    let classes = c.classes.as_ref()?;
    if classes.iter().all(|class| class.progress == ClosingProgressReading::Absent) {
        return None;
    }
    Some(html! {
        h3 { "How far each way is from being switched on" }
        table.stack {
            thead { tr {
                th { "Way of closing" }
                th { "Days in trial" }
                th { "Would-close decisions" }
                th { "Disputed" }
                th { "What is still missing" }
            } }
            tbody { @for class in classes {
                tr {
                    td data-label="Way of closing" { (closing_class_text(&class.code)) }
                    td data-label="Days in trial" { (progress_days(class)) }
                    td data-label="Would-close decisions" { (progress_decisions(class)) }
                    td data-label="Disputed" { (progress_disputed(class)) }
                    td data-label="What is still missing" { (closing_missing_text(class)) }
                }
            } }
        }
        p.fine { "A way of closing is switched on only after enough days in trial and enough would-close decisions, with none disputed. Nothing goes live by itself in this build." }
    })
}

/// The cases put aside to be decided when a day old. Absent on an older manager.
fn closing_deferred(c: &Closing) -> Option<Markup> {
    match &c.deferred {
        ClosingDeferredReading::Absent => None,
        ClosingDeferredReading::Unreadable => Some(html! {
            h3 { "Cases put aside to be decided when a day old" }
            p.fine { "Not available." }
        }),
        ClosingDeferredReading::Reported(d) => Some(html! {
            h3 { "Cases put aside to be decided when a day old" }
            (kv(vec![
                ("Waiting for their day", html! { (count(d.waiting)) }),
                ("Decided today", html! { (count(d.decided_today)) }),
                ("Dropped today", html! { (count(d.dropped_today)) }),
            ]))
            p.fine { "A case too young to judge is kept as a small row and judged once a day old. A row is dropped when something changed under it: the case was disputed, it ended, or its row could not be read." }
        }),
    }
}

fn closing_body(c: &Closing) -> Markup {
    if matches!(c.mode, ClosingMode::Off) {
        return html! {
            p {
                (badge(closing_mode_tone(&c.mode), &closing_mode_text(&c.mode)))
                " Nothing is closed by a class, and nothing is recorded."
            }
        };
    }
    let mut totals: Vec<(&str, Markup)> = vec![
        ("Cases decided today", html! { (count(c.decided_today)) }),
        ("Cases that stayed open because no class matched", html! { (count(c.stays_open_no_class_today)) }),
        ("Low or medium, not old enough to close", html! { (count(c.unreviewed_not_old_enough_today)) }),
        ("First appearances today", html! { (count(c.first_appearances_today)) }),
        ("Would-close decisions a class needs before it may go live", html! { (count(c.go_live_min_would_close)) }),
    ];
    if let Some(f) = &c.first_seen {
        totals.push((
            "First appearances remembered",
            html! {
                (count(f.pairs)) " of at most " (count(f.bound)) " machine and rule pairs · "
                (count(f.evicted_today)) " dropped today to make room"
            },
        ));
    }
    html! {
        @if let ClosingMode::Unknown(code) = &c.mode {
            (notice(
                Tone::Warn,
                "A mode this console does not know.",
                &format!(
                    "The manager reports mode {}. This console does not know what that mode does, so it shows every number it could read and draws no conclusion from them.",
                    safe_text(code, 32)
                ),
            ))
        } @else {
            (notice(
                Tone::Info,
                "Nothing is closed for real.",
                "The mode is shadow: every decision a class would make is recorded, and no case ends differently. The existing timers still end every case as before.",
            ))
        }
        @if let Some(code) = &c.health_error {
            (notice(
                Tone::Warn,
                "The closing record could not be read.",
                "The manager reported this code, so every number below is unknown.",
            ))
            p.fine { "Code: " code { (safe_text(code, 64)) } }
        }
        (kv(vec![
            ("Mode", badge(closing_mode_tone(&c.mode), &closing_mode_text(&c.mode))),
            ("Day this report covers", html! { (day_text(c.day)) }),
        ]))
        h3 { "Each way of closing" }
        (closing_classes_table(c))
        @if let Some(m) = closing_progress_table(c) { (m) }
        @if let Some(m) = closing_deferred(c) { (m) }
        (kv(totals))
        h3 { "Reasons the trial held decisions" }
        p.fine { "The reasons overlap: one decision can be held for several, so these do not add up. A reason applies when the record says so, and also when the record does not say: an unknown is never closed by a fixed rule." }
        (closing_counts(c.never_holds_today.as_deref(), never_label, "None held today."))
        h3 { "Why cases could not be decided" }
        (closing_counts(c.not_decided_today.as_deref(), not_decided_text, "None known today."))
        (kv(vec![
            ("Closing step errors", html! { (count(c.errors)) }),
            ("Last error", code_or_none(c.last_error.as_deref())),
            ("Skipped under the pressure pause", html! { (count(c.skipped_paused)) }),
            ("Cases it refused to close for real", html! { (count(c.refused_live)) }),
            ("Closing record size", html! { (c.ledger_bytes.map_or_else(|| UNAVAILABLE.to_owned(), |b| format_bytes(Some(b as f64)))) }),
        ]))
    }
}

/// Closing cases by class. Absent on a manager without the step, which is said by showing nothing.
fn closing_by_class(reading: &ClosingReading, scope: &str) -> Option<Markup> {
    match reading {
        ClosingReading::Absent => None,
        ClosingReading::Unreadable => Some(card(
            "Closing cases without a person (trial)",
            Some(scope),
            notice(
                Tone::Unknown,
                "Not available.",
                "The health record's closing member is there but could not be read. This page shows no guess.",
            ),
        )),
        ClosingReading::Reported(c) => {
            Some(card("Closing cases without a person (trial)", Some(scope), closing_body(c)))
        }
    }
}

// ---------------------------------------------------------------- the daily brief

/// The daily brief's writer, in plain words: what it wrote, what it refused to write again, and
/// its tries to improve yesterday's stored brief. A tried state it could not read needs a look.
fn brief_writer_card(w: &crate::live::BriefWriter, scope: &str) -> Markup {
    let not_reported = || "Not reported".to_owned();
    let n = |v: Option<u64>| v.map_or_else(not_reported, |n| n.to_string());
    let improve = w.improve.clone().unwrap_or_default();
    let tries_label = format!(
        "Tries today to improve the stored brief of {}",
        improve.tries_for_day.clone().unwrap_or_else(|| "yesterday".to_owned())
    );
    card(
        "The daily brief",
        Some(scope),
        html! {
            @if let Some(code) = &improve.state_error {
                (notice(Tone::Warn, "Needs a look.", "The brief's writer could not read the record of its tries to improve yesterday's brief, so it started them again."))
                p.fine { "Code: " code { (safe_text(code, 64)) } }
            }
            (kv(vec![
                ("Newest day written", html! { (w.last_day.clone().unwrap_or_else(not_reported)) }),
                ("Failed writes since start", html! { (n(w.failures)) }),
                ("Last error", if w.last_error_read { code_or_none(w.last_error.as_deref()) } else { html! { (not_reported()) } }),
                ("Days not written again because the stored brief was more complete", html! { (n(w.rejected_rewrites)) }),
                (tries_label.as_str(), html! { (if w.improve.is_some() { n(improve.tries_today) } else { not_reported() }) }),
                ("Times a stored brief was improved since start", html! { (if w.improve.is_some() { n(improve.improved_since_start) } else { not_reported() }) }),
                // "None yet" only for an explicit null; absent or unreadable is not reported.
                ("Last day improved", html! { (improve.last_improved_day.clone().unwrap_or_else(|| if improve.none_improved { "None yet".to_owned() } else { not_reported() })) }),
            ]))
        },
    )
}

// ---------------------------------------------------------------- devices

/// A kind of latched fault inside a sentence ("the file watch lost changes"); a kind this console
/// has no words for in careful general words, never its code.
pub(crate) fn fault_kind_sentence(kind: &str) -> &'static str {
    match kind {
        "uplink_incomplete" => "sends to the manager did not complete",
        "fim_loss" => "the file watch lost changes",
        "source_loss" => "a source lost records",
        "journal_loss" => "the system journal lost records",
        "audit_incomplete" => "a check was left unfinished",
        "fim_reader" => "the root reader failed",
        _ => "a fault of a kind this console has no words for",
    }
}

/// What a sensor says it has not recovered from (`fault_recovered: false`), in a sentence: the
/// kinds it marks as not recovered (all its kinds when it marks none), then why the file watch
/// lost something when it says (`fim_loss_causes`).
pub(crate) fn unrecovered_words(h: &AgentDeviceHealth) -> String {
    let marked: Vec<&crate::live::FaultKind> = h.fault_kinds.iter().filter(|k| k.3 == Some(false)).collect();
    let kinds: Vec<&crate::live::FaultKind> = if marked.is_empty() { h.fault_kinds.iter().collect() } else { marked };
    let what = if kinds.is_empty() {
        "a loss it did not name".to_owned()
    } else {
        kinds
            .iter()
            .map(|(kind, n, ago, _)| {
                let when = ago.map_or_else(String::new, |a| format!(", last {}", format_age(Some(a as f64))));
                format!("{} ({}{when})", fault_kind_sentence(kind), plural_words(*n, "time", "times"))
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    let mut out = format!(
        "It is sending, but it says it has not recovered from this: {what}. Something it should have recorded may be missing."
    );
    if let Some(causes) = loss_cause_sentence(&h.fim_loss_causes) {
        out.push(' ');
        out.push_str(&causes);
    }
    out
}

/// A file-watch loss cause: whether it is a standing limit on that machine (it comes back at
/// every scan) and its words; `None` for a code this console has no words for.
fn loss_cause(code: &str) -> Option<(bool, &'static str)> {
    Some(match code.strip_prefix("fim_").unwrap_or(code) {
        "dir_truncated" => (true, "a folder holds more entries than the sensor reads"),
        "scan_truncated" => (true, "a watched place holds more files than the sensor reads"),
        "inventory_full" | "inventory_evicted" | "baseline_not_stored" => {
            (true, "the sensor's list of watched files is full")
        }
        "path_too_long" => (true, "a path is too long for the sensor to read"),
        "watch_capacity" => (true, "there are more folders than the sensor may watch"),
        "watch_failed" => (true, "a folder could not be watched"),
        "watch_unresolvable" => (true, "a folder could not be opened"),
        "realtime_unavailable" => (true, "the system gives the sensor no way to watch changes as they happen"),
        "inotify_overflow" => (false, "more came at once than the system's queue holds"),
        "dirty_overflow" => (false, "more came at once than the sensor keeps"),
        "watch_invalidated" => (false, "a watched folder was replaced or removed"),
        // A scan could not open or list a folder, or read an entry, for a reason other than "it
        // is gone" or "permission": what was there was not read, and it is not a recovery.
        "scan_unread" => (true, "it could not read part of a folder it watches (a read failed)"),
        _ => return None,
    })
}

/// Why the sensor's file watch lost something, in plain words: a standing limit said as one
/// ("cannot cover everything it is set to watch: ..."), a burst as changes lost, a reason this
/// console has no words for in careful general words. Fixed words: the machine's name is shown
/// beside it, never inside it. `None` without causes.
pub(crate) fn loss_cause_sentence(causes: &[(String, u64)]) -> Option<String> {
    if causes.is_empty() {
        return None;
    }
    let mut standing: Vec<&str> = Vec::new();
    let mut burst: Vec<&str> = Vec::new();
    let mut unknown = false;
    for (code, _) in causes {
        match loss_cause(code) {
            Some((true, w)) if !standing.contains(&w) => standing.push(w),
            Some((false, w)) if !burst.contains(&w) => burst.push(w),
            Some(_) => {}
            None => unknown = true,
        }
    }
    let mut out = Vec::new();
    if !standing.is_empty() {
        out.push(format!(
            "The sensor's file watch cannot cover everything it is set to watch: {}.",
            standing.join("; ")
        ));
    }
    if !burst.is_empty() {
        let lead = if standing.is_empty() {
            "The sensor's file watch lost changes".to_owned()
        } else {
            "It also lost changes".to_owned()
        };
        out.push(format!("{lead} when {}.", burst.join(", and when ")));
    }
    if unknown {
        out.push(if out.is_empty() {
            "The sensor's file watch lost changes for a reason this console has no words for.".to_owned()
        } else {
            "It also names a reason this console has no words for.".to_owned()
        });
    }
    Some(out.join(" "))
}

fn plural_words(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

use super::sensor_state::{Fleet, Reading, State, fault_kind_words, never_delivered_past_limit};

pub(super) fn device_last_delivered(d: &AgentDeviceView) -> String {
    match (d.delivered, d.silent_seconds) {
        (Some(false), _) => "Has never delivered a record".to_owned(),
        (_, Some(s)) => format_age(Some(s as f64)),
        _ => UNAVAILABLE.to_owned(),
    }
}

fn device_silence_limit(limit: Option<u64>, d: &AgentDeviceView) -> Markup {
    if never_delivered_past_limit(limit, d) {
        return badge(
            Tone::Warn,
            &format!(
                "Yes: named for at least {} and has never delivered a record",
                format_duration(limit.map(|l| l as f64))
            ),
        );
    }
    match (limit, d.silent_seconds) {
        (Some(limit), Some(s)) if s >= limit => {
            badge(Tone::Warn, &format!("Yes: silent for at least {}", format_duration(Some(limit as f64))))
        }
        (Some(_), Some(_)) => badge(Tone::Ok, "No"),
        (Some(_), None) if d.delivered == Some(false) => match d.named_seconds {
            Some(named) => html! {
                "Not yet: named " (format_age(Some(named as f64))) ", and it has never delivered a record"
            },
            None => html! { "Not yet: it has never delivered a record" },
        },
        _ => badge(Tone::Unknown, UNAVAILABLE),
    }
}

pub(super) fn device_failing_sources(h: Option<&AgentDeviceHealth>) -> Markup {
    let Some(h) = h else { return html! { "Not reported" } };
    let Some(n) = h.failing_count else { return badge(Tone::Unknown, UNAVAILABLE) };
    let omitted = match h.sources_omitted {
        Some(o) if o > 0 => format!(" · {o} source(s) left out of the report, which may include failing ones"),
        _ => String::new(),
    };
    // None failing among those it named is no tick when it left some out.
    let tone = match n {
        0 if omitted.is_empty() => Tone::Ok,
        0 => Tone::Unknown,
        _ => Tone::Warn,
    };
    // The source's id and a status word this console has no words for are the sensor's, shown
    // each in a code element, never inside the badge's sentence.
    html! {
        (badge(tone, &format!("{n} failing")))
        @if n > 0 {
            @match &h.failing_sources {
                Some(list) if !list.is_empty() => {
                    @for (id, status) in list {
                        " · " code { (safe_text(id, 32)) } ": "
                        @match crate::manager_notes::source_status_words(status) {
                            Some(words) => { (words) }
                            None => { "a status this console has no words for: " code { (safe_text(status, 48)) } }
                        }
                    }
                }
                _ => { " · which sources is not available" }
            }
        }
        @if !omitted.is_empty() { " " (omitted) }
    }
}

fn device_fault_latched(r: &Reading<'_>) -> Markup {
    let h = r.health();
    let kinds = h
        .map(|h| h.fault_kinds.iter().map(|(k, n, _, _)| format!("{} ({n})", fault_kind_words(k))).collect::<Vec<_>>())
        .unwrap_or_default();
    let which = if kinds.is_empty() { String::new() } else { format!(": {}", kinds.join(", ")) };
    match h.and_then(|h| h.fault_latched) {
        Some(true) if h.and_then(|h| h.fault_recovered) == Some(false) => {
            badge(Tone::Warn, &format!("Yes, not recovered{which}"))
        }
        // History only for a sensor read as fine (`sensor_state`).
        Some(true) if r.passed => badge(Tone::Info, &format!("An earlier interruption, recorded{which}")),
        Some(true) => badge(Tone::Warn, &format!("Yes{which}")),
        Some(false) => badge(Tone::Ok, "No"),
        None => badge(Tone::Unknown, "Not reported"),
    }
}

/// What the one reading of a sensor says, when it is not fine: the same words on every page.
pub(super) fn device_state_note(r: &Reading<'_>) -> Markup {
    match &r.state {
        State::Unknown(why) => {
            html! { p.device-note { (badge(Tone::Unknown, "Not judged")) " " (super::case_live::capital(&why.join("; "))) "." } }
        }
        State::Held => html! {
            p.device-note { (badge(Tone::Info, "Held back")) " Held back on purpose by the site's settings. The site's reason: "
                code { (safe_text(r.device.held.as_deref().unwrap_or_default(), 48)) } }
        },
        _ => html! {},
    }
}

pub(super) fn device_health_note(h: Option<&AgentDeviceHealth>) -> Markup {
    let Some(h) = h else { return html! {} };
    let seen = match (h.seen, h.age_seconds) {
        (Some(false), _) => html! { p.fine { "The sensor has never reported its own health." } },
        (_, Some(age)) => {
            html! { p.fine { "The sensor's own health record was read " (format_age(Some(age as f64))) "." } }
        }
        _ => html! {},
    };
    html! {
        (seen)
        @if !h.fim_holes.is_empty() {
            p.device-note { (badge(Tone::Bad, "Not seeing")) " Folders it cannot watch: "
                (h.fim_holes.iter().map(|(_, n)| *n).fold(0u64, u64::saturating_add)) " ("
                (h.fim_holes.iter().map(|(r, _)| crate::manager_notes::hole_words(r)).collect::<Vec<_>>().join(", ")) ")." }
        }
        @if let Some(causes) = loss_cause_sentence(&h.fim_loss_causes) {
            p.device-note { (causes) }
        }
        @if let Some(age) = h.rich_age_seconds {
            p.fine { "Its sources and watched folders were last reported " (format_age(Some(age as f64))) "." }
        }
        @if let Some(state) = &h.fim_reader {
            p.device-note { (badge(Tone::Warn, "Root reader")) " " (crate::manager_notes::reader_words(state).unwrap_or("not working")) "." }
        }
        @if let Some(n) = h.fim_recovered.filter(|n| *n > 0) {
            p.fine { "File-change losses recovered: " (n) ". The sensor read the folders again; a file that came and went in between may not have been seen." }
        }
        @if let Some(n) = h.fim_unrecovered.filter(|n| *n > 0) {
            p.device-note { (badge(Tone::Warn, "File-change losses not recovered")) " " (n) ": the sensor could not finish reading the folders again." }
        }
    }
}

/// A sensor whose detail the manager left out to keep its health record small.
pub(super) fn device_shortened(d: &AgentDeviceView) -> Markup {
    html! {
        @if d.shortened {
            p.device-note { (badge(Tone::Unknown, "Detail shortened")) " The manager left out part of this sensor's report to keep its health record small, so what is missing is not known here. Its silence, faults and failing sources are still judged." }
        }
    }
}

/// The sensors input's named machines, as the health record reports them. A device in trouble is
/// listed first.
fn devices_from_health(
    reading: &AgentDevicesReading,
    scope: &str,
    totals: Option<(Option<u64>, Option<u64>)>,
    fresh: bool,
) -> Option<Markup> {
    match reading {
        AgentDevicesReading::Absent => None,
        AgentDevicesReading::Unreadable => Some(card(
            "Devices",
            Some(scope),
            notice(
                Tone::Unknown,
                "Not available.",
                "The health record's device member is there but could not be read. This page shows no guess.",
            ),
        )),
        // Anchored, so a sensor's row on Needs you leads to the table that shows its condition.
        AgentDevicesReading::Reported(d) => {
            Some(html! { div #devices { (card("Devices", Some(scope), devices_body(d, totals, fresh))) } })
        }
    }
}

fn devices_body(d: &AgentDevices, totals: Option<(Option<u64>, Option<u64>)>, fresh: bool) -> Markup {
    let limit = d.silent_after_seconds;
    // One reading per sensor (`sensor_state`); a device in trouble is listed first, the manager's
    // own order kept within each group.
    let fleet = d.named.as_deref().map(|named| Fleet::read(limit, named, d.named_not_shown, totals));
    let named: Option<Vec<&Reading<'_>>> = fleet.as_ref().map(|f| {
        let mut devices: Vec<&Reading<'_>> = f.readings.iter().collect();
        devices.sort_by_key(|r| !r.trouble());
        devices
    });
    let mut rows: Vec<(&str, Markup)> = vec![
        (
            "Silence limit",
            html! { (limit.map_or_else(|| UNAVAILABLE.to_owned(), |s| format!("{} silent", format_duration(Some(s as f64))))) },
        ),
        ("Devices the site does not name", html! { (count(d.unnamed_devices)) }),
        ("Of those, silent", html! { (count(d.unnamed_silent)) }),
    ];
    if let Some(r) = &d.health_records {
        rows.push(("Health records read", html! { (count(r.read)) }));
        rows.push(("Health records not readable", html! { (count(r.malformed)) }));
        rows.push(("Reading jumps", html! { (count(r.scan_jumps)) }));
        rows.push(("Last error", code_or_none(r.last_error.as_deref())));
    }
    html! {
        @if let Some(code) = &d.health_error {
            (notice(
                Tone::Warn,
                "The device report could not be read.",
                "The manager reported this code, so the device rows below are unknown.",
            ))
            p.fine { "Code: " code { (safe_text(code, 48)) } }
        }
        @if let Some(devices) = &named {
            @if devices.is_empty() {
                p { "The site file names no sensor." }
            } @else {
                table.stack {
                    thead { tr { th { "Device" } th { "Sensor id" } th { "Last delivered" } th { "Past the silence limit" } th { "Sources failing" } th { "Fault latched" } } }
                    tbody { @for reading in devices {
                        @let device = reading.device;
                        tr {
                            td data-label="Device" {
                                (device.name.as_deref().map_or_else(|| "Unnamed device".to_owned(), |name| safe_text(name, 48)))
                                (device_state_note(reading))
                                (device_health_note(device.health.as_ref()))
                                (device_shortened(device))
                            }
                            td data-label="Sensor id" { code { (device.agent_id.as_deref().map_or_else(|| UNAVAILABLE.to_owned(), |id| safe_text(id, 40))) } }
                            td data-label="Last delivered" { (device_last_delivered(device)) }
                            td data-label="Past the silence limit" { (device_silence_limit(limit, device)) }
                            td data-label="Sources failing" { (device_failing_sources(device.health.as_ref())) }
                            td data-label="Fault latched" { (device_fault_latched(reading)) }
                        }
                    } }
                }
                // A sentence of the present ("are reporting") only from a current record.
                @if let Some(passed) = super::sensor_state::passed_sentence_for(d, fresh, totals) { p.device-note { (passed) } }
                @if let Some(f) = fleet.as_ref().filter(|f| f.holes_unnamed > 0 || f.readers_unnamed > 0) {
                    p.device-note { (badge(Tone::Bad, "Not shown per sensor")) " The manager counts " (f.holes_unnamed) " more sensors with folders they cannot watch and " (f.readers_unnamed) " more with a root reader not working than the rows above show: their detail was cut to keep the record small." }
                }
                @if d.named_not_shown > 0 { p.device-note { (badge(Tone::Unknown, "List cut")) " " (d.named_not_shown) " more named sensors are not shown here." } }
                // The long explanation in a fold, so the table's end fits a phone.
                (super::fold(None, "When a sensor counts as in trouble, not judged, or fine", html! { p.fine { "A named device is in trouble when it is past the silence limit, has folders it cannot watch, reports a failing source, says it has not recovered from a loss, has a root reader that is not working, or has a file-change loss not recovered or still being read again. A device that does not report what is needed to judge it is not judged, never fine. A device that has never delivered a record is in trouble once the manager has named it for the silence limit. Such a device is listed first. A latched fault on a device that reports within the limit, with nothing failing, is an interruption that has passed: the device keeps the record until it has run quietly for a while." } }))
            }
        } @else {
            p.fine { "Not available." }
        }
        (kv(rows))
    }
}

// ---------------------------------------------------------------- keeping old agent records

/// The page's words for the ageing step's state. A code this build does not know is shown as it
/// is, so a newer manager's state is never dropped.
fn ageing_state_text(state: &str) -> String {
    match state {
        "ok" => "Fine".to_owned(),
        "waiting" => "Waiting for old enough records".to_owned(),
        "sealed" => "Sealed".to_owned(),
        "filling" => "Over 80% full".to_owned(),
        "full" => "Full".to_owned(),
        "archive_full" => "Stopped: the archive is full".to_owned(),
        "error" => "Error".to_owned(),
        "abandoned" => "A part was dropped after a restart".to_owned(),
        other => safe_text(other, 48),
    }
}

fn ageing_state_tone(state: Option<&str>) -> Tone {
    match state {
        Some("ok") | Some("sealed") | Some("waiting") => Tone::Ok,
        Some("error") | Some("archive_full") | Some("full") => Tone::Bad,
        Some("filling") | Some("abandoned") => Tone::Warn,
        _ => Tone::Unknown,
    }
}

/// How full the sealed archive is, as a whole percentage with one decimal below 100.
fn archive_fill_text(fill: Option<f64>) -> String {
    let Some(fill) = fill else { return UNAVAILABLE.to_owned() };
    let percent = (fill * 1000.0).floor() / 10.0;
    format!("{percent}%")
}

fn archive_fill_tone(fill: Option<f64>) -> Tone {
    match fill {
        Some(fill) if fill >= 1.0 => Tone::Bad,
        Some(fill) if fill >= 0.8 => Tone::Warn,
        Some(_) => Tone::Ok,
        None => Tone::Unknown,
    }
}

fn days_setting(days: Option<u64>) -> String {
    match days {
        Some(1) => "1 day".to_owned(),
        Some(n) => format!("{n} days"),
        None => UNAVAILABLE.to_owned(),
    }
}

/// Whether ordinary parts are waiting to expire, and why.
fn expiry_waiting(a: &AgentAgeing) -> Markup {
    match (&a.expiry_wait_reason, a.expiry_waits) {
        (Some(reason), waits) => html! {
            (badge(Tone::Warn, "Yes"))
            " · " (safe_text(reason, 64))
            @if let Some(n) = waits { " · waited " (n) " time(s)" }
        },
        (None, Some(0)) => badge(Tone::Ok, "No"),
        (None, Some(n)) => html! { (badge(Tone::Info, "Not now")) " · waited " (n) " time(s)" },
        (None, None) => badge(Tone::Unknown, UNAVAILABLE),
    }
}

fn ageing_body(a: &AgentAgeing) -> Markup {
    let fill = a.archive_fill;
    let archive_state = a.archive_state.as_deref().map_or_else(|| UNAVAILABLE.to_owned(), ageing_state_text);
    let state_text = a.state.as_deref().map_or_else(|| UNAVAILABLE.to_owned(), ageing_state_text);
    let full = a.state.as_deref() == Some("archive_full") || a.archive_state.as_deref() == Some("full");
    html! {
        @if full {
            (notice(
                Tone::Bad,
                "The sealed archive is full.",
                "Ageing has stopped, so the working store will fill and reading will pause. Nothing is deleted to make room; raise the limit, keep ordinary records less long, or move the state.",
            ))
        } @else if a.archive_state.as_deref() == Some("filling") {
            (notice(Tone::Warn, "The sealed archive is over 80% full.", "Ageing carries on, but the archive will stop it once it is full."))
        }
        div.stats {
            (stat(
                "Archive used",
                &archive_fill_text(fill),
                Some(&format!(
                    "{} of {}",
                    a.archive_bytes.map_or_else(|| UNAVAILABLE.to_owned(), |b| format_bytes(Some(b as f64))),
                    a.archive_max_bytes.map_or_else(|| UNAVAILABLE.to_owned(), |b| format_bytes(Some(b as f64))),
                )),
                Some(archive_fill_tone(fill)),
                None,
            ))
        }
        (kv(vec![
            ("Records sealed today", html! { (count(a.sealed_today)) }),
            ("Records sealed in total", html! { (count(a.sealed_total)) }),
            ("Records removed from the working store today", html! { (count(a.removed_today)) }),
            ("Records removed from the working store in total", html! { (count(a.removed_total)) }),
            ("Parts kept for ever", html! { (count(a.parts_kept)) }),
            ("Parts that expire", html! { (count(a.parts_ordinary)) }),
            ("Parts expired", html! { (count(a.expired_parts)) }),
            ("Archive state", badge(ageing_state_tone(a.archive_state.as_deref()), &archive_state)),
            ("Records stay in the working store for", html! { (days_setting(a.hot_days)) }),
            ("Ordinary parts are kept for", html! { (days_setting(a.keep_ordinary_days)) }),
            ("State", badge(ageing_state_tone(a.state.as_deref()), &state_text)),
            ("Expiry is waiting", expiry_waiting(a)),
            ("Failures in a row", html! { (count(a.failures_in_a_row)) }),
            ("Last error", code_or_none(a.last_error.as_deref())),
        ]))
        p.fine { "Kept parts hold alerts, cases and anything about lost records, and never expire. Ordinary parts expire after the days above, and their catalog row stays. Nothing is deleted to make room for new records." }
    }
}

/// Keeping old sensor records: sealed parts, expiry and the archive. Absent when the agents input
/// is off, which is said by showing nothing.
fn keeping_old_agent_records(reading: &AgentAgeingReading, scope: &str) -> Option<Markup> {
    match reading {
        AgentAgeingReading::Absent => None,
        AgentAgeingReading::Unreadable => Some(card(
            "Keeping old sensor records",
            Some(scope),
            notice(
                Tone::Unknown,
                "Not available.",
                "The health record's ageing member is there but could not be read. This page shows no guess.",
            ),
        )),
        AgentAgeingReading::Reported(a) => Some(card("Keeping old sensor records", Some(scope), ageing_body(a))),
    }
}

// ---------------------------------------------------------------- cases

fn chip(text: &str, href: String, on: bool) -> Markup {
    html! { a.filter href=(href) aria-current=[on.then_some("true")] { @if on { (super::mark(Tone::Ok)) } (text) } }
}

/// One case.
pub fn render_case(reading: &LiveReading<Option<LiveCase>>) -> Markup {
    let case = match reading {
        LiveReading::Available(Some(c)) => c,
        LiveReading::Available(None) => {
            return html! {
                (notice(Tone::Unknown, "No such case.", "No store holds this id. It may be mistyped, or it was never admitted."))
                p.fine { a href="/case-list" { "Back to the case list" } }
            };
        }
        other => {
            return html! {
                (unreadable(other, "The case").unwrap_or_default())
                p.fine { a href="/case-list" { "Back to the case list" } }
            };
        }
    };
    html! {
        (notice(Tone::Info, "Shadow case.", "Stored by a live shadow manager. Read-only: nothing can be approved, retried or changed here."))
        @if !case.digest_verified { (notice(Tone::Bad, "Not verified.", "The stored body did not match its digest.")) }
        (card("Record", Some(case.store.label()), html! {
            (kv(vec![
                ("Case id", html! { code { (case.id) } }),
                ("Kept in", html! { (case.store.label()) @if let Some(p) = &case.part { " · part " code { (safe_text(p, 12)) "…" } } }),
                ("Input", html! { (badge(Tone::Info, crate::live::input_words(case.input))) }),
                ("Severity", html! { (badge(severity_tone(case.severity.as_deref()), &case.severity.as_deref().map_or_else(|| UNAVAILABLE.to_owned(), |s| safe_text(s, 16)))) }),
                ("Stored status", html! { (badge(state_tone(Some(&case.state)), &state_text(&case.state))) " " (case.attempts.map_or_else(String::new, |a| format!("· {a} attempt(s)"))) }),
                ("Stored", html! { (format_time(case.created)) }),
                ("Last changed", html! { (format_time(case.updated)) }),
                ("Archived", html! { (format_time(case.archived)) }),
                ("Body matched its hash when read", html! { (if case.digest_verified { "Yes" } else { "No" }) }),
            ]))
        }))
        (card("What the alert says", Some("Text from the source; untrusted"), html! {
            @if case.fields.is_empty() { p { "No readable fields." } }
            @else { dl.kv { @for (k, v) in &case.fields { div.kv-row { dt { (k) } dd { (safe_text(v, 300)) } } } } }
            @if !case.limitations.is_empty() {
                h3 { "Limits recorded" }
                ul { @for l in &case.limitations { li { (safe_text(l, 240)) } } }
            }
        }))
        (card("Outcome", None, html! {
            (kv(vec![
                ("Result", html! { (case.result_status.as_deref().map_or_else(|| "No result recorded".to_owned(), |s| safe_text(s, 64))) }),
                ("Reason", html! { (case.result_reason.as_deref().map_or_else(|| "None".to_owned(), |s| safe_text(s, 64))) }),
                ("Notification", html! { (case.notification.as_deref().map_or_else(|| "None recorded".to_owned(), |s| safe_text(s, 120))) }),
            ]))
            @if let Some(s) = &case.result_summary {
                h3 { "Model summary (advice from untrusted text)" }
                p { (safe_text(s, 1000)) }
            }
        }))
        p.fine { a href="/case-list" { "Back to the case list" } }
    }
}

// -------------------------------------------------------- notifications

/// The notification outbox.
pub fn render_notifications(query: &LiveNotificationQuery, reading: &LiveReading<LiveNotifications>) -> Markup {
    html! {
        (notice(Tone::Info, "Shadow outbox.", "Rows record what would be sent. In shadow nothing reaches a phone unless publication is on in the overview."))
        (card("Outbox", None, html! {
            @if let Some(m) = unreadable(reading, "The outbox") { (m) }
            @if let LiveReading::Available(n) = reading {
                p {
                    (chip("All", "/notifications".into(), query.state.is_none())) " "
                    @for (state, rows) in &n.by_state {
                        (chip(&format!("{} ({rows})", safe_text(state, 24)), format!("/notifications?state={state}"), query.state.as_deref() == Some(state.as_str()))) " "
                    }
                }
                @if n.rows.is_empty() { p { "No rows." } }
                @else {
                    ul.cases {
                        @for r in &n.rows {
                            li {
                                a href=(format!("/cases/{}", r.event_id)) { code { (r.event_id.get(..20).unwrap_or("")) "…" } }
                                p.fine {
                                    (badge(severity_tone(Some(&r.severity)), &safe_text(&r.severity, 16))) " · "
                                    (badge(Tone::Info, &safe_text(&r.state, 24)))
                                    " · " (r.attempts) " attempt(s) · queued " (format_time(r.created))
                                    @if r.published.is_some() { " · published " (format_time(r.published)) }
                                    @if let Some(e) = &r.last_error { " · last error " code { (safe_text(e, 64)) } }
                                }
                            }
                        }
                    }
                }
                nav.pager aria-label="Pages" {
                    @if query.page > 1 { a href=(query.href(query.page - 1)) { "← Newer" } }
                    @if n.has_more && query.page < crate::live::MAX_PAGE { a href=(query.href(query.page + 1)) { "Older →" } }
                }
            }
        }))
        p.fine { a href="/" { "Back to the overview" } }
    }
}

// --------------------------------------------------------------- source

fn input_title(name: &str) -> String {
    match name.strip_prefix("feed:") {
        Some("agents") => "Sensors".to_owned(),
        Some(feed) => format!("Extra input: {}", safe_text(feed, 40)),
        None => format!("Alert file ({})", safe_text(name, 60)),
    }
}

fn input_card(i: &LiveInput) -> Markup {
    card(
        &input_title(&i.name),
        None,
        html! {
            (kv(vec![
                ("Read position", html! { (i.offset) " bytes" }),
                ("Not yet read (lag)", html! { (i.behind.map_or_else(|| UNAVAILABLE.to_owned(), |b| format_bytes(Some(b as f64)))) }),
                ("Skipping an over-long line", html! { (if i.discarding { "Yes" } else { "No" }) }),
                ("Position saved", html! { (format_time(i.updated)) }),
            ]))
            @if !i.counters.is_empty() { h3 { "Counters" } (counters(&i.counters)) }
        },
    )
}

/// The agents input, one row per device. `now` is the console's clock, for the age of the last record.
fn devices_card(reading: &LiveReading<Vec<LiveDevice>>, now: f64) -> Markup {
    card(
        "Sensors",
        Some("What the manager has stored from each device"),
        html! {
            @if let Some(m) = unreadable(reading, "The device table") { (m) }
            @if let LiveReading::Available(devices) = reading {
                @if devices.is_empty() { p { "No device has stored records." } }
                @else {
                    // Wave 30E: the device is drawn as a machine's name is; a longer id than the 12
                    // characters shown can be read whole in a fold of its cell, from the same bounded
                    // value its title holds.
                    div.source-devices {
                    table.stack {
                        thead { tr { th scope="col" { "Device" } th scope="col" { "Epoch" } th scope="col" { "Last sequence" } th scope="col" { "Last seen" } th scope="col" { "Records stored" } th scope="col" { "Sequence gaps" } } }
                        tbody { @for d in devices {
                            @let full = safe_text(&d.device, 128);
                            tr {
                                td title=(full) data-label="Device" {
                                    code { (safe_text(&d.device.chars().take(12).collect::<String>(), 12)) }
                                    @if d.device.chars().count() > 12 {
                                        details.fold.device-ref { summary { "Full device ID" } div.fold-body { code { (full) } } }
                                    }
                                }
                                td data-label="Epoch" { (d.epoch) }
                                td data-label="Last sequence" { (d.last_sequence) }
                                td data-label="Last seen" { (format_age(d.last_seen.map(|t| now - t))) }
                                td data-label="Records stored" { (d.stored) }
                                td data-label="Sequence gaps" { (d.sequence_gaps) }
                            }
                        } }
                    }
                    }
                    p.fine { "A sequence gap means the manager never received some of that device's records." }
                }
            }
        },
    )
}

/// Follower positions and gaps. `now` is the console's clock.
pub fn render_source(reading: &LiveReading<LiveSourceReport>, now: f64) -> Markup {
    html! {
        @if let Some(m) = unreadable(reading, "The follower's record") { (m) }
        @if let LiveReading::Available(r) = reading {
            @if r.inputs.is_empty() { p { "No input has saved a position yet." } }
            @for i in &r.inputs { (input_card(i)) }
            (devices_card(&r.devices, now))
            (card("Gaps", Some("Bytes the follower knows it did not read"), html! {
                @if r.gaps.is_empty() { p { "None recorded." } }
                @else {
                    ul.cases {
                        @for g in &r.gaps {
                            li {
                                strong { (safe_text(&g.reason, 48)) }
                                p.fine { (input_title(&g.source)) " · at byte " (g.offset)
                                    " · " (g.lost_bytes.map_or_else(|| "lost size unknown".to_owned(), |b| format!("{} lost", format_bytes(Some(b as f64)))))
                                    " · noticed " (format_time(g.observed)) }
                            }
                        }
                    }
                }
                p.fine { (r.gaps_total) " recorded in all." }
            }))
        }
        p.fine { a href="/" { "Back to the overview" } }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_and_unavailable_are_said_plainly_never_empty() {
        let gone = render_source(&LiveReading::Unavailable("store_unavailable"), 0.0).into_string();
        assert!(gone.contains("unknown") && gone.contains("store_unavailable"));
        assert!(render_overview(&LiveReading::Busy).into_string().contains("Store busy"));
    }

    #[test]
    fn a_stale_overview_says_so_and_a_fresh_one_does_not() {
        let health = serde_json::json!({"generated_at": 1000.0, "mode": "shadow_live", "publication": "none", "model": "none", "execution": "none"});
        let stale = render_overview(&LiveReading::Available(Overview::from_health(&health, 2000.0))).into_string();
        assert!(
            stale.contains("STALE") && stale.contains("stale-values") && !stale.contains("Health record is current")
        );
        let fresh = render_overview(&LiveReading::Available(Overview::from_health(&health, 1060.0))).into_string();
        assert!(fresh.contains("Health record is current") && !fresh.contains("STALE"));
        assert!(fresh.contains("Off"));
    }

    /// Wave 18D: absurd counts in the health record's checks are drawn, never added to an overflow.
    #[test]
    fn absurd_counts_of_checks_never_end_the_page() {
        let health = serde_json::json!({"checks": {"classes": {"site_binding": {"confirmed": 0, "needed": 100,
            "not_counted": {"owner": u64::MAX, "coordinator": 1}}}}});
        let checks = crate::checks_reading::ChecksReading::from_health(&health);
        let page =
            super::super::checks::render_progress(&checks, crate::checks_reading::Counting::from_health(&health))
                .into_string();
        assert!(page.contains(&u64::MAX.to_string()), "{page}");
    }

    fn report(devices: LiveReading<Vec<LiveDevice>>) -> LiveReading<LiveSourceReport> {
        LiveReading::Available(LiveSourceReport { inputs: vec![], gaps: vec![], gaps_total: 0, devices })
    }

    #[test]
    fn the_device_table_shortens_ids_shows_ages_and_escapes_text() {
        let device = |id: &str, last_sequence, gaps| LiveDevice {
            device: id.to_owned(),
            epoch: 2,
            last_sequence,
            last_seen: Some(940.0),
            stored: 7,
            sequence_gaps: gaps,
        };
        let page = render_source(
            &report(LiveReading::Available(vec![
                device(&"ab".repeat(32), 9, 1),
                device("<script>alert(1)</script>\u{202e}", 3, 0),
            ])),
            1000.0,
        )
        .into_string();
        assert!(
            page.contains(&format!("<code>{}</code>", "ab".repeat(6)))
                && page.contains(&format!("title=\"{}\"", "ab".repeat(32)))
        );
        assert!(page.contains("60 s ago") && page.contains("Sequence gaps") && page.contains("Records stored"));
        assert!(!page.contains("<script") && !page.contains('\u{202e}'));
    }

    #[test]
    fn an_empty_device_list_and_a_busy_store_are_said_differently() {
        let none = render_source(&report(LiveReading::Available(vec![])), 1000.0).into_string();
        assert!(none.contains("No device has stored records.") && !none.contains("<table"));
        let busy = render_source(&report(LiveReading::Busy), 1000.0).into_string();
        assert!(busy.contains("Store busy") && !busy.contains("No device has stored records."));
    }

    #[test]
    fn the_read_position_shows_offset_and_lag() {
        let input = LiveInput {
            name: "feed:agents".into(),
            offset: 1234,
            discarding: false,
            updated: None,
            counters: vec![],
            behind: Some(2048),
        };
        let page = render_source(
            &LiveReading::Available(LiveSourceReport {
                inputs: vec![input],
                gaps: vec![],
                gaps_total: 0,
                devices: LiveReading::Available(vec![]),
            }),
            0.0,
        )
        .into_string();
        assert!(page.contains("1234 bytes") && page.contains("lag"));
    }

    fn page_of(health: serde_json::Value) -> String {
        render_overview(&LiveReading::Available(Overview::from_health(&health, 1060.0))).into_string()
    }

    /// A current health record with the given members added.
    fn page_with(extra: serde_json::Value) -> String {
        let mut health = serde_json::json!({
            "generated_at": 1000.0, "mode": "shadow_live", "publication": "none", "model": "none", "execution": "none",
        });
        if let (Some(base), Some(extra)) = (health.as_object_mut(), extra.as_object()) {
            for (key, value) in extra {
                base.insert(key.clone(), value.clone());
            }
        }
        page_of(health)
    }

    fn overview_of(agent_cases: serde_json::Value) -> String {
        page_with(serde_json::json!({"agent_cases": agent_cases}))
    }

    #[test]
    fn cases_from_agent_records_off_says_one_line() {
        let page = overview_of(serde_json::json!({"mode": "off"}));
        assert!(page.contains("Cases from sensor records") && page.contains("Off"));
        assert!(page.contains("Nothing is decided from sensor records"));
        for absent in ["Records waiting to be decided", "Outcomes of the records decided", "Holding its place"] {
            assert!(!page.contains(absent), "{absent}");
        }
    }

    #[test]
    fn cases_from_agent_records_in_shadow_show_plain_counts() {
        let page = overview_of(serde_json::json!({
            "mode": "shadow", "position": 12, "stored_through": 46, "undecided": 12, "decided": 34,
            "outcomes": {"evidence_only": 5, "no_match": 21, "routine": 3, "case": 0, "would_be_case": 2, "unclassified": 3},
            "evidence_only_codes": {"unparsed": 4, "other": 1},
            "unmapped_devices": 1, "unmapped_records": 6, "late_records": 2, "ahead_records": 1,
            "event_time": {"reorder_seconds": 30, "held": 3},
            "admission": {"pending": 0, "admitted": 0, "duplicates": 0, "refused": 0},
            "holding": false, "hold_reason": null, "holds_since_start": 0, "last_error": null,
        }));
        assert!(page.contains("Shadow: decides but creates nothing"));
        assert!(page.contains("Records waiting to be decided") && page.contains(">12<"));
        assert!(page.contains("Records decided") && page.contains(">34<"));
        for label in [
            "Evidence only",
            "No rule matched",
            "Routine",
            "Becomes a case",
            "Would be a case (shadow)",
            "Unclassified",
        ] {
            assert!(page.contains(label), "{label}");
        }
        // A code keeps the manager's own name; the folded bucket is spelled out.
        assert!(page.contains("unparsed") && page.contains("Other (over the per-code limit)"));
        assert!(page.contains("Records from those devices") && page.contains(">6<"));
        assert!(page.contains("Records late or out of order") && page.contains("Records ahead of the manager's clock"));
        assert!(page.contains("Cases waiting for admission") && page.contains("Cases the store refused"));
        assert!(!page.contains("would_be_case") && !page.contains("evidence_only_codes"));
    }

    #[test]
    fn cases_from_agent_records_on_shows_a_hold_and_the_last_error() {
        let page = overview_of(serde_json::json!({
            "mode": "on", "undecided": 0, "decided": 7,
            "outcomes": {"case": 7},
            "admission": {"pending": 2, "admitted": 4, "duplicates": 1, "refused": 0},
            "holding": true, "hold_reason": "decisions_unsaved", "holds_since_start": 3,
            "last_error": "agent_store_busy",
        }));
        assert!(page.contains("On: creates cases") && page.contains("Yes: holding its place"));
        assert!(page.contains("decisions_unsaved") && page.contains("held 3 time(s) since the manager started"));
        assert!(page.contains("agent_store_busy"));
        assert!(page.contains("Cases admitted to the case store") && page.contains(">4<"));
    }

    #[test]
    fn an_older_manager_without_agent_cases_shows_no_section() {
        let health = serde_json::json!({"generated_at": 1000.0, "mode": "shadow_live"});
        let page = render_overview(&LiveReading::Available(Overview::from_health(&health, 1060.0))).into_string();
        assert!(!page.contains("Cases from sensor records"));
        assert!(page.contains("Health record is current"));
    }

    #[test]
    fn malformed_agent_cases_are_shown_as_not_available_and_never_as_zero() {
        // A string where the whole report belongs, an unlisted switch, and a switch that is not
        // text: the section is there and says it cannot read it.
        for bad in [
            serde_json::json!("on"),
            serde_json::json!({"mode": "sometimes"}),
            serde_json::json!({"mode": 7}),
            serde_json::json!({}),
        ] {
            let page = overview_of(bad);
            assert!(page.contains("Cases from sensor records") && page.contains("Not available"), "{}", page);
            assert!(!page.contains("Records waiting to be decided") && !page.contains("agent_cases"));
        }
        // A string where the outcomes object belongs: its list says so, the rest still shows.
        let page = overview_of(serde_json::json!({"mode": "on", "undecided": 4, "outcomes": "lots"}));
        assert!(page.contains("Outcomes of the records decided") && page.contains("Not available."));
        assert!(page.contains("<dt>Records waiting to be decided</dt><dd>4</dd>") && !page.contains(">lots<"));
        // A count of the wrong type, a negative one and one too large to be a count are unknown.
        let page = overview_of(serde_json::json!({
            "mode": "on", "undecided": -1, "decided": "many", "late_records": 1e30, "unmapped_devices": 2.5,
            "event_time": {},
        }));
        assert!(page.contains("<dt>Records waiting to be decided</dt><dd>Unavailable</dd>"));
        assert!(page.contains("<dt>Records decided</dt><dd>Unavailable</dd>"));
        assert!(page.contains("<dt>Records ahead of the manager's clock</dt><dd>Unavailable</dd>"));
        assert!(!page.contains("-1") && !page.contains("many") && !page.contains("1e30") && !page.contains("2.5"));
    }

    #[test]
    fn hostile_agent_case_text_is_escaped_and_bounded() {
        let mut outcomes = serde_json::Map::new();
        outcomes.insert("<img src=x onerror=alert(1)>".to_owned(), serde_json::json!(1));
        outcomes.insert("x".repeat(60), serde_json::json!(2));
        let page = overview_of(serde_json::json!({
            "mode": "on",
            "hold_reason": "<script>alert(1)</script>\u{202e}",
            "outcomes": outcomes,
            "evidence_only_codes": {"<b>code</b>": 3},
            "last_error": "<script>alert(2)</script>",
        }));
        for forbidden in ["<script", "<img", "<b>", "\u{202e}"] {
            assert!(!page.contains(forbidden), "{forbidden}");
        }
        assert!(page.contains("&lt;script&gt;") && page.contains("&lt;img"));
        // Long names are cut the way the rest of the page cuts them.
        assert!(page.contains(&format!("{}…", "x".repeat(40))) && !page.contains(&"x".repeat(41)));
        assert!(page.contains("&lt;b&gt;code&lt;/b&gt;"));
    }

    #[test]
    fn event_time_is_shown_with_one_plain_sentence_each() {
        let page = overview_of(serde_json::json!({
            "mode": "shadow", "late_records": 2, "ahead_records": 1, "forced_records": 3,
            "event_time": {"reorder_seconds": 30, "held": 4, "late_events": 7, "forced_releases": 2},
            "native": {"findings": 120, "named": 5, "errors": 1},
        }));
        assert!(page.contains("<h3>Event time</h3>"));
        assert!(page.contains("<dt>Reorder wait</dt><dd>30 seconds</dd>"));
        assert!(page.contains("<dt>Records waiting for the wait to pass</dt><dd>4</dd>"));
        assert!(page.contains("<dt>Records late or out of order</dt><dd>2</dd>"));
        assert!(page.contains("<dt>Records ahead of the manager's clock</dt><dd>1</dd>"));
        assert!(page.contains("<dt>Records forced (judged before their turn)</dt><dd>3</dd>"));
        assert!(page.contains("judged in the order they happened"));
        assert!(page.contains("takes no part in counting rules"));
        assert!(page.contains("Check its time service"));
        assert!(page.contains("some were judged early"));
        // The engine's own totals, then the second rule set.
        assert!(page.contains("<dt>Records the engine saw arrive late</dt><dd>7</dd>"));
        assert!(page.contains("<dt>Records released before their wait passed</dt><dd>2</dd>"));
        assert!(page.contains("<h3>Second rule set</h3>"));
        assert!(page.contains("<dt>Findings</dt><dd>120</dd>"));
        assert!(page.contains("<dt>Cases only it named</dt><dd>5</dd>"));
        assert!(page.contains("<dt>Errors</dt><dd>1</dd>"));
        assert!(page.contains("looked at every record"));
    }

    #[test]
    fn an_older_manager_without_event_time_or_the_second_rule_set_shows_neither() {
        let page = overview_of(serde_json::json!({"mode": "on", "undecided": 1, "late_records": 2}));
        assert!(!page.contains("Event time"));
        assert!(!page.contains("Second rule set"));
        assert!(!page.contains("Records forced"));
        assert!(page.contains("Records waiting to be decided"));
    }

    #[test]
    fn malformed_event_time_and_second_rule_set_are_not_available_never_zero() {
        let page = overview_of(serde_json::json!({
            "mode": "on", "late_records": 4, "event_time": "soon", "native": [],
        }));
        assert!(page.contains("<h3>Event time</h3><p class=\"fine\">Not available.</p>"));
        assert!(page.contains("<h3>Second rule set</h3><p class=\"fine\">Not available.</p>"));
        // The rest of the section still shows what it could read.
        assert!(page.contains("<dt>Records late or out of order</dt><dd>4</dd>"));
        assert!(!page.contains("<dt>Findings</dt>"));

        // A member of the wrong type is unknown, never zero.
        let page = overview_of(serde_json::json!({
            "mode": "on",
            "event_time": {"reorder_seconds": -1, "held": "many"},
            "native": {"findings": 1e30, "named": 2.5, "errors": false},
        }));
        assert!(page.contains("<dt>Reorder wait</dt><dd>Unavailable</dd>"));
        assert!(page.contains("<dt>Records waiting for the wait to pass</dt><dd>Unavailable</dd>"));
        assert!(page.contains("<dt>Findings</dt><dd>Unavailable</dd>"));
        assert!(!page.contains("-1") && !page.contains("many") && !page.contains("1e30") && !page.contains("2.5"));
    }

    #[test]
    fn closing_by_class_is_absent_on_a_manager_without_it() {
        let page = page_with(serde_json::json!({}));
        assert!(!page.contains("Closing cases without a person"));
        assert!(page.contains("Health record is current"));
    }

    #[test]
    fn closing_by_class_in_shadow_shows_each_class_and_says_nothing_closes() {
        let page = page_with(serde_json::json!({"closing": {
            "mode": "shadow", "day": 20387,
            "classes": {
                "site_binding": {"stored_mode": "shadow", "since_day": 20380, "mode_in_force": "shadow", "would_close_today": 2},
                "repeat_of_closed": {"stored_mode": "off", "since_day": 20381, "mode_in_force": "shadow", "would_close_today": 0},
                "model_expected": {"stored_mode": null, "since_day": null, "mode_in_force": "shadow", "would_close_today": 0},
                "brand_new_class": {"stored_mode": "live", "since_day": 20382, "mode_in_force": "shadow", "would_close_today": 1},
            },
            "decided_today": 3, "stays_open_no_class_today": 4, "unreviewed_not_old_enough_today": 5,
            "never_holds_today": {"never_first_appearance": 2, "unknown_kind": 1},
            "not_decided_today": {"severity_missing": 1, "unknown_reason": 2},
            "first_appearances_today": 6,
            "first_seen": {"pairs": 12, "bound": 4096, "evicted_today": 3},
            "ledger_bytes": 8192, "go_live_min_would_close": 500,
            "errors": 1, "last_error": "closing_savepoint", "skipped_paused": 2, "refused_live": 1,
        }}));
        assert!(page.contains("<h2>Closing cases without a person (trial)</h2>"));
        assert!(page.contains("Nothing is closed for real."));
        assert!(page.contains("Shadow: records every decision and closes nothing"));
        // Each class: plain name, stored mode, the day its trial began, what it would have closed.
        assert!(page.contains("Matched one of your exact routine bindings"));
        assert!(page.contains("A repeat of a case already handled"));
        assert!(page.contains("2025-10-19"));
        assert!(page.contains("Shadow (trial)") && page.contains("Live: closes cases"));
        // A class with no stored mode has not been started at all.
        assert!(page.contains(
            "<td data-label=\"Stored mode\">Not started yet</td><td data-label=\"Trial began\">Not started yet</td>"
        ));
        assert!(page.contains("Would have closed today"));
        // A class and reasons this build does not know are shown by their codes, not dropped.
        assert!(page.contains("brand_new_class") && page.contains("unknown_kind") && page.contains("unknown_reason"));
        // A label for the reason, not a sentence about every case it held (it may rest on what
        // the record does not say).
        assert!(
            page.contains("First time on this machine") && !page.contains("The first time it was seen on this machine")
        );
        assert!(page.contains("The reasons overlap: one decision can be held for several, so these do not add up."));
        assert!(page.contains("The severity was missing"));
        assert!(page.contains("<dt>Cases decided today</dt><dd>3</dd>"));
        assert!(page.contains("<dt>Cases that stayed open because no class matched</dt><dd>4</dd>"));
        assert!(page.contains("<dt>Low or medium, not old enough to close</dt><dd>5</dd>"));
        assert!(page.contains("<dt>First appearances today</dt><dd>6</dd>"));
        assert!(page.contains("<dt>Closing step errors</dt><dd>1</dd>"));
        assert!(page.contains("closing_savepoint"));
        assert!(page.contains("<dt>Cases it refused to close for real</dt><dd>1</dd>"));
        assert!(page.contains("8.0 KiB"));
    }

    #[test]
    fn closing_by_class_says_none_when_nothing_was_held_or_left_undecided() {
        let page = page_with(serde_json::json!({"closing": {
            "mode": "shadow", "never_holds_today": {}, "not_decided_today": {},
        }}));
        assert!(page.contains("None held today.") && page.contains("None known today."));
        // An empty list is "none"; a member that was not reported would be "not available".
        assert!(!page.contains("Why cases were held open</h3><p class=\"fine\">Not available."));
        assert!(page.contains("<dt>Cases decided today</dt><dd>Unavailable</dd>"));
    }

    #[test]
    fn closing_by_class_off_says_one_line() {
        let page = page_with(serde_json::json!({"closing": {"mode": "off"}}));
        assert!(page.contains("Off: no way of closing is tried"));
        assert!(page.contains("Nothing is closed by a class"));
        for absent in ["Each way of closing", "Cases decided today", "Nothing is closed for real."] {
            assert!(!page.contains(absent), "{absent}");
        }
    }

    #[test]
    fn malformed_closing_is_not_available_and_never_zero() {
        for bad in [serde_json::json!("shadow"), serde_json::json!({"mode": 7}), serde_json::json!({})] {
            let page = page_with(serde_json::json!({"closing": bad}));
            assert!(page.contains("Closing cases without a person (trial)"), "{page}");
            assert!(page.contains("Not available"), "{page}");
            assert!(!page.contains("Cases decided today") && !page.contains("Each way of closing"));
        }
        // A bad class row makes the list unknown, never a partial table; the rest still shows.
        let page = page_with(serde_json::json!({"closing": {
            "mode": "shadow", "decided_today": 2,
            "classes": {"site_binding": {"would_close_today": 1}, "model_expected": 7},
        }}));
        assert!(page.contains("<h3>Each way of closing</h3><p class=\"fine\">Not available.</p>"));
        assert!(!page.contains("Matched one of your exact routine bindings"));
        assert!(page.contains("<dt>Cases decided today</dt><dd>2</dd>"));
    }

    #[test]
    fn a_closing_record_that_could_not_be_read_shows_the_code_and_no_numbers() {
        let page = page_with(serde_json::json!({"closing": {"mode": "shadow", "health_error": "closing_lock"}}));
        assert!(page.contains("The closing record could not be read."));
        assert!(page.contains("closing_lock"));
        assert!(page.contains("<dt>Cases decided today</dt><dd>Unavailable</dd>"));
        assert!(!page.contains("<dt>Cases decided today</dt><dd>0</dd>"));
        assert!(page.contains("Nothing is closed for real."));
    }

    #[test]
    fn hostile_closing_text_is_escaped_and_bounded() {
        let page = page_with(serde_json::json!({"closing": {
            "mode": "shadow",
            "classes": {"<script>alert(1)</script>": {"stored_mode": "<b>live</b>", "would_close_today": 1}},
            "never_holds_today": {"<img src=x onerror=alert(2)>": 3},
            "not_decided_today": {"y".repeat(80): 1},
            "last_error": "<script>alert(3)</script>\u{202e}",
        }}));
        for forbidden in ["<script", "<img", "<b>", "\u{202e}"] {
            assert!(!page.contains(forbidden), "{forbidden}");
        }
        assert!(page.contains("&lt;script&gt;") && page.contains("&lt;img"));
        // Long codes are cut the way the rest of the page cuts them.
        assert!(page.contains(&format!("{}…", "y".repeat(64))) && !page.contains(&"y".repeat(65)));
    }

    fn device(named: &str, silent: Option<u64>, delivered: bool, health: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "agent_id": "aa", "name": named, "delivered": delivered, "silent_seconds": silent, "health": health,
        })
    }

    #[test]
    fn devices_are_absent_without_the_agents_input() {
        for extra in [serde_json::json!({}), serde_json::json!({"agent_devices": null})] {
            let page = page_with(extra);
            assert!(!page.contains("<h2>Devices</h2>"));
        }
    }

    #[test]
    fn a_latch_on_a_sensor_that_reports_is_an_interruption_that_passed_not_trouble() {
        let page = page_with(serde_json::json!({"agent_devices": {
            "silent_after_seconds": 900,
            "watch_holes": {"sensors": 0, "root_readers_not_working": 0},
            "named": [
                device("host-a", Some(30), true, serde_json::json!({
                    "seen": true, "fault_latched": true, "failing_count": 0, "rich_age_seconds": 120, "sources_reported": true, "sources_omitted": 0,
                    "fault_kinds": [["uplink_incomplete", 5, 600], ["fim_loss", 30, 9_000]],
                })),
                device("host-b", Some(40), true, serde_json::json!({
                    "seen": true, "fault_latched": true, "fault_recovered": false, "failing_count": 0,
                    "fault_kinds": [["fim_loss", 3, 60]],
                })),
            ],
        }}));
        // The sensor that has not recovered is trouble and comes first; the passed one is history.
        assert!(page.find("host-b").unwrap() < page.find("host-a").unwrap());
        assert!(page.contains("Yes, not recovered: file watch lost events (3)"));
        assert!(page.contains("An earlier interruption, recorded: sends repeated (5), file watch lost events (30)"));
        // Not every sensor is fine, so no sentence says "all".
        assert!(
            page.contains(
                "Of the sensors that are otherwise fine, 1 recorded an earlier interruption: sends repeated on 1."
            ),
            "{page}"
        );
        assert!(!page.contains("All 2 sensors"));
        assert!(page.contains("Its sources and watched folders were last reported 2 min ago."));
        assert!(!page.contains("recorded a fault"));
    }

    #[test]
    fn the_brief_writer_is_shown_in_plain_words_and_a_state_error_needs_a_look() {
        let page = page_with(
            serde_json::json!({"brief": {"writer": {"last_day": "2026-11-27", "failures": 0, "last_error": null, "rejected_rewrites": 2,
            "improve": {"tries_today": 3, "tries_for_day": "2026-11-27", "state_error": "brief_improve_state_invalid", "improved_since_start": 1, "last_improved_day": "2026-11-26"}}}}),
        );
        let card = &page[page.find("aria-label=\"The daily brief\"").expect("a brief section")..];
        for said in [
            "<dt>Newest day written</dt><dd>2026-11-27</dd>",
            "<dt>Days not written again because the stored brief was more complete</dt><dd>2</dd>",
            "<dt>Tries today to improve the stored brief of 2026-11-27</dt><dd>3</dd>",
            "<dt>Times a stored brief was improved since start</dt><dd>1</dd>",
            "<dt>Last day improved</dt><dd>2026-11-26</dd>",
            "Needs a look.",
            "<code>brief_improve_state_invalid</code>",
        ] {
            assert!(card.contains(said), "{said}: {card}");
        }
        // Explicit null is "None"; absent or unreadable is "Not reported".
        let writer = |w: serde_json::Value| {
            let p = page_with(serde_json::json!({"brief": {"writer": w}}));
            p[p.find("aria-label=\"The daily brief\"").unwrap()..].to_owned()
        };
        let card = writer(
            serde_json::json!({"last_day": "2026-11-27", "failures": 0, "last_error": null, "improve": {"tries_today": 0, "last_improved_day": null}}),
        );
        assert!(
            card.contains("<dt>Last error</dt><dd>None</dd>")
                && card.contains("<dt>Last day improved</dt><dd>None yet</dd>"),
            "{card}"
        );
        for w in [
            serde_json::json!({"last_day": "2026-11-27", "failures": 0, "improve": {"tries_today": 0}}),
            serde_json::json!({"last_day": "2026-11-27", "failures": 0, "last_error": 7, "improve": {"tries_today": 0, "last_improved_day": 7}}),
        ] {
            let card = writer(w);
            assert!(
                card.contains("<dt>Last error</dt><dd>Not reported</dd>")
                    && card.contains("<dt>Last day improved</dt><dd>Not reported</dd>"),
                "{card}"
            );
        }
        // The extra inputs: none configured only when the list is there and empty.
        let p = page_with(serde_json::json!({"feeds": {}}));
        assert!(p.contains("None configured."));
        let p = page_with(serde_json::json!({}));
        let inputs = &p[p.find("aria-label=\"Extra inputs\"").unwrap()..];
        assert!(
            inputs[..inputs.find("</section>").unwrap()].contains("Not reported.")
                && !inputs[..inputs.find("</section>").unwrap()].contains("None configured"),
            "{inputs}"
        );
        // A manager without the writer's newer members: no guess.
        let page = page_with(
            serde_json::json!({"brief": {"writer": {"last_day": "2026-11-27", "failures": 0, "last_error": null}}}),
        );
        let card = &page[page.find("aria-label=\"The daily brief\"").unwrap()..];
        assert!(
            card.contains(
                "<dt>Days not written again because the stored brief was more complete</dt><dd>Not reported</dd>"
            ) && !card.contains("Needs a look."),
            "{card}"
        );
    }

    #[test]
    fn devices_show_silence_failing_sources_and_a_latched_fault_with_trouble_first() {
        let page = page_with(serde_json::json!({"agent_devices": {
            "silent_after_seconds": 900,
            "named": [
                device("host-a", Some(60), true, serde_json::json!({
                    "seen": true, "age_seconds": 30, "fault_latched": false, "sources_reported": true,
                    "failing_sources": [], "failing_count": 0, "sources_omitted": 0,
                })),
                device("host-b", Some(1200), true, serde_json::json!({
                    "seen": true, "fault_latched": true, "sources_reported": true,
                    "failing_sources": [["journal", "journal_helper_exited"], ["kernel", "perm"]],
                    "failing_count": 2, "sources_omitted": 1,
                })),
                device("host-c", None, false, serde_json::json!({"seen": false})),
            ],
            "unnamed": {"devices": 2, "silent": 1},
            "health_records": {"read": 10, "malformed": 1, "scan_jumps": 3, "scanned_through": 99, "last_error": "agent_bad_record"},
        }}));
        assert!(page.contains("<h2>Devices</h2>"));
        assert!(page.contains("host-a") && page.contains("host-b") && page.contains("host-c"));
        // A device in trouble is listed first, whatever order the record gave.
        let troubled = page.find("host-b").expect("host-b");
        assert!(troubled < page.find("host-a").expect("host-a") && troubled < page.find("host-c").expect("host-c"));
        assert!(
            page.contains("<td data-label=\"Last delivered\">60 s ago</td>")
                && page.contains("<td data-label=\"Last delivered\">20 min ago</td>")
        );
        assert!(page.contains("Yes: silent for at least 15 min") && page.contains("No"));
        assert!(page.contains("Has never delivered a record"));
        assert!(page.contains("Not yet: it has never delivered a record"));
        // The source's id and an unknown status word, each shown as the sensor's own code.
        assert!(
            page.contains(
                "<code>journal</code>: a status this console has no words for: <code>journal_helper_exited</code>"
            ) && page.contains("<code>kernel</code>: a status this console has no words for: <code>perm</code>"),
            "{page}"
        );
        assert!(page.contains("1 source(s) left out of the report, which may include failing ones"));
        // A latched fault on a silent sensor is a fault ("Yes"), never history; the silence is
        // what makes it trouble, not the latch.
        let latched = &page[page.find("<td data-label=\"Fault latched\">").unwrap()..];
        assert!(latched[..latched.find("</td>").unwrap()].contains("Yes"), "{latched}");
        assert!(!page.contains("An earlier interruption, recorded"));
        assert!(page.contains("The sensor's own health record was read 30 s ago."));
        assert!(page.contains("The sensor has never reported its own health."));
        assert!(page.contains("<dt>Silence limit</dt><dd>15 min silent</dd>"));
        assert!(page.contains("<dt>Devices the site does not name</dt><dd>2</dd>"));
        assert!(page.contains("<dt>Of those, silent</dt><dd>1</dd>"));
        assert!(page.contains("<dt>Health records not readable</dt><dd>1</dd>"));
        assert!(page.contains("agent_bad_record"));
    }

    #[test]
    fn malformed_devices_are_not_available_and_never_an_empty_list() {
        for bad in [serde_json::json!("none"), serde_json::json!({})] {
            let page = page_with(serde_json::json!({"agent_devices": bad}));
            assert!(page.contains("<h2>Devices</h2>"), "{page}");
            assert!(page.contains("Not available"), "{page}");
            assert!(!page.contains("The site file names no sensor."));
        }
        // A failed read keeps the silence limit and says why; the device rows are unknown.
        let page = page_with(
            serde_json::json!({"agent_devices": {"silent_after_seconds": 900, "health_error": "agent_store_busy"}}),
        );
        assert!(page.contains("The device report could not be read."));
        assert!(page.contains("agent_store_busy"));
        assert!(page.contains("Not available."));
        assert!(page.contains("<dt>Silence limit</dt><dd>15 min silent</dd>"));
        // A named list with nothing in it is said plainly, not left blank.
        let page = page_with(serde_json::json!({"agent_devices": {"silent_after_seconds": 900, "named": []}}));
        assert!(page.contains("The site file names no sensor."));
        // A device that is not an object is unknown, never a shortened list.
        let page = page_with(serde_json::json!({"agent_devices": {
            "silent_after_seconds": 900, "named": [{"name": "host-a"}, "host-b"],
        }}));
        assert!(page.contains("Not available.") && !page.contains("host-a"));
    }

    #[test]
    fn hostile_device_text_is_escaped_and_bounded() {
        let page = page_with(serde_json::json!({"agent_devices": {
            "silent_after_seconds": 900,
            "named": [device(
                "<img src=x onerror=alert(1)>",
                Some(5),
                true,
                serde_json::json!({
                    "seen": true, "fault_latched": false, "sources_reported": true,
                    "failing_sources": [["<b>journal</b>", "<script>alert(2)</script>"]], "failing_count": 1,
                }),
            )],
        }}));
        for forbidden in ["<script", "<img", "<b>", "\u{202e}"] {
            assert!(!page.contains(forbidden), "{forbidden}");
        }
        assert!(page.contains("&lt;img") && page.contains("&lt;b&gt;journal&lt;/b&gt;"));
        assert!(page.contains("&lt;script&gt;"));
    }

    #[test]
    fn a_device_that_never_delivered_is_named_as_such_and_sorts_with_trouble() {
        let page = page_with(serde_json::json!({"agent_devices": {
            "silent_after_seconds": 900,
            "named": [
                device("host-a", Some(30), true, serde_json::json!({"seen": true, "fault_latched": false, "failing_count": 0})),
                {"agent_id": "cc", "name": "host-c", "delivered": false, "silent_seconds": null,
                 "named_seconds": 1200, "health": {"seen": false}},
                {"agent_id": "dd", "name": "host-d", "delivered": false, "silent_seconds": null,
                 "named_seconds": 60, "health": {"seen": false}},
            ],
        }}));
        // The device named for longer than the limit and never heard from is in trouble and is
        // listed first; the one named a minute ago is not yet.
        let troubled = page.find("host-c").expect("host-c");
        assert!(troubled < page.find("host-a").expect("host-a") && troubled < page.find("host-d").expect("host-d"));
        assert!(page.contains("Has never delivered a record"));
        assert!(page.contains("Yes: named for at least 15 min and has never delivered a record"));
        assert!(page.contains("Not yet: named 60 s ago, and it has never delivered a record"));
        assert!(troubled < page.find("Not yet: named").expect("the not-yet line"));
    }

    #[test]
    fn closing_progress_says_what_is_missing_for_each_way_of_closing() {
        let page = page_with(serde_json::json!({"closing": {
            "mode": "shadow",
            "classes": {
                "site_binding": {"progress": {"days_in_mode": 20, "would_close": 900, "disputed": 0, "agreed": 9,
                    "days_needed": 0, "would_close_needed": 0, "agreed_needed": 0, "counts_met": true}},
                "repeat_of_closed": {"progress": {"days_in_mode": 3, "would_close": 3, "disputed": 0, "agreed": 1,
                    "days_needed": 14, "would_close_needed": 497, "agreed_needed": 2, "counts_met": false}},
                "model_expected": {"progress": {"days_in_mode": 20, "would_close": 900, "disputed": 2, "agreed": 9,
                    "days_needed": 0, "would_close_needed": 0, "agreed_needed": 0, "counts_met": false}},
                "unreviewed_after_a_day": {"progress": {"days_in_mode": 1, "would_close": 1, "disputed": 0,
                    "days_needed": 0, "would_close_needed": 0, "agreed_needed": 0, "counts_met": false}},
            },
        }}));
        assert!(page.contains("<h3>How far each way is from being switched on</h3>"));
        assert!(page.contains("<td data-label=\"Days in trial\">3 of 17 days</td>"));
        assert!(page.contains("<td data-label=\"Would-close decisions\">3 of 500 would-close decisions</td>"));
        assert!(page.contains("<td data-label=\"Days in trial\">20 of 20 days</td>"));
        assert!(page.contains("Needs 14 more days, 497 more decisions and 2 more agreed samples with none disputed."));
        assert!(page.contains("Its conditions are met."));
        // Nothing missing, but the manager does not count it as ready: the page does not claim
        // its conditions are met.
        assert!(page.contains("Not being counted towards going live: it is switched off, or already switched on."));
        assert!(page.contains("It needs no disputed decisions: 2 were disputed."));
        assert!(page.contains(
            "<span class=\"status tone-ok\"><span class=\"mark mark-ok\" aria-hidden=\"true\"></span>None</span>"
        ));
        assert!(page.contains(
            "<span class=\"status tone-warn\"><span class=\"mark mark-warn\" aria-hidden=\"true\"></span>2</span>"
        ));
        assert!(page.contains("with none disputed</p>") || page.contains("with none disputed."));
    }

    #[test]
    fn closing_progress_is_absent_on_an_older_manager_and_not_available_when_malformed() {
        // No class reports progress at all: an older manager, which is said by showing nothing.
        let page = page_with(serde_json::json!({"closing": {"mode": "shadow", "classes": {
            "site_binding": {"would_close_today": 1},
        }}}));
        assert!(!page.contains("How far each way is from being switched on"));
        assert!(!page.contains("What is still missing"));

        // One class reports progress this console cannot read: the table is there and says so,
        // and the class that did report keeps its numbers.
        let page = page_with(serde_json::json!({"closing": {"mode": "shadow", "classes": {
            "site_binding": {"progress": "soon"},
            "repeat_of_closed": {"progress": {"days_in_mode": 1, "would_close": 1, "disputed": 0,
                "days_needed": 3, "would_close_needed": 4}},
        }}}));
        assert!(page.contains("<h3>How far each way is from being switched on</h3>"));
        assert!(
            page.contains("<td data-label=\"Days in trial\">1 of 4 days</td>")
                && page.contains("<td data-label=\"Would-close decisions\">1 of 5 would-close decisions</td>")
        );
        assert!(page.contains("<td data-label=\"What is still missing\">Not available.</td>"));
        assert!(page.contains("Needs 3 more days and 4 more decisions with none disputed."));

        // A count of the wrong type is unknown, never zero, and no claim is made about disputes
        // the manager did not report.
        let page = page_with(serde_json::json!({"closing": {"mode": "shadow", "classes": {
            "site_binding": {"progress": {"days_in_mode": -1, "would_close": 1, "days_needed": 2}},
        }}}));
        assert!(page.contains("<td data-label=\"Days in trial\">Unavailable</td>"));
        assert!(page.contains("<td data-label=\"What is still missing\">Needs 2 more days.</td>"));
        assert!(!page.contains("Needs 2 more days with none disputed"));
    }

    #[test]
    fn cases_put_aside_are_shown_and_absent_on_an_older_manager() {
        let page = page_with(serde_json::json!({"closing": {"mode": "shadow", "deferred": {
            "waiting": 7, "due_now": 2, "put_today": 3, "decided_today": 4, "dropped_today": 1, "errors_today": 0,
        }}}));
        assert!(page.contains("<h3>Cases put aside to be decided when a day old</h3>"));
        assert!(page.contains("<dt>Waiting for their day</dt><dd>7</dd>"));
        assert!(page.contains("<dt>Decided today</dt><dd>4</dd>"));
        assert!(page.contains("<dt>Dropped today</dt><dd>1</dd>"));
        assert!(page.contains("judged once a day old"));

        // An older manager says nothing about them, and so does the page.
        let page = page_with(serde_json::json!({"closing": {"mode": "shadow", "decided_today": 1}}));
        assert!(!page.contains("Cases put aside to be decided when a day old"));

        // A member this console cannot read says so.
        let page = page_with(serde_json::json!({"closing": {"mode": "shadow", "deferred": "later"}}));
        assert!(page.contains("<h3>Cases put aside to be decided when a day old</h3>"));
        assert!(page.contains("<p class=\"fine\">Not available.</p>"));
        assert!(!page.contains("<dt>Waiting for their day</dt>"));
    }

    #[test]
    fn an_unknown_closing_mode_is_shown_by_its_code_with_every_number() {
        let page = page_with(serde_json::json!({"closing": {
            "mode": "live", "decided_today": 6, "ledger_bytes": 1024,
            "classes": {"site_binding": {"would_close_today": 2, "stored_mode": "live"}},
        }}));
        assert!(page.contains("A mode this console does not know."));
        assert!(page.contains("The manager reports mode live."));
        assert!(page.contains("Unknown mode: live"));
        // Every number that could be read is still shown.
        assert!(page.contains("<dt>Cases decided today</dt><dd>6</dd>"));
        assert!(page.contains("Would have closed today"));
        assert!(page.contains("1.0 KiB"));
        // And the page does not pretend the mode is shadow.
        assert!(!page.contains("Nothing is closed for real."));
    }

    #[test]
    fn a_ledger_the_manager_could_not_read_is_not_available_not_zero() {
        let page = page_with(serde_json::json!({"closing": {"mode": "shadow", "ledger_bytes": null}}));
        assert!(page.contains("<dt>Closing record size</dt><dd>Unavailable</dd>"));
        assert!(!page.contains("<dt>Closing record size</dt><dd>0"));
    }

    fn ageing_page(ageing: serde_json::Value) -> String {
        page_with(serde_json::json!({"feeds": {"agents": {"store": {"ageing": ageing}}}}))
    }

    fn ageing(extra: serde_json::Value) -> serde_json::Value {
        let mut base = serde_json::json!({
            "hot_days": 7, "keep_ordinary_days": 90, "state": "sealed",
            "sealed_today": 5000, "removed_today": 5000, "sealed_total": 50000, "removed_total": 50000,
            "parts": {"kept": 3, "ordinary": 7}, "expired_parts": 2,
            "archive_bytes": 4096, "archive_max_bytes": 8192, "archive_fill": 0.5, "archive_state": "ok",
            "expiry_waits": 0, "expiry_wait_reason": null, "failures_in_a_row": 0, "last_error": null,
        });
        if let (Some(base), Some(extra)) = (base.as_object_mut(), extra.as_object()) {
            for (key, value) in extra {
                base.insert(key.clone(), value.clone());
            }
        }
        base
    }

    #[test]
    fn keeping_old_agent_records_is_absent_without_the_agents_input() {
        for extra in [serde_json::json!({}), serde_json::json!({"feeds": {"agents": {"store": {"ageing": null}}}})] {
            let page = page_with(extra);
            assert!(!page.contains("<h2>Keeping old sensor records</h2>"), "{page}");
        }
    }

    #[test]
    fn keeping_old_agent_records_shows_parts_expiry_and_the_archive() {
        let page = ageing_page(ageing(serde_json::json!({})));
        assert!(page.contains("<h2>Keeping old sensor records</h2>"));
        assert!(page.contains("<dt>Records sealed today</dt><dd>5000</dd>"));
        assert!(page.contains("<dt>Records sealed in total</dt><dd>50000</dd>"));
        assert!(page.contains("<dt>Records removed from the working store today</dt><dd>5000</dd>"));
        assert!(page.contains("<dt>Records removed from the working store in total</dt><dd>50000</dd>"));
        assert!(page.contains("<dt>Parts kept for ever</dt><dd>3</dd>"));
        assert!(page.contains("<dt>Parts that expire</dt><dd>7</dd>"));
        assert!(page.contains("<dt>Parts expired</dt><dd>2</dd>"));
        assert!(page.contains("<dt>Records stay in the working store for</dt><dd>7 days</dd>"));
        assert!(page.contains("<dt>Ordinary parts are kept for</dt><dd>90 days</dd>"));
        assert!(page.contains("<dt>Failures in a row</dt><dd>0</dd>"));
        // The archive against its limit, at 50%: a plain number and no warning tone.
        assert!(page.contains(
            "<span class=\"stat-value\"><span class=\"mark mark-ok\" aria-hidden=\"true\"></span>50%</span>"
        ));
        assert!(page.contains("4.0 KiB of 8.0 KiB"));
        assert!(page.contains("<div class=\"stat tone-ok\">"));
        assert!(page.contains("Sealed"));
        assert!(page.contains("<dt>Expiry is waiting</dt><dd><span class=\"status tone-ok\"><span class=\"mark mark-ok\" aria-hidden=\"true\"></span>No</span></dd>"));
    }

    #[test]
    fn a_filling_archive_warns_from_eighty_percent() {
        let page = ageing_page(ageing(serde_json::json!({"archive_fill": 0.83, "archive_state": "filling"})));
        assert!(
            page.contains("<div class=\"stat tone-warn\">")
                && page.contains("><span class=\"mark mark-warn\" aria-hidden=\"true\"></span>83%</span>")
        );
        assert!(page.contains("The sealed archive is over 80% full."));
        // At 100% ageing has stopped, and the page says what follows.
        let page = ageing_page(ageing(serde_json::json!({
            "archive_fill": 1.0, "archive_state": "full", "state": "archive_full",
        })));
        assert!(page.contains("The sealed archive is full."));
        assert!(page.contains("<div class=\"stat tone-bad\">"));
        assert!(page.contains("Stopped: the archive is full"));
    }

    #[test]
    fn expiry_waiting_and_a_failure_are_shown_with_their_reason_and_code() {
        let page = ageing_page(ageing(serde_json::json!({
            "expiry_wait_reason": "no_recent_agent_time", "expiry_waits": 4,
            "failures_in_a_row": 3, "last_error": "manager_io_failure", "state": "error",
        })));
        assert!(page.contains(
            "<span class=\"status tone-warn\"><span class=\"mark mark-warn\" aria-hidden=\"true\"></span>Yes</span>"
        ));
        assert!(page.contains("no_recent_agent_time") && page.contains("waited 4 time(s)"));
        assert!(page.contains("<dt>Failures in a row</dt><dd>3</dd>"));
        assert!(page.contains("manager_io_failure"));
        assert!(page.contains("Error"));
    }

    #[test]
    fn malformed_keeping_of_old_agent_records_is_not_available_and_never_zero() {
        for bad in [serde_json::json!("soon"), serde_json::json!({})] {
            let page = page_with(serde_json::json!({"feeds": {"agents": {"store": {"ageing": bad}}}}));
            assert!(page.contains("<h2>Keeping old sensor records</h2>"), "{page}");
            assert!(page.contains("Not available"), "{page}");
            assert!(!page.contains("Records sealed today"));
        }
        // A member of the wrong type is unknown, never zero: the zeros the manager did report
        // still show as zeros.
        let page = ageing_page(serde_json::json!({
            "state": "sealed", "sealed_today": 0, "sealed_total": -1, "archive_fill": "half",
            "parts": "none", "hot_days": "seven",
        }));
        assert!(page.contains("<dt>Records sealed today</dt><dd>0</dd>"));
        assert!(page.contains("<dt>Records sealed in total</dt><dd>Unavailable</dd>"));
        assert!(page.contains("<dt>Parts kept for ever</dt><dd>Unavailable</dd>"));
        assert!(page.contains("<dt>Records stay in the working store for</dt><dd>Unavailable</dd>"));
        assert!(page.contains("<span class=\"stat-value\">Unavailable</span>"));
        assert!(!page.contains("-1") && !page.contains("half") && !page.contains("seven"));
    }

    #[test]
    fn routine_bindings_announcements_and_unreadable_lines_are_shown() {
        let page = overview_of(serde_json::json!({
            "mode": "on",
            "routine_bindings": {"count": 16, "unmatched_7_days": 11},
            "routine_bindings_today": {"service_sudo": 18, "session": 2, "brand_new_kind": 1},
            "announcements": {"live": 3, "announced": 12, "mismatch": 1, "note_error": null},
            "native": {"findings": 40, "named": 1, "errors": 0, "unreadable_lines": 2},
        }));
        assert!(page.contains("<h3>Routine bindings</h3>"));
        assert!(page.contains("<dt>Routine bindings in the site file</dt><dd>16</dd>"));
        assert!(page.contains("<dt>Bindings that matched nothing in seven days</dt><dd>11</dd>"));
        // Each known kind by its plain name, an unknown kind by its code.
        assert!(page.contains("<dt>Service-account sessions</dt><dd class=\"num\">2</dd>"));
        assert!(page.contains("<dt>Scheduled service-account sudo jobs</dt><dd class=\"num\">18</dd>"));
        assert!(page.contains("<dt>brand_new_kind</dt><dd class=\"num\">1</dd>"));
        assert!(page.contains("<h3>Announced changes</h3>"));
        assert!(page.contains("<dt>Announcements in force</dt><dd>3</dd>"));
        assert!(page.contains("<dt>Changes that matched an announcement</dt><dd>12</dd>"));
        // A change that did not match is a warning, never a quiet number.
        assert!(page.contains("<dt>Changes that did not match</dt><dd><span class=\"status tone-warn\"><span class=\"mark mark-warn\" aria-hidden=\"true\"></span>1</span></dd>"));
        assert!(page.contains("<dt>Announcement note</dt><dd>None</dd>"));
        // A line whose text could not be read is its own row, with the second rule set.
        assert!(page.contains("<dt>Lines whose text could not be read</dt><dd>2</dd>"));
        assert!(page.contains("someone could hide a command behind a very long line"));

        // An announcement note that cannot be read is shown by its code, and no mismatch is
        // quiet even when it is zero.
        let page = overview_of(serde_json::json!({
            "mode": "on", "announcements": {"live": 0, "announced": 0, "mismatch": 0, "note_error": "announcements_invalid"},
        }));
        assert!(page.contains("announcements_invalid"));
        assert!(page.contains("<dt>Changes that did not match</dt><dd><span class=\"status tone-ok\"><span class=\"mark mark-ok\" aria-hidden=\"true\"></span>None</span></dd>"));
    }

    #[test]
    fn routine_bindings_and_announcements_are_absent_on_an_older_manager() {
        let page = overview_of(serde_json::json!({"mode": "on"}));
        assert!(!page.contains("Routine bindings"));
        assert!(!page.contains("Announced changes"));
        assert!(!page.contains("Lines whose text could not be read"));
    }

    #[test]
    fn malformed_routine_bindings_and_announcements_are_not_available_never_zero() {
        let page = overview_of(serde_json::json!({
            "mode": "on", "routine_bindings": 16, "routine_bindings_today": "none", "announcements": [],
        }));
        assert!(page.contains("<h3>Routine bindings</h3><p class=\"fine\">Not available.</p>"));
        assert!(page.contains("<h3>Announced changes</h3><p class=\"fine\">Not available.</p>"));
        assert!(!page.contains("<dt>Routine bindings in the site file</dt>"));

        // A count of the wrong type is unknown, never zero.
        let page = overview_of(serde_json::json!({
            "mode": "on",
            "routine_bindings": {"count": -1, "unmatched_7_days": "many"},
            "announcements": {"live": 1, "announced": 2, "mismatch": 1e30},
            "native": {"unreadable_lines": -2},
        }));
        assert!(page.contains("<dt>Routine bindings in the site file</dt><dd>Unavailable</dd>"));
        assert!(page.contains("<dt>Bindings that matched nothing in seven days</dt><dd>Unavailable</dd>"));
        assert!(page.contains("<dt>Changes that did not match</dt><dd><span class=\"status tone-unknown\"><span class=\"mark mark-unknown\" aria-hidden=\"true\"></span>Unavailable</span></dd>"));
        assert!(page.contains("<dt>Lines whose text could not be read</dt><dd>Unavailable</dd>"));
        assert!(!page.contains("-1") && !page.contains("many") && !page.contains("1e30"));
    }

    #[test]
    fn a_mismatch_above_zero_is_the_only_one_with_a_warning_tone() {
        let warned = overview_of(serde_json::json!({"mode": "on", "announcements": {"mismatch": 2}}));
        assert!(warned.contains("<dt>Changes that did not match</dt><dd><span class=\"status tone-warn\"><span class=\"mark mark-warn\" aria-hidden=\"true\"></span>2</span></dd>"));
        let quiet = overview_of(serde_json::json!({"mode": "on", "announcements": {"mismatch": 0}}));
        assert!(!quiet.contains(
            "<span class=\"status tone-warn\"><span class=\"mark mark-warn\" aria-hidden=\"true\"></span>0</span>"
        ));
    }

    #[test]
    fn stale_feed_shows_warning_badge_and_upstream_age() {
        let page = page_with(serde_json::json!({
            "feeds": {
                "unifi": {
                    "state": "stale",
                    "bytes_behind": 0,
                    "file_age_seconds": 7200.0,
                    "stale_after_seconds": 3600,
                    "lines_read": 936,
                    "admitted": 936,
                    "rejected": {},
                    "paused_polls": 0,
                    "gaps": 0
                }
            }
        }));
        assert!(page.contains("tone-warn") && page.contains("stale</span>"), "{page}");
        assert!(page.contains("Upstream file age"), "{page}");
        assert!(page.contains("2 h · limit 60 min"), "{page}");
    }

    /// Wave 30E: the device table sits in its own wrapper, its headings scoped to their columns;
    /// a device id longer than the 12 characters shown can be read whole in its cell's fold.
    #[test]
    fn the_device_table_is_wrapped_scoped_and_a_long_id_reads_whole() {
        let device = |id: &str| LiveDevice {
            device: id.to_owned(),
            epoch: 2,
            last_sequence: 1,
            last_seen: Some(940.0),
            stored: 7,
            sequence_gaps: 0,
        };
        let page =
            render_source(&report(LiveReading::Available(vec![device(&"ab".repeat(32)), device("short")])), 1000.0)
                .into_string();
        assert!(
            page.contains(
                "<div class=\"source-devices\"><table class=\"stack\"><thead><tr><th scope=\"col\">Device</th>"
            ),
            "{page}"
        );
        assert_eq!(page.matches("<th scope=\"col\">").count(), 6);
        let long = format!(
            "<td title=\"{0}\" data-label=\"Device\"><code>{1}</code><details class=\"fold device-ref\"><summary>Full device ID</summary><div class=\"fold-body\"><code>{0}</code></div></details></td>",
            "ab".repeat(32),
            "ab".repeat(6)
        );
        assert!(page.contains(&long), "{page}");
        assert!(page.contains("<td title=\"short\" data-label=\"Device\"><code>short</code></td>"), "{page}");
    }
}
