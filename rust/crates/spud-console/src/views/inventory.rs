//! Inventory page: packages and listeners per device, read-only, for a phone.
//!
//! Three rules shape every line here. Unknown is its own state and is never worded as "none",
//! "no changes" or zero. A number that was not reported is shown as unknown. And live coverage is
//! always shown as not qualified: the inventory comes from approved offline exports, and no native
//! package or socket source has been qualified on a real machine. Nothing is coloured green.

use maud::{Markup, html};

use crate::inventory::{
    BaselineAge, CensusKind, InventoryReport, STALE_REPORT_SECONDS, StreamState, StreamView, baseline_age,
};
use crate::logic::{Tone, format_age, format_time};
use crate::sources::Reading;

use super::{badge, card, kv, notice, safe_text, stat};

/// Most streams drawn.
pub const MAX_STREAMS_SHOWN: usize = crate::inventory::MAX_STREAMS;

/// The qualification statement. Shown on every render, in every state, outside any fold.
pub const NOT_QUALIFIED: &str = "Live coverage not qualified";

/// What the stream is, in words.
fn ecosystem_label(ecosystem: &str) -> &'static str {
    match ecosystem {
        "deb" => "Packages (deb)",
        "rpm" => "Packages (rpm)",
        "listeners" => "Listening ports",
        _ => "Inventory (kind unknown)",
    }
}

fn state_badge(s: &StreamView) -> Markup {
    match s.state {
        StreamState::InProgress => badge(Tone::Info, "… In progress"),
        StreamState::Complete => badge(Tone::Info, "Census complete"),
        StreamState::Unknown(r) if r.is_cap() => badge(Tone::Bad, "Cap reached, unknown"),
        StreamState::Unknown(_) => badge(Tone::Warn, "Unknown"),
    }
}

fn kind_text(kind: CensusKind) -> &'static str {
    match kind {
        CensusKind::Full => "Full census (every item is listed)",
        CensusKind::Delta => "Delta (only changes against the saved baseline are listed)",
    }
}

fn progress_text(s: &StreamView) -> String {
    match (s.state, s.kind) {
        (StreamState::InProgress, CensusKind::Full) => {
            "Full census under way. Nothing is applied until it completes.".to_owned()
        }
        (StreamState::InProgress, CensusKind::Delta) => {
            "Delta under way. Nothing is applied until it completes.".to_owned()
        }
        (StreamState::Complete, CensusKind::Full) => "Full census finished.".to_owned(),
        (StreamState::Complete, CensusKind::Delta) => "Delta finished and applied to the saved baseline.".to_owned(),
        (StreamState::Unknown(_), _) => {
            "Ended without a usable result. The last good baseline, if there is one, is kept; this census is not applied."
                .to_owned()
        }
    }
}

fn counts_text(s: &StreamView) -> String {
    let so_far = if s.state == StreamState::InProgress { " so far" } else { "" };
    match s.kind {
        CensusKind::Full => format!("{} items sent{so_far}", s.upserts),
        CensusKind::Delta => format!("{} new or changed, {} removed{so_far}", s.upserts, s.removes),
    }
}

fn cap_text(s: &StreamView) -> String {
    match s.state {
        StreamState::Unknown(r) if r.is_cap() => format!("Yes: {} ({})", r.plain(), r.code()),
        StreamState::Complete => "Not reached in this census.".to_owned(),
        StreamState::InProgress => "Not known yet: the census is unfinished.".to_owned(),
        StreamState::Unknown(_) => "Not known: this census ended unknown for another reason.".to_owned(),
    }
}

fn reason_text(s: &StreamView) -> String {
    match s.state {
        StreamState::Unknown(r) => format!("{} ({})", r.plain(), r.code()),
        StreamState::Complete => "Not applicable: the census completed.".to_owned(),
        StreamState::InProgress => "Not applicable yet: the census is unfinished.".to_owned(),
    }
}

fn number(n: Option<u64>) -> String {
    n.map_or_else(|| "Unknown (not reported yet)".to_owned(), |n| n.to_string())
}

fn baseline_text(s: &StreamView, now: f64) -> Markup {
    match baseline_age(s, now) {
        BaselineAge::Missing => html! {
            "No complete census on record, so there is no baseline and the age is unknown."
        },
        BaselineAge::Known { seconds, stale } => html! {
            (format_age(Some(seconds))) " (" (format_time(s.baseline_at)) ")"
            @if let Some(rows) = s.baseline_rows { ", " (rows) " items" }
            @match stale {
                Some(true) => { " " strong { "Stale." } " Listener inventories are expected about every five minutes." }
                Some(false) => {}
                None => { " " span.fine { "Package baselines refresh when the package database changes, so age alone is not a fault." } }
            }
        },
    }
}

fn stream_card(index: usize, s: &StreamView, now: f64) -> Markup {
    let stale = matches!(baseline_age(s, now), BaselineAge::Known { stale: Some(true), .. });
    let rows = vec![
        ("Device", html! { code { (safe_text(&s.device, 64)) } }),
        ("Stream", html! { (safe_text(&s.stream, 64)) " · boot " (safe_text(&s.boot, 64)) }),
        ("Kind", html! { (ecosystem_label(&s.ecosystem)) " (" (safe_text(&s.ecosystem, 16)) ")" }),
        ("Release", html! { (safe_text(&s.release, 64)) " · " (safe_text(&s.arch, 32)) " · namespace " (safe_text(&s.namespace, 64)) }),
        ("Census", html! { code { (safe_text(&s.census_id, 64)) } " · " (kind_text(s.kind)) }),
        ("Progress", html! { (progress_text(s)) }),
        ("Counts", html! { (counts_text(s)) }),
        ("Items in the whole inventory", html! { (number(s.rows)) }),
        ("Input read", html! { (s.input_bytes.map_or_else(|| "Unknown (not reported yet)".to_owned(), |b| format!("{b} bytes"))) }),
        ("Cap failure", html! { (cap_text(s)) }),
        ("Unknown reason", html! { (reason_text(s)) }),
        ("Last baseline", baseline_text(s, now)),
        ("Last event", html! { (format_age(s.last_event_at.map(|t| now - t))) }),
        ("Live coverage", html! { strong { (NOT_QUALIFIED) } ". Offline export, source kind injected_unqualified." }),
    ];
    html! {
        article.host id=(format!("inventory-{index}")) aria-label=(format!("Inventory stream {}", index + 1)) {
            header.host-head {
                h3 { (ecosystem_label(&s.ecosystem)) " · " (safe_text(&s.stream, 60)) }
                (state_badge(s))
            }
            p.host-name { "Device " (safe_text(&s.device, 12)) }
            @if stale { p.notice.tone-warn { (crate::views::mark(crate::logic::Tone::Warn)) "This baseline is stale. The listeners shown by it may no longer be listening." } }
            @if matches!(s.state, StreamState::Unknown(_)) {
                p.notice.tone-warn { (crate::views::mark(crate::logic::Tone::Warn)) "Unknown is not empty. Nothing here says the machine has no packages or no open ports." }
            }
            (kv(rows))
        }
    }
}

/// The qualification notice. Rendered first on the page, whatever the data says.
fn qualification() -> Markup {
    html! {
        div id="qualification" {
            (notice(
                Tone::Warn,
                NOT_QUALIFIED,
                "This inventory comes from approved offline exports (source kind injected_unqualified). \
                 dpkg, RPM, /proc and socket listing have not been qualified on any real machine, so nothing \
                 here shows that a machine's packages or open ports are fully known. This page is read-only \
                 and changes nothing.",
            ))
        }
    }
}

/// The inventory page body.
pub fn render_inventory(report: &Reading<InventoryReport>, now: f64) -> Markup {
    let body = match report {
        Reading::Unavailable(why) => card(
            "Inventory",
            Some("Packages and listening ports, per device"),
            html! {
                (notice(Tone::Unknown, "Inventory state is unknown.", why.plain()))
                p { "An empty page is not an empty inventory. Nothing is shown as known without a report." }
            },
        ),
        Reading::Available(r) => {
            let (mut complete, mut running, mut unknown, mut caps) = (0usize, 0usize, 0usize, 0usize);
            for s in &r.streams {
                match s.state {
                    StreamState::Complete => complete += 1,
                    StreamState::InProgress => running += 1,
                    StreamState::Unknown(_) => unknown += 1,
                }
                if s.cap_failure().is_some() {
                    caps += 1;
                }
            }
            let old = !r.generated_at.is_finite() || now - r.generated_at > STALE_REPORT_SECONDS;
            html! {
                (card("Inventory", Some("Packages and listening ports, per device"), html! {
                    @if r.streams.is_empty() {
                        (notice(Tone::Unknown, "No streams in this report.", "That is not the same as every machine having an empty inventory."))
                    } @else {
                        div.stats {
                            (stat("Streams", &r.streams.len().to_string(), Some("devices x kinds"), Some(Tone::Info), None))
                            (stat("Complete", &complete.to_string(), Some("finished census or delta"), Some(Tone::Info), None))
                            (stat("In progress", &running.to_string(), Some("not applied yet"), Some(Tone::Info), None))
                            (stat("Unknown", &unknown.to_string(), Some("no usable result"), Some(if unknown > 0 { Tone::Warn } else { Tone::Info }), None))
                            (stat("Cap failures", &caps.to_string(), Some("size limit reached"), Some(if caps > 0 { Tone::Bad } else { Tone::Info }), None))
                        }
                    }
                    @if old { (notice(Tone::Warn, "This report is old.", &format!("Produced {}. Treat it as history.", format_age(Some(now - r.generated_at))))) }
                    @if r.rejected_events > 0 {
                        (notice(Tone::Warn, "Some events were refused.", &format!("{} events were malformed, out of order or for no open census. The streams below may be behind.", r.rejected_events)))
                    }
                    @if r.streams_dropped > 0 {
                        (notice(Tone::Warn, "Some streams are not shown.", &format!("{} streams are past the limit of {MAX_STREAMS_SHOWN}.", r.streams_dropped)))
                    }
                    @if r.events_unread > 0 {
                        (notice(Tone::Warn, "Some events were not read.", &format!("{} events are past the read limit, so the streams may be behind.", r.events_unread)))
                    }
                    p.fine { "Each stream is reported by the sensor on that machine. Times use the manager's clock. A stream that ended unknown keeps its last good baseline, and the baseline's age is shown." }
                }))
                @for (i, s) in r.streams.iter().take(MAX_STREAMS_SHOWN).enumerate() { (stream_card(i, s, now)) }
            }
        }
    };
    html! { (qualification()) (body) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{UnknownReason, reduce};
    use crate::sources::Why;

    fn stream(state: StreamState) -> StreamView {
        StreamView {
            device: "a".repeat(64),
            boot: "boot-1".into(),
            stream: "main".into(),
            ecosystem: "deb".into(),
            namespace: "unknown".into(),
            release: "example-1".into(),
            arch: "amd64".into(),
            census_id: "c1".into(),
            kind: CensusKind::Full,
            state,
            upserts: 3,
            removes: 0,
            rows: None,
            input_bytes: None,
            last_event_at: Some(900.0),
            baseline_at: None,
            baseline_rows: None,
        }
    }

    fn report(streams: Vec<StreamView>) -> Reading<InventoryReport> {
        Reading::Available(InventoryReport { generated_at: 1000.0, streams, streams_dropped: 0, rejected_events: 0, events_unread: 0 })
    }

    fn page(r: &Reading<InventoryReport>) -> String {
        render_inventory(r, 1000.0).into_string()
    }

    #[test]
    fn not_qualified_is_shown_in_every_state() {
        let cases = [
            Reading::Unavailable(Why::NotWired),
            Reading::Unavailable(Why::ReadFailed),
            Reading::Unavailable(Why::NotRecorded),
            report(Vec::new()),
            report(vec![stream(StreamState::Complete)]),
            report(vec![stream(StreamState::InProgress), stream(StreamState::Unknown(UnknownReason::RowCap))]),
        ];
        for c in &cases {
            let html = page(c);
            assert!(html.contains(NOT_QUALIFIED), "{c:?}");
            assert!(html.contains("id=\"qualification\""));
            assert!(!html.contains("tone-ok"), "no inventory state is ever green");
        }
        // The statement sits outside any fold.
        assert!(!page(&cases[4]).contains("<details"));
    }

    #[test]
    fn unavailable_and_empty_are_unknown_not_none() {
        let html = page(&Reading::Unavailable(Why::NotWired));
        assert!(html.contains("Inventory state is unknown.") && html.contains("Not connected to this console yet."));
        assert!(html.contains("An empty page is not an empty inventory."));
        let html = page(&report(Vec::new()));
        assert!(html.contains("No streams in this report.") && html.contains("not the same as every machine having an empty inventory"));
    }

    #[test]
    fn unfinished_and_unknown_numbers_never_read_as_zero_or_none() {
        let mut s = stream(StreamState::InProgress);
        s.upserts = 0;
        let html = page(&report(vec![s]));
        for expected in [
            "0 items sent so far", "Unknown (not reported yet)", "Not known yet: the census is unfinished.",
            "Not applicable yet", "No complete census on record, so there is no baseline and the age is unknown.",
            "… In progress",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
        assert!(!html.to_lowercase().contains("none"), "unknown must never be worded as none");
    }

    #[test]
    fn cap_failure_reason_and_stale_baseline_are_explicit() {
        let mut s = stream(StreamState::Unknown(UnknownReason::RowCap));
        s.ecosystem = "listeners".into();
        s.rows = Some(7);
        s.input_bytes = Some(9);
        s.baseline_at = Some(1000.0 - 3_600.0);
        s.baseline_rows = Some(40);
        let mut other = stream(StreamState::Unknown(UnknownReason::SourceFailed));
        other.stream = "second".into();
        let html = page(&report(vec![s, other]));
        for expected in [
            "Cap reached, unknown", "Yes: ", "row_cap", "source_failed", "Stale.", "60 min ago", ", 40 items",
            "Unknown is not empty.", "Not known: this census ended unknown for another reason.", "2</span>", "Cap failures",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
        // A fresh baseline is not marked stale; a package baseline has no staleness verdict.
        let mut fresh = stream(StreamState::Complete);
        fresh.rows = Some(5);
        fresh.baseline_at = Some(999.0);
        fresh.baseline_rows = Some(5);
        let html = page(&report(vec![fresh]));
        assert!(!html.contains("Stale.") && html.contains("age alone is not a fault"));
        assert!(html.contains("Not reached in this census.") && html.contains("Not applicable: the census completed."));
    }

    #[test]
    fn delta_and_full_counts_are_worded_differently() {
        let mut d = stream(StreamState::Complete);
        d.kind = CensusKind::Delta;
        d.upserts = 4;
        d.removes = 2;
        let html = page(&report(vec![d, stream(StreamState::Complete)]));
        assert!(html.contains("4 new or changed, 2 removed") && html.contains("3 items sent"));
        assert!(html.contains("Delta (only changes against the saved baseline are listed)"));
    }

    #[test]
    fn old_report_and_dropped_counts_are_warned() {
        let old = Reading::Available(InventoryReport {
            generated_at: 100.0,
            streams: vec![stream(StreamState::Complete)],
            streams_dropped: 2,
            rejected_events: 5,
            events_unread: 7,
        });
        let html = page(&old);
        for expected in ["This report is old.", "Some events were refused.", "5 events were malformed", "2 streams are past the limit", "7 events are past the read limit"] {
            assert!(html.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn untrusted_text_is_escaped_and_defanged() {
        let mut s = stream(StreamState::Complete);
        s.stream = "<script>alert(1)</script>\u{1b}[31m\u{202e}".into();
        s.release = "\"><img src=x onerror=alert(1)>".into();
        s.device = format!("<b>{}", "z".repeat(300));
        let html = page(&report(vec![s]));
        for forbidden in ["<script", "<img", "<b>", "\u{1b}", "\u{202e}"] {
            assert!(!html.contains(forbidden), "page contains {forbidden:?}");
        }
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn reducer_output_renders_end_to_end() {
        let d = "b".repeat(64);
        let h = "1".repeat(64);
        let ctx = |census: &str| {
            serde_json::json!({"device_id": d, "boot_id": "boot-1", "stream": "main", "policy_digest": h, "build_digest": h,
                "census_id": census, "release": "example-1", "arch": "amd64", "ecosystem": "listeners", "namespace": "unknown"})
        };
        let ev = |census: &str, seq: u32, change: serde_json::Value| {
            serde_json::json!({"schema": crate::inventory::SCHEMA, "source_kind": "injected_unqualified", "sequence": seq, "context": ctx(census), "change": change})
        };
        let events = [
            (1_000_000, ev("c1", 0, serde_json::json!({"kind": "begin", "base_digest": null}))),
            (1_001_000, ev("c1", 1, serde_json::json!({"kind": "complete", "digest": h, "rows": 12, "input_bytes": 99}))),
        ];
        let r = reduce(events.iter().map(|(t, b)| (*t, b)), 1_002.0);
        let html = render_inventory(&Reading::Available(r), 1_002.0).into_string();
        assert!(html.contains("12") && html.contains("Census complete") && html.contains(NOT_QUALIFIED));
    }
}
