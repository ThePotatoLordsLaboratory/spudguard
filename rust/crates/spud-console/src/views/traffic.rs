//! Phone-friendly traffic review without client scripts or external enrichment.
//!
//! Wave 31 pass 2 adds the shared flow map: one bounded renderer that draws at most six actual
//! rows from a device or sensor on the left, through a junction that only says "Observed flows",
//! to a destination on the right. The callers (the daily report and the sensor telemetry on
//! Traffic, the recorded tuples here) supply typed rows, never markup, geometry or style: every
//! label is escaped by Maud, every number of the drawing is computed here from a slot index, and
//! colour and timing are the stylesheet's. A lane moves only for a reading that is still recent
//! for a bounded time the server states, and stops there even on a page left open.
use crate::{
    sources::Reading,
    traffic::{TrafficFilter, protocol_name, service_hint},
};
use maud::{Markup, html};
use spud_proto::traffic::{TrafficRow, TrafficSnapshot};
use std::net::IpAddr;

fn count(value: Option<u64>) -> String {
    value.map(|n| n.to_string()).unwrap_or_else(|| "Unknown".into())
}

// ------------------------------------------------------------------------- the shared flow map

/// Rows a flow map draws at most.
pub(crate) const MAX_FLOW_ROWS: usize = 6;
/// A label longer than this is drawn in the map by its number only; the key under the map always
/// carries it whole.
const MAP_LABEL_CHARS: usize = 22;

/// Which reading a flow map draws, said above it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlowSource {
    /// A UTC day's report: history, never animated.
    DailyReport,
    /// Enrolled sensors checking in with the manager: says nothing of their traffic.
    SensorTelemetry,
    /// Retained cumulative tuples of a separately supplied snapshot.
    RecordedTuples,
}

impl FlowSource {
    /// The words that name the source.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            FlowSource::DailyReport => "Daily flow map",
            FlowSource::SensorTelemetry => "Sensor telemetry",
            FlowSource::RecordedTuples => "Recorded flows",
        }
    }

    const fn may_move(self) -> bool {
        !matches!(self, FlowSource::DailyReport)
    }
}

/// How heavy a lane is drawn, by its known volume against the largest one drawn, in one unit and
/// one scope. `Neutral` when there is no comparable maximum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlowWeight {
    /// Under 10% of the largest.
    Light,
    /// 10% to under 25%.
    Medium,
    /// 25% to under 60%.
    Strong,
    /// 60% and up.
    Heavy,
    /// Not compared: zero, unknown, saturated, mixed or incomparable.
    Neutral,
}

impl FlowWeight {
    /// The weight of `value` against `max`, by cross multiplication in u128 (no division, no
    /// floating point). Zero, an unknown value or no positive maximum is `Neutral`.
    pub(crate) fn of(value: Option<u64>, max: Option<u64>) -> Self {
        let (Some(v), Some(m)) = (value, max) else { return FlowWeight::Neutral };
        if v == 0 || m == 0 || v > m {
            return FlowWeight::Neutral;
        }
        let (v, m) = (u128::from(v) * 100, u128::from(m));
        if v >= m * 60 {
            FlowWeight::Heavy
        } else if v >= m * 25 {
            FlowWeight::Strong
        } else if v >= m * 10 {
            FlowWeight::Medium
        } else {
            FlowWeight::Light
        }
    }

    const fn class(self) -> &'static str {
        match self {
            FlowWeight::Light => "flow-t1",
            FlowWeight::Medium => "flow-t2",
            FlowWeight::Strong => "flow-t3",
            FlowWeight::Heavy => "flow-t4",
            FlowWeight::Neutral => "flow-neutral",
        }
    }
}

/// One end of a lane: its words and, for an address, a typed link to Connections filtered by it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FlowEnd {
    /// The words, escaped when drawn.
    pub label: String,
    /// The address, when this end is one and the map links addresses.
    pub ip: Option<IpAddr>,
}

impl FlowEnd {
    /// Words only.
    pub(crate) fn words(label: impl Into<String>) -> Self {
        FlowEnd { label: label.into(), ip: None }
    }

    /// An address.
    pub(crate) fn address(ip: IpAddr) -> Self {
        FlowEnd { label: ip.to_string(), ip: Some(ip) }
    }
}

/// One drawn lane: its two ends, its value in words with the unit, its weight, and what is known
/// of how recent it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FlowRow {
    /// The device or sensor.
    pub left: FlowEnd,
    /// The destination.
    pub right: FlowEnd,
    /// The value with its unit ("1200 known bytes"), or what is known instead.
    pub value: String,
    /// How heavy the lane is drawn.
    pub weight: FlowWeight,
    /// A verified flag with matching scope, endpoints and time. No source sets it today.
    pub alert: bool,
    /// Seconds the reading stays recent, when it may move for that long; `None` draws it still.
    pub fresh_for: Option<u64>,
    /// Stale, unknown or unsuitable: dashed, in words, never moving.
    pub stale: bool,
    /// When it was reported, or why it cannot be said, in words.
    pub note: Option<String>,
}

/// What a flow map is drawn from.
#[derive(Clone, Debug)]
pub(crate) struct FlowMap<'a> {
    /// Which reading.
    pub source: FlowSource,
    /// What is drawn, in words ("top 6 of 14 matching tuples by known bytes").
    pub caption: String,
    /// Who measured, when, and what is not covered.
    pub coverage: String,
    /// The junction's words: "Observed flows" unless an actual gateway is established.
    pub hub: &'static str,
    /// What a lane's width means ("relative known bytes"); `None` when lanes are not compared.
    pub legend: Option<&'static str>,
    /// The rows, at most [`MAX_FLOW_ROWS`]; more are not drawn.
    pub rows: Vec<FlowRow>,
    /// A line under the key (how many are not drawn).
    pub summary: Option<String>,
    /// The filter a linked address keeps, on a console that serves Connections.
    pub link_base: Option<&'a TrafficFilter>,
    /// Wave 32: every lane ends at this one destination (the sensors' check-ins all go to the
    /// manager), drawn once as a plate the lanes converge on instead of once a row.
    pub sink: Option<&'static str>,
    /// Wave 32: the text key sits in a "Text breakdown" fold. A daily report's map keeps it
    /// open, so nothing above the report's own limits is ever folded away.
    pub fold_key: bool,
}

/// The Connections page filtered by `ip`, every other validated field kept, IPv6 colons
/// percent-encoded; never live, so a click on a node returns to the manual page.
pub(crate) fn ip_link(base: &TrafficFilter, ip: IpAddr) -> String {
    let mut fields = vec![format!("ip={}", crate::display::percent_encode(&ip.to_string()))];
    if let Some(p) = base.protocol {
        fields.push(format!("protocol={p}"));
    }
    if let Some(p) = base.port {
        fields.push(format!("port={p}"));
    }
    if let Some(i) = base.interface {
        fields.push(format!("interface={i}"));
    }
    format!("/traffic?{}", fields.join("&"))
}

/// The first slot of `n` rows centred in the six.
fn first_slot(n: usize) -> usize {
    (MAX_FLOW_ROWS - n.min(MAX_FLOW_ROWS)) / 2
}

/// The two wires of a slot: device to junction, junction to destination.
fn wires(slot: usize) -> (String, String) {
    let y = 28 + 56 * slot;
    let h = 148 + 8 * slot;
    (format!("M2 {y} C110 {y} 112 {h} 200 {h}"), format!("M200 {h} C288 {h} 290 {y} 398 {y}"))
}

/// Wave 32: a slot's wire on from the junction to the one shared destination, at the middle.
fn sink_wire(slot: usize) -> String {
    let h = 148 + 8 * slot;
    format!("M200 {h} C288 {h} 290 168 398 168")
}

/// The junction's medallion: the console's shield, white on obsidian (Wave 32). Decoration.
fn hub_shield() -> Markup {
    html! {
        svg.flow-shield viewBox="0 0 32 36" focusable="false" {
            path.shield-out d="M16 1 31 6v11q0 11-15 18Q1 28 1 17V6Z" {}
            path.shield-in d="m7 10 9-3 9 3v4l-9-3-5 1.7 14 4.8v4.8L16 28l-9-5v-5l9 5 5-3-14-4.8Z" {}
        }
    }
}

/// A lane's classes: weight, then alert, stale or the time it may move for.
fn lane_class(source: FlowSource, row: &FlowRow) -> (String, Option<u64>) {
    let mut class = format!("flow-lane {}", row.weight.class());
    if row.alert && !row.stale {
        class.push_str(" flow-alert");
    }
    let moving = (source.may_move() && !row.stale && row.weight != FlowWeight::Neutral)
        .then_some(row.fresh_for)
        .flatten()
        .filter(|left| super::charts::fresh_class(Some(*left)).is_some());
    if row.stale {
        class.push_str(" flow-stale");
    } else if let Some(c) = moving.and_then(|left| super::charts::fresh_class(Some(left))) {
        class.push_str(" flow-fresh ");
        class.push_str(c);
    }
    (class, moving)
}

fn end_words(end: &FlowEnd, base: Option<&TrafficFilter>) -> Markup {
    html! {
        @match (end.ip, base) {
            (Some(ip), Some(base)) => a href=(ip_link(base, ip)) { (end.label) },
            _ => (end.label),
        }
    }
}

/// The flow map: its source, caption and coverage first, then the drawing (decoration, hidden
/// from a screen reader), then the numbered key with every row in words and links. With no rows
/// the words say there is nothing to draw; nothing is made up to fill it.
pub(crate) fn flow_map(m: &FlowMap<'_>) -> Markup {
    let rows: Vec<&FlowRow> = m.rows.iter().take(MAX_FLOW_ROWS).collect();
    let first = first_slot(rows.len());
    let lanes: Vec<(usize, &FlowRow, String, Option<u64>)> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let (class, moving) = lane_class(m.source, r);
            (first + i, *r, class, moving)
        })
        .collect();
    // The junction moves no longer than the shortest-lived lane that moves.
    let hub_left = lanes.iter().filter_map(|(_, _, _, moving)| *moving).min();
    let hub_class = match hub_left.and_then(|left| super::charts::fresh_class(Some(left))) {
        Some(c) => format!("flow-map flow-fresh {c}"),
        None => "flow-map".to_owned(),
    };
    // Every row in words: the drawing's text equivalent.
    let key = html! {
        ol.flow-key {
            @for (_, row, _, moving) in &lanes {
                li {
                    (end_words(&row.left, m.link_base)) " \u{2192} " (m.hub) " \u{2192} " (end_words(&row.right, m.link_base))
                    span.flow-value { " \u{b7} " (row.value) }
                    @if let Some(note) = &row.note { span.flow-note { " \u{b7} " (note) } }
                    @if row.stale { span.flow-note { " \u{b7} stale or unsuitable, drawn dashed" } }
                    @else if let Some(left) = moving { span.flow-note { " \u{b7} recent, may move for up to " (left) " s" } }
                }
            }
        }
    };
    let short = |label: &str| label.chars().count() <= MAP_LABEL_CHARS;
    html! {
        figure class={ "flow-figure flow-" (match m.source { FlowSource::DailyReport => "daily", FlowSource::SensorTelemetry => "sensors", FlowSource::RecordedTuples => "tuples" }) } {
            figcaption {
                span.flow-source { (m.source.label()) " \u{b7} " (m.caption) }
                span.flow-coverage { (m.coverage) }
                @if let Some(legend) = m.legend { span.flow-legend { "Line width: " (legend) "." } }
            }
            @if rows.is_empty() {
                p.small { "Nothing to draw: the reading lists no rows." }
            } @else {
                div class={ (hub_class) @if m.sink.is_some() { " flow-to-sink" } } aria-hidden="true" {
                    div.flow-devices {
                        @for (slot, row, class, _) in &lanes {
                            // Wave 32 pass 2: the beacon is lit only for telemetry that is positively
                            // fresh: a source that may move, a row not stale, time left to move.
                            @let fresh = m.source.may_move() && !row.stale && super::charts::fresh_class(row.fresh_for).is_some();
                            span class={ "flow-node flow-slot-" (slot) @if class.contains("flow-stale") { " is-stale" } @if fresh { " is-fresh" } } {
                                span.flow-tile { (super::charts::icon(super::charts::Icon::Device)) }
                                span.flow-n { (slot - first + 1) }
                                @if short(&row.left.label) {
                                    span.flow-text {
                                        span.flow-label { (row.left.label) }
                                        span.flow-sub { span.flow-beacon {} (row.note.as_deref().unwrap_or(&row.value)) }
                                    }
                                }
                            }
                        }
                    }
                    div.flow-hub {
                        svg.flow-wires viewBox="0 0 400 336" preserveAspectRatio="none" focusable="false" {
                            @for (slot, _, class, _) in &lanes {
                                @let (out, back) = wires(*slot);
                                @let back = if m.sink.is_some() { sink_wire(*slot) } else { back };
                                g class=(class) {
                                    path.flow-bed pathLength="100" d=(out) {}
                                    path.flow-packet pathLength="100" d=(out) {}
                                    path.flow-packet.flow-second pathLength="100" d=(out) {}
                                    path.flow-bed pathLength="100" d=(back) {}
                                    path.flow-packet pathLength="100" d=(back) {}
                                    path.flow-packet.flow-second pathLength="100" d=(back) {}
                                }
                            }
                        }
                        span.flow-core { (hub_shield()) }
                        span.flow-hub-label { (m.hub) }
                    }
                    div.flow-destinations {
                        @match m.sink {
                            Some(sink) => span.flow-sink {
                                span.flow-tile { (super::charts::icon(super::charts::Icon::Shield)) }
                                span.flow-label { (sink) }
                                span.flow-sub { (lanes.len()) " drawn" }
                            },
                            None => {
                                @for (slot, row, _, _) in &lanes {
                                    span class={ "flow-node flow-slot-" (slot) } {
                                        span.flow-tile { (super::charts::icon(super::charts::Icon::Traffic)) }
                                        span.flow-n { (slot - first + 1) }
                                        @if short(&row.right.label) { span.flow-text { span.flow-label { (row.right.label) } } }
                                    }
                                }
                            },
                        }
                    }
                }
                // Wave 32: every row in words, under the drawing, in a fold that opens without
                // script (open in a daily report); the source, caption and coverage stay open.
                @if m.fold_key {
                    details.flow-details {
                        summary { "Text breakdown \u{b7} " (lanes.len()) " " (if lanes.len() == 1 { "row" } else { "rows" }) " shown" }
                        (key)
                    }
                } @else {
                    (key)
                }
            }
            @if let Some(s) = &m.summary { p.small { (s) } }
        }
    }
}

// ------------------------------------------------------------------------------ Connections

/// How the Connections page was asked for: the manual page with its filter form, or the
/// read-only page that reloads every 15 seconds and has no form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrafficView {
    /// The filter form and an explicit "Live 15s" submit; no reload.
    Manual,
    /// Active filters as text, "Manual" first; reloads only when eligible.
    Timed,
}

/// The Connections page body and whether it may reload itself.
pub struct TrafficPage {
    /// The body.
    pub body: Markup,
    /// The timed view of a valid, recent snapshot: the frame may carry the 15-second refresh.
    pub may_reload: bool,
}

/// The snapshot's timestamp in words, and whether it is recent.
fn time_status(snapshot: &TrafficSnapshot, now: f64) -> (&'static str, bool) {
    let observed = snapshot.observed_ns as f64 / 1_000_000_000.0;
    if snapshot.records_seen == 0 {
        ("No records", false)
    } else if !now.is_finite() || observed > now + 5.0 {
        ("Clock uncertain", false)
    } else if now - observed > 300.0 {
        ("Historical / stale", false)
    } else {
        ("Recent reported timestamp; liveness unverified", true)
    }
}

/// The manual page (the original signature, for callers that do not ask for a view).
pub fn render(reading: &Reading<TrafficSnapshot>, filter: &TrafficFilter, now: f64) -> Markup {
    page(reading, filter, now, TrafficView::Manual).body
}

fn filter_words(filter: &TrafficFilter) -> String {
    let mut parts = Vec::new();
    if let Some(ip) = filter.ip {
        parts.push(format!("IP address {ip}"));
    }
    if let Some(p) = filter.protocol {
        parts.push(format!("protocol {}", protocol_name(p)));
    }
    if let Some(p) = filter.port {
        parts.push(format!("port {p}"));
    }
    if let Some(i) = filter.interface {
        parts.push(format!("interface index {i}"));
    }
    if parts.is_empty() { "none".to_owned() } else { parts.join(", ") }
}

/// The Connections page, manual or timed, with the built-in IP tables only.
pub fn page(reading: &Reading<TrafficSnapshot>, filter: &TrafficFilter, now: f64, view: TrafficView) -> TrafficPage {
    page_with_intel(reading, filter, now, view, &spud_proto::ip_intel::IpIntelResolver::builtin_only())
}

/// [`page`], with the console's offline IP intelligence: each address of the table is tagged
/// with its scope, RIR region and, with local databases, place and AS; each port's risk is shown
/// beside its hint. Nothing is looked up over the network.
pub fn page_with_intel(
    reading: &Reading<TrafficSnapshot>,
    filter: &TrafficFilter,
    now: f64,
    view: TrafficView,
    intel: &spud_proto::ip_intel::IpIntelResolver,
) -> TrafficPage {
    // Wave 31 pass 3: an address goes through `ip_link`, so an IPv6 filter's colons are
    // percent-encoded and the link stays a `back` target that keeps the filter.
    let manual_href = match filter.ip {
        Some(ip) => ip_link(filter, ip),
        None => match filter.query() {
            q if q.is_empty() => "/traffic".to_owned(),
            q => format!("/traffic?{q}"),
        },
    };
    let recent = match reading {
        Reading::Available(s) if s.validate() => time_status(s, now).1,
        _ => false,
    };
    let may_reload = view == TrafficView::Timed && recent;
    let body = html! {
        @if view == TrafficView::Timed {
            // The read-only view: Manual first, the filters as words, nothing to type into.
            p.live-bar role="status" {
                a.live-manual href=(manual_href) { "Manual" }
                span.live-now aria-current="true" { "Live 15s" }
                span.live-note {
                    @if may_reload { " \u{b7} Reloads every 15 seconds. A reload shows the snapshot again; it is not a feed." }
                    @else { " \u{b7} Not reloading: no recent valid snapshot to show again." }
                }
            }
            p.small { "Filters in force: " (filter_words(filter)) ". " a href=(manual_href) { "Edit filters" } }
        }
        p { "Recorded flow metadata. This view does not verify exporter identity, collection completeness or endpoint health." }
        p { "Port labels are hints, not proof of an application or an attack. No payloads or live DNS lookups are collected; IP scope and region labels are resolved strictly offline." }
        @if view == TrafficView::Manual {
            form method="get" action="/traffic" class="traffic-filters" {
                label { "IP address" input name="ip" value=(filter.ip.map(|v| v.to_string()).unwrap_or_default()) placeholder="192.0.2.1"; }
                label { "Protocol" input name="protocol" value=(filter.protocol.map(|v| v.to_string()).unwrap_or_default()) placeholder="TCP, UDP or number"; }
                label { "Port" input name="port" value=(filter.port.map(|v| v.to_string()).unwrap_or_default()) inputmode="numeric"; }
                label { "Interface index" input name="interface" value=(filter.interface.map(|v| v.to_string()).unwrap_or_default()) inputmode="numeric"; }
                button type="submit" { "Filter" }
                a href="/traffic" { "Clear" }
                // Wave 32 pass 2: "Manual | Live 15s" as on Traffic and the timed view, the one in
                // force marked. It closes the form, so "Filter" stays the first submit and Enter
                // in a field filters; "Live 15s" submits the same fields with `live=1`.
                div.live-bar {
                    span.live-now aria-current="true" { "Manual" }
                    button.live-start type="submit" name="live" value="1" { "Live 15s" }
                    span.live-note { " \u{b7} This page does not reload by itself." }
                }
            }
        }
        @match reading {
            Reading::Unavailable(why) => { p.notice.tone-unknown { (crate::views::mark(crate::logic::Tone::Unknown)) "Traffic unavailable. " (why.plain()) } }
            Reading::Available(snapshot) => {
                @if !snapshot.validate() { p.notice.tone-unknown { (crate::views::mark(crate::logic::Tone::Unknown)) "Traffic unavailable: invalid summary." } }
                @else { (available(snapshot, filter, now, intel)) }
            }
        }
    };
    TrafficPage { body, may_reload }
}

/// Seconds a tuple stays recent enough to move, when it may: a valid snapshot with records and
/// nothing omitted, a receipt time that is not in the future and at most 300 seconds old, known
/// positive bytes with no missing counter and no saturation. The smaller of the tuple's and the
/// snapshot's remaining time.
fn tuple_fresh_for(snapshot: &TrafficSnapshot, row: &TrafficRow, now: f64) -> Option<u64> {
    if snapshot.records_seen == 0 || snapshot.omitted_records != 0 || !now.is_finite() {
        return None;
    }
    if !row.bytes.is_some_and(|b| b > 0) || row.missing_byte_records != 0 || row.missing_packet_records != 0 || row.counter_saturated {
        return None;
    }
    let left = |ns: u64| {
        let age = now - ns as f64 / 1_000_000_000.0;
        (age.is_finite() && (0.0..=300.0).contains(&age)).then(|| (300.0 - age).floor() as u64)
    };
    Some(left(row.last_ns)?.min(left(snapshot.observed_ns)?))
}

/// The top rows of the Connections map, in the page's order, with their weights: compared only
/// when every drawn row has known, complete, unsaturated bytes.
fn tuple_rows(snapshot: &TrafficSnapshot, rows: &[&TrafficRow], now: f64) -> Vec<FlowRow> {
    let drawn = rows.get(..MAX_FLOW_ROWS).unwrap_or(rows);
    let comparable = drawn.iter().all(|r| r.bytes.is_some() && r.missing_byte_records == 0 && !r.counter_saturated);
    let max = comparable.then(|| drawn.iter().filter_map(|r| r.bytes).max()).flatten();
    drawn
        .iter()
        .map(|r| {
            let weight = FlowWeight::of(r.bytes.filter(|_| comparable), max);
            let fresh_for = tuple_fresh_for(snapshot, r, now);
            let reported = crate::logic::format_time(Some(r.last_ns as f64 / 1_000_000_000.0));
            FlowRow {
                left: FlowEnd::address(r.key.src),
                right: FlowEnd::address(r.key.dst),
                value: format!("{} known bytes \u{b7} {} port {}", count(r.bytes), protocol_name(r.key.protocol), r.key.dst_port),
                weight,
                alert: false,
                fresh_for,
                stale: fresh_for.is_none() && now.is_finite() && now - r.last_ns as f64 / 1_000_000_000.0 > 300.0,
                note: Some(format!("reported at {reported}")),
            }
        })
        .collect()
}

fn available(snapshot: &TrafficSnapshot, filter: &TrafficFilter, now: f64, intel: &spud_proto::ip_intel::IpIntelResolver) -> Markup {
    let mut rows: Vec<&TrafficRow> = snapshot.rows.iter().filter(|r| filter.matches(r)).collect();
    rows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.key.cmp(&b.key)));
    let known_bytes: u128 = rows.iter().filter_map(|r| r.bytes).map(u128::from).sum();
    let known_packets: u128 = rows.iter().filter_map(|r| r.packets).map(u128::from).sum();
    let incomplete = snapshot.omitted_records != 0
        || rows.iter().any(|r| r.missing_byte_records != 0 || r.missing_packet_records != 0 || r.counter_saturated);
    let (time_status, _) = time_status(snapshot, now);
    let query = filter.query();
    let maximum = rows.iter().take(10).filter_map(|r| r.bytes).max().unwrap_or(0);
    let lanes = tuple_rows(snapshot, &rows, now);
    let compared = lanes.iter().any(|l| l.weight != FlowWeight::Neutral);
    let map = FlowMap {
        source: FlowSource::RecordedTuples,
        caption: format!("the top {} of {} matching tuples by known bytes", lanes.len(), rows.len()),
        coverage: format!("{time_status}. Retained cumulative tuples from a supplied snapshot; a moving lane is one of the recent reported tuples, never a packet count or proof a connection is open."),
        hub: "Observed flows",
        legend: compared.then_some("relative known bytes"),
        rows: lanes,
        summary: (rows.len() > MAX_FLOW_ROWS).then(|| format!("{} more matching tuples are in the table below.", rows.len() - MAX_FLOW_ROWS)),
        link_base: Some(filter),
        sink: None,
        fold_key: true,
    };
    html! {
        p class="notice" { (time_status) ". Retained " (snapshot.rows.len()) " scoped tuples from " (snapshot.records_seen) " supplied records; " (snapshot.omitted_records) " records omitted at capacity." }
        p { "Displayed known bytes: " (known_bytes) "; known packets: " (known_packets) ". "
            @if incomplete { strong { "Incomplete: known totals are lower bounds." } }
            @else { "Totals cover retained supplied counters only; network-wide coverage is unknown." }
            " Counters are not scaled for sampling. Interface 0 and port 0 may mean unavailable."
        }
        p { "Reported receipt window (Unix ns): " (snapshot.started_ns) "–" (snapshot.observed_ns) "." }
        (flow_map(&map))
        p { a href=(format!("/traffic.json?{query}")) { "Export JSON with scope and limits" } " · " a href=(format!("/traffic.csv?{query}")) { "Export displayed rows as CSV" } }
        h2 { "Largest retained conversations" }
        p { "Relative known byte counts, top 10 matching tuples. Different observation scopes can overlap; do not add them as unique network traffic." }
        div class="traffic-chart" {
            @for row in rows.iter().take(10) {
                @let width = if maximum == 0 { 0 } else { ((u128::from(row.bytes.unwrap_or(0)) * 300) / u128::from(maximum)) as u32 };
                div { span { (row.key.src) " → " (row.key.dst) " · " (protocol_name(row.key.protocol)) " · " (count(row.bytes)) " known bytes" }
                    svg viewBox="0 0 300 12" role="img" aria-label="Relative known byte count" { rect width=(width) height="12" fill="currentColor" {} }
                }
            }
        }
        h2 { "Connections" }
        @if rows.is_empty() { p { "No retained tuples match these filters." } }
        table.stack {
            thead { tr { th { "Scope" } th { "Connection" } th { "Protocol / hint" } th { "Records" } th { "Known bytes / packets" } th { "Limits" } } }
            tbody { @for row in rows {
                tr {
                    td data-label="Scope" { "Listener " (row.key.listener) br; (row.key.exporter) br; "v" (row.key.version) " domain " (row.key.domain) br; "Interfaces " (row.key.in_if) " → " (row.key.out_if) }
                    td data-label="Connection" {
                        (std::net::SocketAddr::new(row.key.src, row.key.src_port)) " " (super::net_evidence::ip_tag_compact(&intel.resolve(row.key.src))) br;
                        "→ " (std::net::SocketAddr::new(row.key.dst, row.key.dst_port)) " " (super::net_evidence::ip_tag_compact(&intel.resolve(row.key.dst)))
                    }
                    td data-label="Protocol / hint" {
                        (protocol_name(row.key.protocol)) br; (service_hint(row))
                        @if let Some(p) = crate::traffic::port_intel(row).filter(|p| p.risk.is_sensitive()) { " " (super::net_evidence::risk_tag(&p)) }
                    }
                    td data-label="Records" { (row.records) }
                    td data-label="Known bytes / packets" { (count(row.bytes)) " / " (count(row.packets)) }
                    td data-label="Limits" { "Missing byte/packet records: " (row.missing_byte_records) "/" (row.missing_packet_records)
                        @if row.counter_saturated { br; strong { "Counter saturated" } }
                    }
                }
            } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(label: &str, weight: FlowWeight, fresh_for: Option<u64>, stale: bool) -> FlowRow {
        FlowRow { left: FlowEnd::words(label), right: FlowEnd::words("manager"), value: "1 check-in".into(), weight, alert: false, fresh_for, stale, note: None }
    }

    fn map(source: FlowSource, rows: Vec<FlowRow>) -> String {
        flow_map(&FlowMap { source, caption: "c".into(), coverage: "v".into(), hub: "Observed flows", legend: None, rows, summary: None, link_base: None, sink: None, fold_key: true }).into_string()
    }

    /// The weight is a share of the largest by cross multiplication; zero, unknown, over the
    /// maximum or no maximum is never weighted.
    #[test]
    fn a_lane_s_weight_is_its_share_of_the_largest() {
        for (v, m, w) in [
            (Some(100), Some(100), FlowWeight::Heavy), (Some(60), Some(100), FlowWeight::Heavy), (Some(59), Some(100), FlowWeight::Strong),
            (Some(25), Some(100), FlowWeight::Strong), (Some(24), Some(100), FlowWeight::Medium), (Some(10), Some(100), FlowWeight::Medium),
            (Some(9), Some(100), FlowWeight::Light), (Some(1), Some(u64::MAX), FlowWeight::Light), (Some(u64::MAX), Some(u64::MAX), FlowWeight::Heavy),
            (Some(0), Some(100), FlowWeight::Neutral), (None, Some(100), FlowWeight::Neutral), (Some(5), None, FlowWeight::Neutral),
            (Some(5), Some(0), FlowWeight::Neutral), (Some(101), Some(100), FlowWeight::Neutral),
        ] {
            assert_eq!(FlowWeight::of(v, m), w, "{v:?} of {m:?}");
        }
    }

    /// Six slots of fixed geometry; a short set is centred; only real rows are drawn, each with
    /// a bed and two packet paths each way, and a daily report never moves.
    #[test]
    fn the_map_draws_only_its_rows_in_fixed_geometry() {
        let html = map(FlowSource::SensorTelemetry, vec![row("a", FlowWeight::Heavy, Some(60), false), row("b", FlowWeight::Heavy, None, false)]);
        assert!(html.contains("viewBox=\"0 0 400 336\" preserveAspectRatio=\"none\""), "{html}");
        // Two rows: slots 2 and 3.
        assert!(html.contains("d=\"M2 140 C110 140 112 164 200 164\"") && html.contains("d=\"M200 172 C288 172 290 196 398 196\""), "{html}");
        assert_eq!(html.matches("<g class=\"flow-lane").count(), 2);
        assert_eq!(html.matches("class=\"flow-bed\"").count(), 4);
        assert_eq!(html.matches("class=\"flow-packet flow-second\"").count(), 4);
        assert!(html.contains("<g class=\"flow-lane flow-t4 flow-fresh sg-fresh-60\">") && html.contains("<g class=\"flow-lane flow-t4\">"), "{html}");
        assert!(html.contains("<div class=\"flow-map flow-fresh sg-fresh-60\" aria-hidden=\"true\">"), "{html}");
        let daily = map(FlowSource::DailyReport, vec![row("a", FlowWeight::Heavy, Some(300), false)]);
        assert!(!daily.contains("flow-fresh") && !daily.contains("sg-fresh"), "{daily}");
        let stale = map(FlowSource::RecordedTuples, vec![row("a", FlowWeight::Light, Some(300), true)]);
        assert!(stale.contains("flow-t1 flow-stale") && !stale.contains("sg-fresh"), "{stale}");
        let neutral = map(FlowSource::RecordedTuples, vec![row("a", FlowWeight::Neutral, Some(300), false)]);
        assert!(!neutral.contains("sg-fresh"), "an uncompared lane never moves: {neutral}");
        assert!(map(FlowSource::RecordedTuples, Vec::new()).contains("Nothing to draw"));
        let seven = map(FlowSource::SensorTelemetry, (0..7).map(|i| row(&i.to_string(), FlowWeight::Light, None, false)).collect());
        assert_eq!(seven.matches("<g class=\"flow-lane").count(), 6);
        assert!(seven.contains("d=\"M2 308 C110 308 112 188 200 188\""), "{seven}");
    }

    /// A tuple moves only while recent and complete; an omission anywhere in the snapshot, a
    /// missing counter, or a receipt time ahead of the clock or past 300 s stops it.
    #[test]
    fn a_tuple_moves_only_while_recent_and_complete() {
        use spud_proto::traffic::{SCHEMA, TrafficKey};
        let row = TrafficRow {
            key: TrafficKey { listener: 1, exporter: "192.0.2.10:2055".parse().unwrap(), version: 10, domain: 1, src: "192.0.2.1".parse().unwrap(),
                dst: "198.51.100.2".parse().unwrap(), src_port: 1, dst_port: 443, protocol: 6, in_if: 0, out_if: 0 },
            records: 1, bytes: Some(10), packets: Some(1), missing_byte_records: 0, missing_packet_records: 0, counter_saturated: false,
            first_ns: 1_000_000_000_000, last_ns: 1_000_000_000_000,
        };
        let snap = TrafficSnapshot { schema: SCHEMA.into(), started_ns: row.first_ns, observed_ns: row.last_ns, records_seen: 1, omitted_records: 0, rows: vec![row.clone()] };
        assert_eq!(tuple_fresh_for(&snap, &row, 1_000.0), Some(300));
        assert_eq!(tuple_fresh_for(&snap, &row, 1_250.5), Some(49));
        assert_eq!(tuple_fresh_for(&snap, &row, 1_301.0), None, "past 300 s");
        assert_eq!(tuple_fresh_for(&snap, &row, 999.0), None, "ahead of the clock");
        assert_eq!(tuple_fresh_for(&snap, &row, f64::NAN), None);
        let omitted = TrafficSnapshot { omitted_records: 1, ..snap.clone() };
        assert_eq!(tuple_fresh_for(&omitted, &row, 1_000.0), None);
        for broken in [TrafficRow { missing_packet_records: 1, ..row.clone() }, TrafficRow { bytes: Some(0), ..row.clone() }, TrafficRow { counter_saturated: true, ..row.clone() }] {
            assert_eq!(tuple_fresh_for(&snap, &broken, 1_000.0), None, "{broken:?}");
        }
    }

    /// Labels are escaped; a long one is drawn as its number and kept whole in the key; an
    /// address links to Connections with the other filters kept and IPv6 colons encoded.
    #[test]
    fn labels_are_escaped_and_addresses_link_back_to_the_manual_page() {
        let html = map(FlowSource::SensorTelemetry, vec![row("<b>x</b>", FlowWeight::Light, None, false), row(&"n".repeat(40), FlowWeight::Light, None, false)]);
        assert!(html.contains("&lt;b&gt;x&lt;/b&gt;") && !html.contains("<b>x"), "{html}");
        assert_eq!(html.matches(&"n".repeat(40)).count(), 1, "{html}");
        let base = TrafficFilter { ip: Some("192.0.2.9".parse().unwrap()), protocol: Some(6), port: Some(443), interface: None };
        assert_eq!(ip_link(&base, "2001:db8::1".parse().unwrap()), "/traffic?ip=2001%3Adb8%3A%3A1&protocol=6&port=443");
        assert_eq!(TrafficFilter::parse(ip_link(&base, "2001:db8::1".parse().unwrap()).trim_start_matches("/traffic?")).unwrap().ip, Some("2001:db8::1".parse().unwrap()));
    }

    /// Wave 32 pass 2 (Astra R1 P2): a device's beacon is lit (`is-fresh`) only for telemetry
    /// that is positively fresh. A daily report, a stale row, a row with no time left or less
    /// than 15 s left never lights it; a fresh sensor or tuple row does.
    #[test]
    fn a_beacon_is_lit_only_for_positively_fresh_telemetry() {
        let lit = |source, r: FlowRow| map(source, vec![r]).contains(" is-fresh\"");
        for source in [FlowSource::SensorTelemetry, FlowSource::RecordedTuples] {
            assert!(lit(source, row("a", FlowWeight::Heavy, Some(60), false)), "{source:?}: fresh");
            assert!(lit(source, row("a", FlowWeight::Light, Some(15), false)), "{source:?}: 15 s left");
            assert!(!lit(source, row("a", FlowWeight::Heavy, Some(300), true)), "{source:?}: stale");
            assert!(!lit(source, row("a", FlowWeight::Heavy, None, false)), "{source:?}: no time left");
            assert!(!lit(source, row("a", FlowWeight::Heavy, Some(14), false)), "{source:?}: under 15 s");
        }
        for fresh_for in [Some(300), Some(15), None] {
            assert!(!lit(FlowSource::DailyReport, row("a", FlowWeight::Heavy, fresh_for, false)), "daily {fresh_for:?}");
        }
        let stale = map(FlowSource::SensorTelemetry, vec![row("a", FlowWeight::Heavy, Some(60), true)]);
        assert!(stale.contains("flow-node flow-slot-2 is-stale\"") && !stale.contains("is-fresh"), "{stale}");
        let fresh = map(FlowSource::SensorTelemetry, vec![row("a", FlowWeight::Heavy, Some(60), false)]);
        assert!(fresh.contains("<span class=\"flow-node flow-slot-2 is-fresh\">"), "{fresh}");
    }
}
