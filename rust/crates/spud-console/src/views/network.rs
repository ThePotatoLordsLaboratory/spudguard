//! Server-rendered daily network review.
use std::net::IpAddr;

use maud::{Markup, html};

use crate::{
    logic::{Tone, format_time},
    network::{
        Card, Counts, Deviation, DoorTable, GeoSource, GeoTraffic, LateralSweep, LateralSweeps, Report, Summary,
        SweepDeviceKind, SweepPattern, SweepSeverity, Traffic, management_port,
    },
    sources::Reading,
};

use super::{fold, kv_text, notice, safe_text};

const UNKNOWN: &str = "Unknown";
/// Rows of one list shown on the page. The writer may list more (up to 1,000 with `--top`); the
/// rest stay in the file and the page says how many. With these, a document with every list at
/// the writer's caps renders within `MAX_HTML_BYTES` (see the saturated-document test).
pub(crate) const MAX_ROWS_SHOWN: usize = 100;
/// Device cards shown (each is a page section of its own).
pub(crate) const MAX_CARDS_SHOWN: usize = 50;

fn first<T>(list: &[T], max: usize) -> &[T] {
    list.get(..max).unwrap_or(list)
}

fn more(total: usize, max: usize) -> Markup {
    html! {
        @if total > max {
            p.notice.tone-warn { (total - max) " more rows are in the summary file. This page shows the first " (max) "." }
        }
    }
}

pub(crate) fn render(reading: &Reading<Report>) -> Markup {
    match reading {
        Reading::Unavailable(why) => notice(Tone::Unknown, "Network summary unavailable.", why.plain()),
        Reading::Available(report) => match &report.summary {
            Reading::Available(summary) => available(report, summary),
            Reading::Unavailable(why) => html! {
                p { (report.day) " UTC" }
                (older_report_notice(report))
                (notice(Tone::Unknown, "Network summary unavailable.", why.plain()))
                (day_links(report))
            },
        },
    }
}

fn word(value: &str) -> String {
    safe_text(value, super::DEFAULT_TEXT_CHARS)
}

fn text(value: Option<&str>) -> String {
    value.map_or_else(|| UNKNOWN.into(), word)
}

fn count(value: Option<u64>, at_least: bool) -> String {
    match value {
        Some(n) if at_least => format!("At least {n}"),
        Some(n) => n.to_string(),
        None => UNKNOWN.into(),
    }
}

fn display(value: Option<impl std::fmt::Display>) -> String {
    value.map_or_else(|| UNKNOWN.into(), |v| v.to_string())
}

fn yes(value: bool) -> String {
    if value { "Yes" } else { "No" }.into()
}

fn when(epoch: Option<u64>) -> String {
    epoch.map_or_else(|| UNKNOWN.into(), |n| event_time(n as f64))
}

fn event_time(epoch: f64) -> String {
    if !(0.0..253_402_300_800.0).contains(&epoch) {
        return UNKNOWN.into();
    }
    let utc = format_time(Some(epoch));
    if epoch.fract() == 0.0 { utc } else { format!("{utc} ({epoch} Unix seconds)") }
}

fn protocol(number: u8, name: Option<&str>) -> String {
    format!("{} ({number})", text(name))
}

fn counts(values: Option<&Counts>, at_least: bool) -> Markup {
    match values {
        None => html! { p { (UNKNOWN) } },
        Some(v) if v.is_empty() => html! { p { "None recorded." } },
        Some(v) => html! { ul { @for (key, n) in v { li { (word(key)) " · " (count(Some(*n), at_least)) } } } },
    }
}

fn traffic(t: Option<&Traffic>) -> Markup {
    let Some(t) = t else { return html! { p { (UNKNOWN) } } };
    let exact = |value| count(value, t.saturated);
    let mut rows = vec![("Flow records", exact(Some(t.flows)))];
    if let Some(bytes) = t.bytes_sampling_unknown {
        rows.push(("Bytes with unknown sampling", exact(Some(bytes))));
    }
    if t.bytes_sampling_unknown.is_none()
        || t.bytes_no_sampling_stated.is_some()
        || t.bytes_sampled.is_some()
        || t.bytes_sampling_mixed.is_some()
    {
        rows.extend([
            ("Bytes with no sampling stated", exact(t.bytes_no_sampling_stated)),
            ("Sampled bytes", exact(t.bytes_sampled)),
            ("Bytes with mixed sampling", exact(t.bytes_sampling_mixed)),
        ]);
    }
    rows.push(("Flow records without byte counts", exact(Some(t.flows_without_bytes))));
    kv_text(rows)
}

fn coverage_disagreement(s: &Summary) -> Option<&'static str> {
    let c = &s.coverage;
    let checked = c.slots_complete.checked_add(c.slots_partial);
    if c.slot_secs == 0
        || c.slots_expected.checked_mul(c.slot_secs) != s.period.to_unix.checked_sub(s.period.from_unix)
        || checked.and_then(|n| n.checked_add(c.slots_missing)) != Some(c.slots_expected)
        || c.inside_to_inside.slots_checked.is_some_and(|n| Some(n) != checked)
    {
        return Some("The slot totals disagree.");
    }
    let mut previous_end = s.period.from_unix;
    let mut ranged_slots = 0u64;
    for r in &c.missing_ranges {
        if r.from_unix < previous_end
            || r.to_unix <= r.from_unix
            || r.to_unix > s.period.to_unix
            || r.slots == 0
            || !(r.from_unix - s.period.from_unix).is_multiple_of(c.slot_secs)
            || r.to_unix.checked_sub(r.from_unix) != r.slots.checked_mul(c.slot_secs)
        {
            return Some("A missing time range does not match this day.");
        }
        previous_end = r.to_unix;
        ranged_slots = ranged_slots.saturating_add(r.slots);
    }
    let ranges_capped = has_cap(s, "coverage.missing_ranges") || has_cap(s, "coverage.no_verified_coverage_ranges");
    let ranges_agree = if ranges_capped { ranged_slots < c.slots_missing } else { ranged_slots == c.slots_missing };
    if !ranges_agree {
        return Some("The missing time ranges disagree with the slot totals.");
    }
    if c.slots_with_restart_segments.is_some_and(|n| n > c.slots_partial)
        || c.slots_without_trailer.is_some_and(|n| n > c.slots_missing)
        || c.slots_with_blocks_not_counted.is_some_and(|n| n > c.slots_partial.saturating_add(c.slots_missing))
        || c.partial_reasons.as_ref().is_some_and(|reasons| reasons.values().any(|&n| n > c.slots_partial))
    {
        return Some("Rejected or restarted slots disagree with the slot totals.");
    }
    None
}

fn coverage_line(s: &Summary) -> Markup {
    let c = &s.coverage;
    if let Some(reason) = coverage_disagreement(s) {
        return html! { p.notice.tone-warn { strong { "Coverage unknown." } " " (reason) } };
    }
    if c.slots_missing == 0 && c.slots_partial == 0 {
        return html! { p { "Every flow slot for this day was checked." } };
    }
    let slots = if c.slot_secs == 300 { "five-minute slots".into() } else { format!("{}-second slots", c.slot_secs) };
    html! {
        p { strong { "Coverage is incomplete." }
            @if c.slots_missing > 0 {
                " " (c.slots_missing) " of " (c.slots_expected) " " (slots) " missing. The page cannot say those were quiet."
            }
            @if c.slots_partial > 0 {
                " " (c.slots_partial) " of " (c.slots_expected) " " (slots) " had partial coverage."
            }
        }
    }
}

fn saturated(s: &Summary) -> bool {
    let c = &s.coverage;
    c.trailer_flows_saturated == Some(true)
        || c.flows_by_vantage_saturated == Some(true)
        || [Some(&c.folded), c.keyed.as_ref(), Some(&c.inside_to_inside.traffic), Some(&s.outside_to_outside)]
            .into_iter()
            .flatten()
            .chain(c.inside_to_inside.pairs_seen.iter().map(|p| &p.traffic))
            .chain(s.networks.iter().flat_map(|n| [&n.to_internet, &n.from_internet, &n.to_inside, &n.from_inside]))
            .chain(s.devices_top.iter().flat_map(|d| [&d.sent, &d.received]))
            .chain(s.upload_destinations_top.iter().map(|u| &u.traffic))
            .chain(s.protocols.iter().map(|p| &p.traffic))
            .chain(
                s.doors
                    .items
                    .iter()
                    .flat_map(|d| {
                        [
                            Some(&d.from_outside),
                            d.to_outside_listed_peers.as_ref(),
                            d.inside_to_listed_addresses_any_port.as_ref(),
                        ]
                    })
                    .flatten(),
            )
            .any(|t| t.saturated)
        || s.doors
            .items
            .iter()
            .filter_map(|d| d.door_table.as_ref())
            .chain(s.doors.table_inventory.iter().flat_map(|t| t.items.iter().map(|d| &d.door_table)))
            .any(|t| [t.bytes_from_outside, t.bytes_to_outside].contains(&Some(u64::MAX)))
        || s.geo_summary.as_ref().is_some_and(|g| {
            std::iter::once(&g.no_country)
                .chain(g.top_countries.iter().map(|c| &c.traffic))
                .chain(g.top_asns.iter().map(|a| &a.traffic))
                .any(|t| t.saturated)
        })
}

fn has_cap(s: &Summary, prefix: &str) -> bool {
    s.caps_hit.iter().any(|c| c.list.starts_with(prefix))
}

fn new_doors(s: &Summary) -> String {
    let confirmed = s.doors.items.iter().filter(|d| d.new_in_period == Some(true)).count() as u64;
    let incomplete = s.doors.items.len() as u64 != s.doors.found
        || s.doors.items.iter().any(|d| d.new_in_period.is_none())
        || has_cap(s, "doors.candidate_keys");
    let value = (!(incomplete && confirmed == 0)).then_some(confirmed);
    count(value, incomplete)
}

fn gateway_count(n: u128, incomplete: bool) -> String {
    match (n, incomplete) {
        (0, true) => UNKNOWN.into(),
        (_, true) => format!("At least {n}"),
        (_, false) => n.to_string(),
    }
}

fn gateway_totals(s: &Summary) -> (String, String) {
    let Some(g) = &s.gateway_events else { return (UNKNOWN.into(), UNKNOWN.into()) };
    let detections: u128 =
        g.by_category.iter().filter(|(k, _)| k == "ips_detection").map(|(_, n)| u128::from(*n)).sum();
    let blocks: u128 = g.blocks.iter().map(|b| u128::from(b.count)).sum();
    let lost_events = g.partial || g.lines_refused != 0 || g.without_time != 0;
    let partial_detections = lost_events || has_cap(s, "gateway_events.by_category");
    let partial_blocks = lost_events || g.block_groups != g.blocks.len() as u64 || has_cap(s, "gateway_events.blocks");
    (gateway_count(detections, partial_detections), gateway_count(blocks, partial_blocks))
}

/// From this share of the day's flows or bytes on, in tenths of a percent, the traffic the report
/// could not place is a warning at the top of the page: its other figures leave out too much.
const SEVERE_FOLDED_TENTHS: u128 = 250;

/// Traffic the sensor could not keep by address pair (`coverage.folded`), as the page says it.
struct Folded {
    words: String,
    severe: bool,
}

/// `part` of `whole` in tenths of a percent, rounded; `None` when there is nothing to share.
fn tenths(part: u128, whole: u128) -> Option<u128> {
    part.checked_mul(2_000)?.checked_add(whole)?.checked_div(whole.checked_mul(2)?)
}

/// A rounded share in words. Some is never said to be none, nor most of it all.
fn percent(part: u128, whole: u128) -> Option<String> {
    Some(match tenths(part, whole)? {
        0 if part > 0 => "less than 0.1%".into(),
        t if t >= 1_000 && part < whole => "more than 99.9%".into(),
        t if t.is_multiple_of(10) => format!("{}%", t / 10),
        t => format!("{}.{}%", t / 10, t % 10),
    })
}

/// Every byte a traffic figure holds, whatever its sampling; `None` when it states none.
fn all_bytes(t: &Traffic) -> Option<u128> {
    [t.bytes_no_sampling_stated, t.bytes_sampled, t.bytes_sampling_mixed, t.bytes_sampling_unknown]
        .into_iter()
        .flatten()
        .map(u128::from)
        .reduce(|a, b| a + b)
}

/// What share of the day's flows and bytes is in no figure by network or device, or `None` when
/// nothing was folded.
fn folded(s: &Summary) -> Option<Folded> {
    const NOT_ASSIGNED: &str = "could not be assigned to a network or device. The figures by network, device, door and protocol leave that traffic out.";
    let c = &s.coverage;
    let part = (u128::from(c.folded.flows), all_bytes(&c.folded));
    if part.0 == 0 && part.1.unwrap_or(0) == 0 {
        return None;
    }
    let Some(keyed) = &c.keyed else {
        let bytes = part.1.map_or_else(|| "an unknown number of".into(), |n| n.to_string());
        return Some(Folded {
            words: format!("{} flow records and {bytes} bytes {NOT_ASSIGNED} Their share of the day’s traffic is unknown.", part.0),
            severe: true,
        });
    };
    let flows = (part.0, part.0 + u128::from(keyed.flows));
    let bytes = part.1.zip(all_bytes(keyed)).map(|(folded, keyed)| (folded, folded + keyed));
    let mut shares = Vec::new();
    shares.extend(percent(flows.0, flows.1).map(|p| format!("{p} of flows")));
    match bytes {
        None => shares.push("an unknown share of bytes".into()),
        Some((part, whole)) => shares.extend(percent(part, whole).map(|p| format!("{p} of bytes"))),
    }
    let mut words = format!("{} {NOT_ASSIGNED}", shares.join(" and "));
    if let Some(first) = words.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    let saturated = c.folded.saturated || keyed.saturated;
    if saturated {
        words.push_str(" Some of these counts reached their limit, so the shares are not exact.");
    }
    let large = |(part, whole)| tenths(part, whole).is_some_and(|t| t >= SEVERE_FOLDED_TENTHS);
    // A share that is not known, or that can only be larger than it reads, is not called small.
    Some(Folded { words, severe: large(flows) || bytes.is_none_or(large) || c.folded.saturated })
}

fn older_report_notice(report: &Report) -> Markup {
    html! {
        @if report.older_than_yesterday {
            p { "Yesterday’s UTC report is missing. Showing the latest saved report day." }
        }
    }
}

fn available(report: &Report, s: &Summary) -> Markup {
    let (detections, blocks) = gateway_totals(s);
    html! {
        section aria-label="Daily network summary" {
            h2 { "Observed on " (report.day) " UTC" }
            (older_report_notice(report))
            @if let Some(f) = folded(s).filter(|f| f.severe) {
                (notice(Tone::Warn, "Much of this day’s traffic is missing from the figures below.", &f.words))
            }
            @if report_limited(s) {
                p.notice.tone-warn { strong { "A report limit was reached. Some details are missing." } }
            }
            @if s.gateway_events.as_ref().is_some_and(|g| g.lines_refused != 0 || g.without_time != 0) {
                p.notice.tone-warn { strong { "Some gateway events could not be read or placed in this day." } }
            }
            @if s.gateway_events.as_ref().is_some_and(|g| g.partial) {
                p.notice.tone-warn { strong { "The gateway snapshot ended early. Some events may be missing." } }
            }
            @if saturated(s) {
                p.notice.tone-warn { strong { "Some counts reached their limit. Those figures are lower bounds." } }
            }
            (coverage_line(s))
            (daily_drawings(report, s))
            (kv_text(vec![
                ("Devices seen", count(Some(s.devices_seen), has_cap(s, "devices (") || s.networks.iter().any(|n| n.devices_seen_at_least))),
                ("Doors reached from outside", count(Some(s.doors.found), has_cap(s, "doors.candidate_keys"))),
                ("New doors", new_doors(s)),
            ]))
            p { "Doors are based on observed flows. They do not prove a port is open. Newness depends on the files and door table available." }
            (kv_text(vec![
                ("Gateway detections", detections),
                ("Gateway blocks", blocks),
            ]))
            @if s.gateway_events.is_some() {
                p { "Gateway counts come from the events read. Full-day gateway event coverage is unknown." }
            }
            @if let Some(found) = &s.device_deviations {
                (kv_text(vec![
                    ("Device deviations", count(Some(found.len() as u64), s.device_profiles.as_ref().is_some_and(|p| p.deviations_omitted > 0))),
                    ("Of medium severity", found.iter().filter(|d| d.severity == "medium").count().to_string()),
                ]))
                p { "A deviation is a change against that device’s own learned behaviour. It is context for review, never proof of compromise, and it takes no action." }
            }
            @if let Some(sweeps) = inside_sweeps(s) {
                (kv_text(vec![("Devices with inside sweeps", count(Some(sweeps.devices), sweeps.hours_not_kept > 0))]))
                p { "An inside sweep is a device that reached unusually many inside addresses, or several management services, that were new to it. Flow records are unauthenticated, so this is a reason to look, never proof, and it takes no action." }
            }
        }
        (day_links(report))
        @if let Some(found) = &s.device_deviations { (fold(None, "Device deviations", deviations(found, s))) }
        @if let Some(sweeps) = inside_sweeps(s) { (fold(None, "Inside sweeps", lateral_sweeps(sweeps))) }
        (fold(None, "Reached from outside", doors(s)))
        (fold(None, "Networks", networks(s)))
        (fold(None, "Busiest devices", devices(s)))
        (fold(None, "Where data went", uploads(s)))
        @if s.geo_summary.is_some() { (fold(None, "Countries and networks reached", geo(s))) }
        @if s.device_profiles.is_some() { (fold(None, "Device personalities", personalities(s))) }
        (fold(None, "Protocols", protocols(s)))
        (fold(None, "Gateway events", gateway(s)))
        (fold(None, "Alerts by kind and network", alerts(s)))
        (fold(None, "What this cannot see", limits(s)))
    }
}

// ------------------------------------------------------------ the day's drawings (Wave 31)

/// Rows of the day's map: as many as the shared renderer draws.
const MAP_ROWS: usize = super::traffic::MAX_FLOW_ROWS;

/// The day's drawings, after its coverage and before its figures: when it was made and what it
/// covers, the flow map and the protocol mix. A day is history, so nothing in them moves, the
/// newest day included. Only a newest day that is yesterday's carries `is-latest` (the timed page
/// reloads only then); the class is markup no label of the report can write.
fn daily_drawings(report: &Report, s: &Summary) -> Markup {
    let class = if report.older_than_yesterday { "flow-daily" } else { "flow-daily is-latest" };
    html! {
        div class=(class) {
            p.small {
                "Report day " (report.day) " UTC \u{b7} generated " (event_time(s.generated_at_unix as f64))
                " \u{b7} period " (when(Some(s.period.from_unix))) " to " (when(Some(s.period.to_unix)))
                ". Drawn still: a daily summary is history, not current activity."
            }
            (super::traffic::flow_map(&daily_map(s)))
            (protocol_mix(s))
        }
    }
}

/// A day's figure in a few words: its flow records and its bytes, with how the bytes were
/// sampled when that is not plain, and "At least" for a count at its limit.
fn traffic_brief(t: &Traffic) -> String {
    let flows = format!("{} flow records", count(Some(t.flows), t.saturated));
    let plain = t.bytes_sampled.is_none() && t.bytes_sampling_mixed.is_none() && t.bytes_sampling_unknown.is_none();
    let bytes = match (all_bytes(t), plain) {
        (None, _) => "bytes unknown".to_owned(),
        (Some(b), true) => format!("{} bytes", count_wide(b, t.saturated)),
        (Some(b), false) => format!("{} bytes, sampling stated or mixed", count_wide(b, t.saturated)),
    };
    format!("{flows} \u{b7} {bytes}")
}

fn count_wide(n: u128, at_least: bool) -> String {
    if at_least { format!("At least {n}") } else { n.to_string() }
}

/// How the lanes of one list compare: by bytes when every row states them with no sampling and
/// none is at its limit, else by flow records when none is at its limit, else not at all.
fn daily_measure<'a>(rows: impl Iterator<Item = &'a Traffic>) -> (Option<&'static str>, Vec<Option<u64>>) {
    let rows: Vec<&Traffic> = rows.collect();
    if rows.iter().any(|t| t.saturated) {
        return (None, vec![None; rows.len()]);
    }
    let plain_bytes = rows.iter().all(|t| {
        t.bytes_no_sampling_stated.is_some() && t.bytes_sampled.is_none() && t.bytes_sampling_mixed.is_none() && t.bytes_sampling_unknown.is_none()
    });
    if plain_bytes {
        (Some("relative known bytes, no sampling stated"), rows.iter().map(|t| t.bytes_no_sampling_stated).collect())
    } else {
        (Some("relative reported flows"), rows.iter().map(|t| Some(t.flows)).collect())
    }
}

/// The day's map: the actual upload pairs the report lists (an inside device and the outside
/// address it sent to, on one row), or without them each busiest device to the network the
/// report names for it. Never a pairing drawn from two ranked lists.
fn daily_map(s: &Summary) -> super::traffic::FlowMap<'static> {
    use super::traffic::{FlowEnd, FlowMap, FlowRow, FlowWeight};
    let lane = |left: String, right: String, value: String, weight: FlowWeight| FlowRow {
        left: FlowEnd::words(left), right: FlowEnd::words(right), value, weight, alert: false, fresh_for: None, stale: false, note: None,
    };
    let weights = |values: &[Option<u64>]| -> Vec<FlowWeight> {
        let max = values.iter().copied().collect::<Option<Vec<u64>>>().and_then(|v| v.into_iter().max());
        values.iter().map(|v| FlowWeight::of(*v, max)).collect()
    };
    let coverage = "UTC day report. Coverage as said above; the junction is a drawing, not a gateway.".to_owned();
    if !s.upload_destinations_top.is_empty() {
        let shown = first(&s.upload_destinations_top, MAP_ROWS);
        let (legend, values) = daily_measure(shown.iter().map(|u| &u.traffic));
        let rows = shown
            .iter()
            .zip(weights(&values))
            .map(|(u, w)| lane(format!("{} \u{b7} {}", u.inside, word(&u.inside_network)), u.outside.to_string(), traffic_brief(&u.traffic), w))
            .collect();
        return FlowMap {
            source: super::traffic::FlowSource::DailyReport,
            caption: format!("where data went: {} of {} listed upload pairs, inside device to outside address", shown.len(), s.upload_destinations_top.len()),
            coverage,
            hub: "Observed flows",
            legend,
            rows,
            summary: (s.upload_destinations_top.len() > MAP_ROWS).then(|| "The rest are in \u{201c}Where data went\u{201d} below.".to_owned()),
            link_base: None,
            sink: None,
            fold_key: false,
        };
    }
    let shown = first(&s.devices_top, MAP_ROWS);
    // A device's own sent and received records, added for its lane only.
    let totals: Vec<Option<u64>> = shown
        .iter()
        .map(|d| if d.sent.saturated || d.received.saturated { None } else { d.sent.flows.checked_add(d.received.flows) })
        .collect();
    let rows = shown
        .iter()
        .zip(weights(&totals))
        .map(|(d, w)| {
            let value = format!("sent {} \u{b7} received {}", traffic_brief(&d.sent), traffic_brief(&d.received));
            lane(d.address.to_string(), word(&d.network), value, w)
        })
        .collect();
    FlowMap {
        source: super::traffic::FlowSource::DailyReport,
        caption: if shown.is_empty() {
            "no upload pairs or devices are listed for this day".to_owned()
        } else {
            format!("busiest devices to their network: {} of {} listed; the report lists no upload pairs", shown.len(), s.devices_top.len())
        },
        coverage,
        hub: "Observed flows",
        legend: totals.iter().all(Option::is_some).then_some("relative reported flows, sent and received"),
        rows,
        summary: (s.devices_top.len() > MAP_ROWS).then(|| "The rest are in \u{201c}Busiest devices\u{201d} below.".to_owned()),
        link_base: None,
        sink: None,
        fold_key: false,
    }
}

/// The protocol mix of the day: each listed protocol's flow records against the flows in listed
/// protocols, the five largest and the rest. With a count at its limit, or nothing to divide by,
/// the counts are said without shares or a bar.
fn protocol_mix(s: &Summary) -> Markup {
    const CLASSES: [&str; 5] = ["mix-0", "mix-1", "mix-2", "mix-3", "mix-4"];
    if s.protocols.is_empty() {
        return html! {};
    }
    let total: u128 = s.protocols.iter().map(|p| u128::from(p.traffic.flows)).sum();
    let saturated = s.protocols.iter().any(|p| p.traffic.saturated);
    let mut listed: Vec<&crate::network::Protocol> = s.protocols.iter().collect();
    listed.sort_by(|a, b| b.traffic.flows.cmp(&a.traffic.flows).then(a.number.cmp(&b.number)));
    let top = first(&listed, CLASSES.len());
    let rest: u128 = listed.iter().skip(CLASSES.len()).map(|p| u128::from(p.traffic.flows)).sum();
    let reliable = !saturated && total > 0 && u64::try_from(total).is_ok();
    let mut parts: Vec<(&'static str, u64)> = top.iter().zip(CLASSES).map(|(p, c)| (c, p.traffic.flows)).collect();
    if rest > 0 {
        parts.push(("mix-rest", u64::try_from(rest).unwrap_or(u64::MAX)));
    }
    html! {
        div.protocol-mix {
            p.small { strong { "Protocol mix" } " \u{b7} share of the flows in listed protocols"
                @if !reliable { ". Shares are not drawn: " (if saturated { "a count reached its limit" } else { "there is nothing to divide by" }) "." }
            }
            @if reliable { (super::charts::share_strip(&parts, "Protocol mix by flow records")) }
            ol.mix-key {
                @for (p, c) in top.iter().zip(CLASSES) {
                    li { span class={ "mix-sw " (c) } aria-hidden="true" {} (protocol(p.number, p.name.as_deref())) " \u{b7} " (count(Some(p.traffic.flows), p.traffic.saturated)) " flow records"
                        @if reliable { @if let Some(share) = percent(u128::from(p.traffic.flows), total) { " \u{b7} " (share) } } }
                }
                @if rest > 0 {
                    li { span.mix-sw.mix-rest aria-hidden="true" {} "Other listed protocols \u{b7} " (rest) " flow records"
                        @if reliable { @if let Some(share) = percent(rest, total) { " \u{b7} " (share) } } }
                }
            }
        }
    }
}

fn report_limited(s: &Summary) -> bool {
    !s.caps_hit.is_empty()
        || s.coverage.slots_with_overflow > 0
        || folded(s).is_some()
        || s.doors.items.iter().any(|door| door.outside_count_at_least)
        || s.gateway_events.as_ref().is_some_and(|g| g.signatures.iter().any(|sig| sig.inside_addresses_at_least))
}

fn day_links(report: &Report) -> Markup {
    html! {
        @if report.previous.is_some() || report.next.is_some() {
            p {
                @if let Some(day) = report.previous { a rel="prev" href=(format!("/network?day={day}")) { "Previous day · " (day) } }
                @if report.previous.is_some() && report.next.is_some() { br; }
                @if let Some(day) = report.next { a rel="next" href=(format!("/network?day={day}")) { "Next day · " (day) } }
            }
        }
    }
}

fn door_table(t: &DoorTable) -> Markup {
    kv_text(vec![
        ("First seen by the sensor", event_time(t.first_seen)),
        ("Last seen by the sensor", event_time(t.last_seen)),
        ("Seen while the sensor was learning", yes(t.learned)),
        ("Outside addresses since the door entered the table", count(Some(t.outside_count), t.outside_count_at_least)),
        (
            "Bytes from outside since it entered the table (sampling unknown)",
            count(t.bytes_from_outside, t.bytes_from_outside == Some(u64::MAX)),
        ),
        (
            "Bytes to outside since it entered the table (sampling unknown)",
            count(t.bytes_to_outside, t.bytes_to_outside == Some(u64::MAX)),
        ),
    ])
}

fn doors(s: &Summary) -> Markup {
    let d = &s.doors;
    let mut doors: Vec<_> = d.items.iter().collect();
    doors.sort_by_key(|row| row.new_in_period != Some(true));
    html! {
        p { (word(&d.rule)) }
        (kv_text(vec![
            ("Doors found", count(Some(d.found), has_cap(s, "doors.candidate_keys"))),
            ("New doors", new_doors(s)),
            ("Minimum outside addresses", d.min_outside_addresses.to_string()),
            ("Window in seconds", d.window_secs.to_string()),
            ("Sensor door table read", yes(d.door_table_read)),
        ]))
        @if doors.is_empty() { p { "No door details recorded for this day." } }
        (more(doors.len(), MAX_ROWS_SHOWN))
        @for row in first(&doors, MAX_ROWS_SHOWN) {
            section.card {
                h3 { (row.inside) " · " (protocol(row.proto, row.proto_name.as_deref())) " · port " (row.port) }
                (kv_text(vec![
                    ("Network", word(&row.network)),
                    ("New this day", row.new_in_period.map_or_else(|| UNKNOWN.into(), yes)),
                    ("Outside addresses", count(Some(row.outside_count), row.outside_count_at_least)),
                    ("Listed outside addresses", addresses(&row.outside_addresses)),
                    ("First observed slot", when(row.first_slot_unix)),
                    ("Last observed slot", when(row.last_slot_unix)),
                    ("Slot that first met the rule", when(row.met_rule_slot_unix)),
                    ("Earlier record in these files", yes(row.seen_before_period_in_files)),
                ]))
                h4 { "Traffic from outside" } (traffic(Some(&row.from_outside)))
                @if let Some(t) = row.inside_to_listed_addresses_any_port.as_ref() {
                    h4 { "Traffic to listed addresses on the same protocol, any port" } (traffic(Some(t)))
                } @else {
                    h4 { "Traffic to retained outside addresses, any port" } (traffic(row.to_outside_listed_peers.as_ref()))
                }
                h4 { "Sensor door table entry" }
                @if let Some(t) = &row.door_table { (door_table(t)) } @else { p { (UNKNOWN) } }
            }
        }
        @if let Some(table) = &d.table_inventory {
            h3 { "Sensor’s door table" }
            p { (word(&table.means)) }
            (kv_text(vec![("Doors in the table", table.doors.to_string()), ("Learned silently", table.learned.to_string())]))
            (more(table.items.len(), MAX_ROWS_SHOWN))
            @for row in first(&table.items, MAX_ROWS_SHOWN) {
                section.card {
                    h4 { (row.inside) " · " (protocol(row.proto, row.proto_name.as_deref())) " · port " (row.port) }
                    (kv_text(vec![
                        ("Network", word(&row.network)),
                        ("Learned silently", yes(row.learned)),
                        ("Met the rule this day", yes(row.met_rule_in_period)),
                    ]))
                    (door_table(&row.door_table))
                }
            }
        }
    }
}

fn addresses(list: &[IpAddr]) -> String {
    if list.is_empty() {
        return "None recorded".into();
    }
    list.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", ")
}

fn networks(s: &Summary) -> Markup {
    html! {
        @if s.networks.is_empty() { p { "No inside networks listed." } }
        (more(s.networks.len(), MAX_ROWS_SHOWN))
        @for n in first(&s.networks, MAX_ROWS_SHOWN) {
            section.card {
                h3 { (word(&n.name)) " · " (n.cidr) }
                (kv_text(vec![("Devices seen", count(Some(n.devices_seen), n.devices_seen_at_least))]))
                h4 { "To the internet" } (traffic(Some(&n.to_internet)))
                h4 { "From the internet" } (traffic(Some(&n.from_internet)))
                h4 { "To inside addresses" } (traffic(Some(&n.to_inside)))
                h4 { "From inside addresses" } (traffic(Some(&n.from_inside)))
            }
        }
        h3 { "Outside to outside" }
        (traffic(Some(&s.outside_to_outside)))
    }
}

fn devices(s: &Summary) -> Markup {
    html! {
        p { "Devices seen · " (count(Some(s.devices_seen), has_cap(s, "devices (") || s.networks.iter().any(|n| n.devices_seen_at_least))) }
        @if s.devices_top.is_empty() { p { "No device details recorded." } }
        (more(s.devices_top.len(), MAX_ROWS_SHOWN))
        @for d in first(&s.devices_top, MAX_ROWS_SHOWN) {
            section.card {
                h3 { (d.address) " · " (word(&d.network)) }
                h4 { "Sent" } (traffic(Some(&d.sent)))
                h4 { "Received" } (traffic(Some(&d.received)))
            }
        }
    }
}

fn uploads(s: &Summary) -> Markup {
    html! {
        @if s.upload_destinations_top.is_empty() { p { "No upload destinations recorded." } }
        (more(s.upload_destinations_top.len(), MAX_ROWS_SHOWN))
        @for u in first(&s.upload_destinations_top, MAX_ROWS_SHOWN) {
            section.card {
                h3 { (u.outside) }
                p { "From " (u.inside) " · " (word(&u.inside_network)) }
                @if let Some(g) = &u.geo {
                    (kv_text(vec![
                        ("Country", text(g.country_iso.as_deref())),
                        ("Network (ASN)", asn(g.asn, g.as_org.as_deref())),
                    ]))
                }
                (traffic(Some(&u.traffic)))
            }
        }
    }
}

fn protocols(s: &Summary) -> Markup {
    html! {
        @if s.protocols.is_empty() { p { "No protocols recorded." } }
        (more(s.protocols.len(), MAX_ROWS_SHOWN))
        @for p in first(&s.protocols, MAX_ROWS_SHOWN) {
            section.card {
                h3 { (protocol(p.number, p.name.as_deref())) }
                (traffic(Some(&p.traffic)))
            }
        }
    }
}

fn gateway(s: &Summary) -> Markup {
    let Some(g) = &s.gateway_events else { return html! { p { "Unknown. No gateway event data was supplied." } } };
    let (detections, blocks) = gateway_totals(s);
    html! {
        (kv_text(vec![
            ("Event lines read", g.lines.to_string()),
            ("Lines that could not be read", g.lines_refused.to_string()),
            ("Events without a usable time", g.without_time.to_string()),
            ("Events in this day", g.in_period.to_string()),
        ]))
        h3 { "Detections · " (detections) }
        @if g.signatures.is_empty() { p { "No detection details listed." } }
        (more(g.signatures.len(), MAX_ROWS_SHOWN))
        @for sig in first(&g.signatures, MAX_ROWS_SHOWN) {
            section.card {
                h4 { (word(&sig.signature)) }
                (kv_text(vec![
                    ("Detection rule ID", word(&sig.signature_id)),
                    ("Events", sig.count.to_string()),
                    ("First", event_time(sig.first)),
                    ("Last", event_time(sig.last)),
                    ("Inside addresses", addresses(&sig.inside_addresses)),
                    ("More inside addresses seen", yes(sig.inside_addresses_at_least)),
                ]))
            }
        }
        h3 { "Blocks · " (blocks) }
        p { "Block groups in the events read · " (gateway_count(
            g.block_groups.into(), g.partial || has_cap(s, "gateway_events.blocks")
        )) }
        @if g.blocks.is_empty() { p { "No block details listed." } }
        (more(g.blocks.len(), MAX_ROWS_SHOWN))
        @for b in first(&g.blocks, MAX_ROWS_SHOWN) {
            section.card {
                (kv_text(vec![
                    ("Source address", display(b.src)),
                    ("Destination address", display(b.dst)),
                    ("Destination port", display(b.dst_port)),
                    ("Direction", text(b.direction.as_deref())),
                    ("Transport", text(b.transport.as_deref())),
                    ("Events", b.count.to_string()),
                    ("First", event_time(b.first)),
                    ("Last", event_time(b.last)),
                ]))
                @if b.inside.is_some() || b.other.is_some() {
                    (kv_text(vec![("Inside address", display(b.inside)), ("Other address", display(b.other))]))
                }
            }
        }
        h3 { "Admin sign-ins" }
        p { "Sign-ins without a usable address · " (display(g.admin_signins_without_address)) }
        @if g.admin_signins.is_empty() { p { "No sign-in details listed by address." } }
        (more(g.admin_signins.len(), MAX_ROWS_SHOWN))
        @for a in first(&g.admin_signins, MAX_ROWS_SHOWN) {
            section.card {
                h4 { (display(a.source.as_deref().and_then(|s| s.parse::<IpAddr>().ok()))) }
                (kv_text(vec![
                    ("Network", text(a.network.as_deref())),
                    ("Events", a.count.to_string()),
                    ("First", event_time(a.first)),
                    ("Last", event_time(a.last)),
                ]))
            }
        }
        h3 { "All event categories" }
        @if g.by_category.is_empty() { p { "No categories listed." } }
        (more(g.by_category.len(), MAX_ROWS_SHOWN))
        ul { @for (k, n) in first(&g.by_category, MAX_ROWS_SHOWN) { li { (word(k)) " · " (n) } } }
    }
}

fn alerts(s: &Summary) -> Markup {
    let Some(a) = &s.alerts else { return html! { p { "Unknown. No alert data was supplied." } } };
    html! {
        (kv_text(vec![
            ("Alert lines read", a.lines.to_string()),
            ("Lines that could not be read", a.lines_refused.to_string()),
            ("Alerts in this day", a.in_period.to_string()),
        ]))
        @if a.by_kind_and_network.is_empty() { p { "No alert groups listed." } }
        (more(a.by_kind_and_network.len(), MAX_ROWS_SHOWN))
        ul {
            @for (kind, network, count) in first(&a.by_kind_and_network, MAX_ROWS_SHOWN) {
                li { (word(kind)) " · " (word(network)) " · " (count) }
            }
        }
    }
}

fn place(value: &str) -> &'static str {
    match value {
        "before_oldest_line_in_files" | "before_earliest_checked_slot" => "Before the first record in these files",
        "after_newest_line_in_files" | "after_latest_checked_slot" => "After the last record in these files",
        "gap_in_files" | "between_checked_slots" => "Between records in these files",
        "no_line_in_files" | "no_checked_slot" => "No verified records in these files",
        _ => UNKNOWN,
    }
}

fn limits(s: &Summary) -> Markup {
    let c = &s.coverage;
    let inside = &c.inside_to_inside;
    html! {
        h3 { "Between inside networks" }
        p { (word(&inside.statement)) }
        (kv_text(vec![
            ("Traffic seen between inside networks", yes(inside.seen)),
            ("Gateway network layout configured", yes(c.gateway_topology_configured)),
            ("Slots with verified coverage", display(inside.slots_checked)),
        ]))
        p { (text(inside.never_seen_means.as_deref())) }
        (traffic(Some(&inside.traffic)))
        @if !inside.pairs_seen.is_empty() {
            h4 { "Pairs seen" }
            (more(inside.pairs_seen.len(), MAX_ROWS_SHOWN))
            @for row in first(&inside.pairs_seen, MAX_ROWS_SHOWN) {
                p { (word(&row.src_network)) " → " (word(&row.dst_network)) }
                (traffic(Some(&row.traffic)))
            }
        }
        @if !inside.pairs_not_seen.is_empty() {
            h4 { "Pairs with no record" }
            (more(inside.pairs_not_seen.len(), MAX_ROWS_SHOWN))
            ul {
                @for row in first(&inside.pairs_not_seen, MAX_ROWS_SHOWN) {
                    @let coverage = match row.word.as_str() {
                        "not_covered" => "Outside the gateway’s view",
                        "never_seen" => "No record in the observed slots",
                        "no_verified_coverage" => "No verified coverage",
                        _ => "Coverage unknown",
                    };
                    li { (word(&row.src_network)) " → " (word(&row.dst_network)) " · " (coverage) " (" (word(&row.vantage)) ")" }
                }
            }
        }
        (coverage_details(s))
        h3 { "Limits reached" }
        @if !report_limited(s) { p { "No limits reached in the supplied report." } }
        @if let Some(f) = folded(s) {
            @if f.severe { p.notice.tone-warn { strong { (f.words) } } } @else { p { (f.words) } }
        } @else if c.slots_with_overflow > 0 {
            p { "Some traffic could not be assigned to a network or device." }
        }
        @if s.doors.items.iter().any(|door| door.outside_count_at_least) {
            p { "Some door counts have more outside addresses than the report could keep." }
        }
        @if s.gateway_events.as_ref().is_some_and(|g| g.signatures.iter().any(|sig| sig.inside_addresses_at_least)) {
            p { "Some detections had more inside addresses than the report could list." }
        }
        (more(s.caps_hit.len(), MAX_ROWS_SHOWN))
        ul { @for cap in first(&s.caps_hit, MAX_ROWS_SHOWN) { li { (word(&cap.list)) " · limit " (cap.cap) " · left out " (cap.omitted) } } }
        h3 { "How to read this report" }
        // These sentences come verbatim from the writer. Maud escapes their HTML.
        ul { @for line in &s.limits { li { (safe_text(line, usize::MAX)) } } }
    }
}

fn coverage_details(s: &Summary) -> Markup {
    let c = &s.coverage;
    let inputs = &s.inputs;
    html! {
        h3 { "Coverage and missing time" }
        (kv_text(vec![
            ("Report made", when(Some(s.generated_at_unix))),
            ("Period start", when(Some(s.period.from_unix))),
            ("Period end", when(Some(s.period.to_unix))),
            ("Seconds per slot", c.slot_secs.to_string()),
            ("Source of slot length", text(c.slot_secs_source.as_deref())),
            ("Expected slots", c.slots_expected.to_string()),
            ("Complete slots", c.slots_complete.to_string()),
            ("Partial slots", c.slots_partial.to_string()),
            ("Missing slots", c.slots_missing.to_string()),
            ("Slots with no closing record", display(c.slots_without_trailer)),
            ("Slots with blocks that did not count", display(c.slots_with_blocks_not_counted)),
            ("Slots with a sensor restart", display(c.slots_with_restart_segments)),
            ("Slots with traffic grouped at the limit", c.slots_with_overflow.to_string()),
            ("Flow records from slot totals", count(c.trailer_flows, c.trailer_flows_saturated == Some(true))),
        ]))
        p { (word(&c.missing_means)) }
        @if c.missing_ranges.is_empty() { p { "No missing ranges listed." } }
        (more(c.missing_ranges.len(), MAX_ROWS_SHOWN))
        ul {
            @for m in first(&c.missing_ranges, MAX_ROWS_SHOWN) {
                li { (when(Some(m.from_unix))) " to " (when(Some(m.to_unix))) " · " (m.slots) " slots · " (place(&m.place)) }
            }
        }
        h4 { "Why coverage was partial" }
        (counts(c.partial_reasons.as_ref(), false))
        h4 { "Traffic with known address pairs" }
        (traffic(c.keyed.as_ref()))
        h4 { "Traffic grouped at the limit" }
        (traffic(Some(&c.folded)))
        h4 { "Flow records by gateway visibility" }
        (counts(Some(&c.flows_by_vantage), c.flows_by_vantage_saturated == Some(true)))
        h4 { "Files read" }
        (kv_text(vec![
            ("Summary lines read", inputs.summary_lines.to_string()),
            ("Lines with a different slot length", display(inputs.summary_lines_other_slot_length)),
            ("Blocks checked", display(inputs.blocks_checked)),
            ("Blocks with a different slot length", display(inputs.blocks_other_slot_length)),
            ("Sensor starts recorded", display(inputs.writer_starts)),
            ("Rotated file read", yes(inputs.rotated_file_read)),
            ("Earliest slot in files", when(inputs.earliest_slot_in_files)),
            ("Latest slot in files", when(inputs.latest_slot_in_files)),
        ]))
        h4 { "Lines that could not be read" } (counts(Some(&inputs.summary_lines_refused), false))
        h4 { "Blocks that did not count" } (counts(inputs.blocks_not_counted.as_ref(), false))
        h4 { "What the sensor found at startup" } (counts(inputs.writer_starts_found.as_ref(), false))
    }
}

fn asn(number: Option<u32>, org: Option<&str>) -> String {
    match (number, org) {
        (Some(n), Some(o)) => format!("AS{n} · {}", word(o)),
        (Some(n), None) => format!("AS{n}"),
        (None, _) => UNKNOWN.into(),
    }
}

fn geo_traffic(t: &GeoTraffic) -> String {
    let at_least = if t.saturated { "at least " } else { "" };
    format!("{at_least}{} flow records · {} bytes out · {} bytes in", t.flows, t.bytes_to, t.bytes_from)
}

fn geo_source(name: &str, g: &GeoSource) -> Markup {
    let state = match g.state.as_str() {
        "loaded" => "Loaded".to_owned(),
        "not_configured" => "Not configured".to_owned(),
        "unavailable" => format!("Unavailable · {}", text(g.reason.as_deref())),
        other => word(other),
    };
    html! {
        h4 { (name) }
        (kv_text(vec![
            ("State", state),
            ("Database type", text(g.database_type.as_deref())),
            ("Database built", when(g.build_epoch)),
            ("File SHA-256", text(g.sha256.as_deref())),
            ("Addresses looked up", g.lookups.to_string()),
            ("Addresses answered", g.answered.to_string()),
            ("Damaged records met", g.record_errors.to_string()),
        ]))
    }
}

fn geo(s: &Summary) -> Markup {
    let Some(g) = &s.geo_summary else { return html! {} };
    html! {
        p { (safe_text(&g.means, 1_000)) }
        (kv_text(vec![
            ("Flow lines with an outside peer", g.lines_with_outside_peer.to_string()),
            ("Countries", g.countries_seen.to_string()),
            ("Networks (ASNs)", count(Some(g.asns_seen), g.asns_seen_at_least)),
            ("Public peers with no country", geo_traffic(&g.no_country)),
        ]))
        h3 { "New countries for this site" }
        @if !g.new_countries_known {
            p { "Unknown. Newness needs a device profile state that has learned for a week." }
        } @else if g.new_countries_seen.is_empty() {
            p { "None." }
        } @else {
            (more(g.new_countries_seen.len(), MAX_ROWS_SHOWN))
            ul { @for c in first(&g.new_countries_seen, MAX_ROWS_SHOWN) { li { (word(&c.country)) " · first from " (c.first_device) " · " (when(Some(c.hour_start_unix))) } } }
        }
        h3 { "Countries" }
        @if g.top_countries.is_empty() { p { "None recorded." } }
        (more(g.top_countries.len(), MAX_ROWS_SHOWN))
        ul { @for c in first(&g.top_countries, MAX_ROWS_SHOWN) { li { (word(&c.country)) " · " (geo_traffic(&c.traffic)) } } }
        h3 { "Networks (ASNs)" }
        @if g.top_asns.is_empty() { p { "None recorded." } }
        (more(g.top_asns.len(), MAX_ROWS_SHOWN))
        ul { @for a in first(&g.top_asns, MAX_ROWS_SHOWN) { li { (asn(Some(a.asn), a.org.as_deref())) " · " (geo_traffic(&a.traffic)) } } }
        h3 { "Outside peers in special-purpose address space" }
        (counts(Some(&g.local_space_flows), false))
        h3 { "Databases" }
        (geo_source("Country database", &g.geo_status.country))
        (geo_source("ASN database", &g.geo_status.asn))
    }
}

fn known_character(code: &str) -> Option<&'static str> {
    Some(match code {
        "learning" => "Still learning",
        "quiet_iot" => "Quiet appliance",
        "periodic_beacon" => "Always on, regular check-ins",
        "workstation_interactive" => "Interactive computer",
        "server_infrastructure" => "Server",
        "media_consumer" => "Media player",
        "chatty_multi_peer" => "Talks to very many peers",
        _ => return None,
    })
}

fn character(code: &str) -> String {
    known_character(code).map_or_else(|| word(code), str::to_owned)
}

fn sweep_pattern(pattern: SweepPattern) -> &'static str {
    match pattern {
        SweepPattern::InternalPeerFanout => "Reached unusually many inside addresses",
        SweepPattern::ManagementPortSweep => "Contacted several new management services",
        SweepPattern::InternalSweepOnManagementPorts => {
            "Reached unusually many inside addresses and contacted several new management services"
        }
    }
}

/// The plain words of an inside-sweep reason or correlation code.
fn sweep_reason(code: &str) -> Option<&'static str> {
    let pattern = match code {
        "internal_peer_fanout" => SweepPattern::InternalPeerFanout,
        "management_port_sweep" => SweepPattern::ManagementPortSweep,
        "internal_sweep_on_management_ports" => SweepPattern::InternalSweepOnManagementPorts,
        _ => return None,
    };
    Some(sweep_pattern(pattern))
}

fn code_text(code: Option<&str>) -> String {
    code.and_then(sweep_reason).map_or_else(|| text(code), str::to_owned)
}

/// [`counts`] by reason code. Only the inside-sweep codes have plain words here.
fn reason_counts(values: &Counts) -> Markup {
    if values.is_empty() {
        return counts(Some(values), false);
    }
    html! { ul { @for (code, n) in values { li { (code_text(Some(code))) " · " (n) } } } }
}

fn reason(code: &str) -> String {
    match code {
        "off_hours_activity" => "Active at an unusual hour".into(),
        "new_country" => "New country".into(),
        "new_asn" => "New network (ASN)".into(),
        "novel_destinations_burst" => "Many new destinations".into(),
        "new_internal_peer" => "New inside peer".into(),
        "cross_subnet_lateral" => "New inside network reached".into(),
        "new_sensitive_port" => "New sensitive port".into(),
        "new_service_port" => "New service port".into(),
        "conn_rate_spike" => "Connection rate spike".into(),
        "bytes_out_spike" => "Upload volume spike".into(),
        "upload_ratio_exfil" => "Mostly sending, unlike before".into(),
        "dns_nxdomain_dga" => "Many failed name lookups".into(),
        "dns_tunnel_entropy" => "Long random-looking names".into(),
        "dns_volume_spike" => "Name lookup spike".into(),
        "dns_doh_bypass" => "Encrypted DNS provider contacted".into(),
        other => code_text(Some(other)),
    }
}

fn reasons(list: &[String]) -> String {
    if list.is_empty() {
        return "None".into();
    }
    list.iter().map(|r| reason(r)).collect::<Vec<_>>().join(", ")
}

fn hours(list: &[u8]) -> String {
    if list.is_empty() {
        return "None yet".into();
    }
    list.iter().map(|h| format!("{h:02}")).collect::<Vec<_>>().join(" ")
}

fn deviations(found: &[Deviation], s: &Summary) -> Markup {
    let omitted = s.device_profiles.as_ref().map_or(0, |p| p.deviations_omitted);
    let mut rows: Vec<_> = found.iter().collect();
    rows.sort_by_key(|d| (d.severity != "medium", std::cmp::Reverse(d.score)));
    html! {
        p { "Each device is compared with its own learned behaviour. Learning devices raise nothing. Severity is never above medium and nothing here starts a response." }
        @if omitted > 0 { p.notice.tone-warn { strong { (omitted) " more deviations did not fit in this report." } } }
        @if rows.is_empty() { p { "No deviations this day." } }
        (more(rows.len(), MAX_ROWS_SHOWN))
        @for d in first(&rows, MAX_ROWS_SHOWN) {
            section.card {
                h3 { (d.device) @if let Some(l) = &d.label { " · " (word(l)) } " · " (word(&d.severity)) }
                (kv_text(vec![
                    ("Network", text(d.network.as_deref())),
                    ("Usual character", character(&d.character)),
                    ("Hour", when(Some(d.hour_start_unix))),
                    ("Seen again in later hours", d.repeat_count.to_string()),
                    ("Last such hour", when(Some(d.last_hour_start_unix))),
                    ("Why", reasons(&d.reasons)),
                    ("Together", code_text(d.correlation.as_deref())),
                    ("Score", d.score.to_string()),
                ]))
                ul {
                    @for e in &d.evidence {
                        li { (reason(&e.reason)) " · seen " (word(&e.observed)) @if let Some(b) = &e.baseline { " · usual " (word(b)) } }
                    }
                    @if d.evidence_omitted > 0 { li { (d.evidence_omitted) " more evidence items are in the file." } }
                }
            }
        }
    }
}

/// The day's inside sweeps, when any are listed.
fn inside_sweeps(s: &Summary) -> Option<&LateralSweeps> {
    s.lateral_sweeps.as_ref().filter(|sweeps| !sweeps.items.is_empty())
}

fn lateral_sweeps(sweeps: &LateralSweeps) -> Markup {
    html! {
        p { "Each device is compared with its own past, read from unauthenticated flow records. A backup job, a scanner or an administrator can look the same. Severity is never above medium and nothing here starts a response." }
        p { "No entry never means no sweep. Devices on one subnet reach each other without crossing the gateway, slow sweeps stay below the limit, and a device still learning is not listed." }
        @if sweeps.items_omitted > 0 { p.notice.tone-warn { strong { (sweeps.items_omitted) " more inside sweeps did not fit in this report." } } }
        @if sweeps.hours_not_kept > 0 { p.notice.tone-warn { strong { "Some hours with inside sweeps could not be kept. These figures are lower bounds." } } }
        @for sweep in &sweeps.items { (lateral_sweep(sweep)) }
    }
}

fn lateral_sweep(sweep: &LateralSweep) -> Markup {
    let severity = match sweep.severity {
        SweepSeverity::Low => "low",
        SweepSeverity::Medium => "medium",
    };
    let device = match (sweep.device_kind, sweep.asset_id.as_deref()) {
        (SweepDeviceKind::SensorHost, Some(id)) => format!("Has a sensor · {}", word(id)),
        (SweepDeviceKind::SensorHost, None) => "Has a sensor".into(),
        (SweepDeviceKind::UnmanagedLan, _) => "No sensor".into(),
    };
    let mut rows = vec![
        ("Network", text(sweep.network.as_deref())),
        ("Sensor", device),
        ("Usual character", known_character(&sweep.character).unwrap_or(UNKNOWN).to_owned()),
        ("Hours with this", sweep.hours.to_string()),
        ("First such hour", when(Some(sweep.first_hour_start_unix))),
        ("Last such hour", when(Some(sweep.last_hour_start_unix))),
        ("Hours grouped into an earlier deviation", sweep.hours_folded.to_string()),
    ];
    if let Some(peers) = &sweep.new_inside_peers {
        rows.push(("New inside addresses in the busiest hour", count(Some(peers.count), peers.at_least)));
    }
    if let Some(m) = &sweep.management {
        let port = |p: &u16| management_port(*p).map_or_else(|| p.to_string(), |name| format!("{p} ({name})"));
        rows.extend([
            ("New management services in the busiest hour", m.services.to_string()),
            ("Their TCP ports", m.ports.iter().map(port).collect::<Vec<_>>().join(", ")),
            ("Inside addresses contacted on them", count(Some(m.targets), m.targets_at_least)),
        ]);
    }
    html! {
        section.card {
            h3 { (sweep.device) @if let Some(l) = &sweep.label { " · " (word(l)) } " · " (severity) }
            p { (sweep_pattern(sweep.pattern)) "." }
            (kv_text(rows))
        }
    }
}

fn card(c: &Card) -> Markup {
    let t = &c.typical_hour;
    html! {
        section.card {
            h3 { (c.address) @if let Some(l) = &c.label { " · " (word(l)) } " · " (character(&c.character)) }
            (kv_text(vec![
                ("Network", text(c.network.as_deref())),
                ("Asset", text(c.asset_id.as_deref())),
                ("Profile", if c.maturity == "established" { "Established".into() } else {
                    format!("Learning · {} more days, {} more busy slots", c.learning_days_needed, c.learning_slots_needed)
                }),
                ("Days active", c.active_days.to_string()),
                ("First seen", when(Some(c.first_seen_unix))),
                ("Last seen", when(Some(c.last_seen_unix))),
                ("Active this day", yes(c.active_in_period)),
                ("Usual hours, weekdays", hours(&c.active_hours_weekday)),
                ("Usual hours, weekends", hours(&c.active_hours_weekend)),
                ("Usual flow records per hour", t.flows_p50.to_string()),
                ("Usual bytes out per hour", format!("{} (95th percentile {})", t.bytes_out_p50, t.bytes_out_p95)),
                ("Usual bytes in per hour", t.bytes_in_p50.to_string()),
                ("This day", format!("{} flow records · {} bytes out · {} bytes in", c.period_flows, c.period_bytes_out, c.period_bytes_in)),
                ("Countries learned", c.countries_learned.to_string()),
                ("Networks (ASNs) learned", c.asns_learned.to_string()),
                ("Inside peers learned", c.inside_peers_learned.to_string()),
            ]))
            @if !c.top_countries.is_empty() {
                p { "Countries · " (c.top_countries.iter().map(|k| format!("{} ({})", word(&k.key), k.count)).collect::<Vec<_>>().join(", ")) }
            }
            @if !c.top_asns.is_empty() {
                p { "Networks · " (c.top_asns.iter().map(|a| format!("{} ({})", asn(Some(a.asn), a.org.as_deref()), a.count)).collect::<Vec<_>>().join(", ")) }
            }
            @if !c.top_ports.is_empty() {
                p { "Ports · " (c.top_ports.iter().map(|p| {
                    let name = match p.proto { 6 => Some("TCP"), 17 => Some("UDP"), _ => None };
                    match &p.sensitive {
                        Some(n) => format!("{} {} ({}, {})", protocol(p.proto, name), p.port, word(n), p.count),
                        None => format!("{} {} ({})", protocol(p.proto, name), p.port, p.count),
                    }
                }).collect::<Vec<_>>().join(", ")) }
            }
            @if !c.inside_networks_reached.is_empty() {
                p { "Inside networks reached · " (c.inside_networks_reached.iter().map(|n| word(n)).collect::<Vec<_>>().join(", ")) }
            }
            @if let Some(d) = &c.dns {
                (kv_text(vec![
                    ("DNS profile", if d.maturity == "established" { "Established".into() } else { "Learning".into() }),
                    ("DNS hours learned", d.hours.to_string()),
                    ("Usual lookups per hour", d.queries_p50.to_string()),
                    ("Usual failed lookups per thousand", d.nxdomain_milli_p50.to_string()),
                    ("Encrypted DNS provider seen", yes(d.doh_seen)),
                    ("Recently first-seen names", if d.first_seen_recent.is_empty() { "None".into() } else {
                        d.first_seen_recent.iter().map(|n| word(n)).collect::<Vec<_>>().join(", ")
                    }),
                ]))
            }
            @if !c.recent_deviations.is_empty() {
                h4 { "Recent deviations" }
                ul { @for r in &c.recent_deviations { li { (when(Some(r.hour_start_unix))) " · " (word(&r.severity)) " · " (reasons(&r.reasons)) } } }
            }
        }
    }
}

fn personalities(s: &Summary) -> Markup {
    let Some(p) = &s.device_profiles else { return html! {} };
    let state = match p.state_loaded.as_str() {
        "loaded" => "Loaded".to_owned(),
        "none" => "Started fresh".to_owned(),
        "rejected" => format!("Rejected and set aside · {}", text(p.state_reject_reason.as_deref())),
        other => word(other),
    };
    html! {
        p { (safe_text(&p.means, 1_000)) }
        (kv_text(vec![
            ("Devices profiled", format!("{} of at most {}", p.devices_tracked, p.devices_cap)),
            ("Established", p.established.to_string()),
            ("Still learning", p.learning.to_string()),
            ("Active this day", p.active_in_period.to_string()),
            ("Saved profiles", state),
            ("Learning needs", format!("{} days and {} busy slots", p.settings.min_active_days, p.settings.min_active_slots)),
            ("Repeats folded within", format!("{} hours", p.settings.cooldown_secs / 3600)),
            ("Local time offset", format!("{} minutes from UTC", p.settings.utc_offset_secs / 60)),
            ("Flow lines considered", p.lines_considered.to_string()),
            ("Flow lines learned in an earlier run", p.lines_already_learned.to_string()),
            ("Flow lines arriving after their hour closed", p.lines_late.to_string()),
            ("Profiles dropped (stale, learning)", format!("{}, {}", p.evicted_stale, p.evicted_learning)),
            ("Lines not profiled, table full", p.refused_full_lines.to_string()),
            ("Repeats folded", p.folded_repeats.to_string()),
        ]))
        h3 { "Characters" }
        (counts(Some(&p.by_character), false))
        h3 { "Signals held back while learning" }
        (reason_counts(&p.suppressed_learning))
        h3 { "Signals below the reporting score" }
        (reason_counts(&p.information_only))
        @if let Some(d) = &p.dns {
            h3 { "DNS rows" }
            (kv_text(vec![
                ("Rows read", d.rows_read.to_string()),
                ("Rows used", d.rows_used.to_string()),
                ("Rows learned in an earlier run", d.rows_already_learned.to_string()),
                ("Rows file read in full", if d.partial { "No · it shrank while read; counts are lower bounds".into() } else { "Yes".into() }),
            ]))
            (counts(Some(&d.rows_refused), false))
        }
        h3 { "Cards" }
        @if p.cards_omitted > 0 { p { (p.cards_omitted) " more cards did not fit in this report." } }
        @if p.cards.is_empty() { p { "No device cards." } }
        (more(p.cards.len(), MAX_CARDS_SHOWN))
        @for c in first(&p.cards, MAX_CARDS_SHOWN) { (card(c)) }
    }
}
