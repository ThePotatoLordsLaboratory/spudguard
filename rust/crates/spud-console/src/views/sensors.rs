//! Sensors and detection coverage, for a phone.
//!
//! Liveness uses the manager's own clock (when it last heard from a sensor),
//! with BN-01's proposed defaults: late after three missed check-ins, silent
//! after five. These are display defaults, not an outage diagnosis. A sensor
//! reports on itself, so a compromised computer could claim to be fine; the
//! page says so.

use maud::{Markup, html};

use crate::logic::{Tone, format_age, format_time};
use crate::sources::{CoverageReport, Reading, Sensor, SensorKind, SensorReport};

use super::{badge, card, kv, notice, safe_text};

/// Missed check-ins before a sensor is shown as late.
pub const LATE_AFTER_MISSED: u64 = 3;
/// Missed check-ins before a sensor is shown as silent.
pub const SILENT_AFTER_MISSED: u64 = 5;
/// A sensor report older than this is history, not current state.
pub const STALE_REPORT_SECONDS: f64 = 300.0;
/// Most sensors drawn (BN-01 bounds enrollment at 64).
pub const MAX_SENSORS_SHOWN: usize = 64;
/// Most ranges / intervals listed per sensor.
pub const MAX_LISTED: usize = 8;

/// How a sensor looks from the manager's side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Liveness {
    /// Heard from recently.
    Reporting,
    /// Answering, but its log position has not moved during a test.
    Stalled,
    /// Missed several check-ins.
    Late,
    /// Missed many check-ins.
    Silent,
    /// Never heard from, or the clocks disagree.
    Unknown,
}

impl Liveness {
    /// Display tone.
    pub const fn tone(self) -> Tone {
        match self {
            Liveness::Reporting => Tone::Ok,
            Liveness::Stalled | Liveness::Late => Tone::Warn,
            Liveness::Silent => Tone::Bad,
            Liveness::Unknown => Tone::Unknown,
        }
    }

    /// Short word with a symbol, so colour is never the only signal.
    pub const fn label(self) -> &'static str {
        match self {
            Liveness::Reporting => "Reporting",
            Liveness::Stalled => "Stuck",
            Liveness::Late => "Late",
            Liveness::Silent => "Silent",
            Liveness::Unknown => "Unknown",
        }
    }
}

/// Classify one sensor at manager time `now`.
pub fn assess(sensor: &Sensor, now: f64) -> Liveness {
    let Some(seen) = sensor.last_seen.filter(|t| t.is_finite()) else { return Liveness::Unknown };
    let interval = f64::from(sensor.heartbeat_seconds);
    if interval < 1.0 || !now.is_finite() {
        return Liveness::Unknown;
    }
    let age = now - seen;
    // Slightly ahead is clock jitter; far ahead means the clocks disagree.
    if age < -5.0 {
        return Liveness::Unknown;
    }
    let missed = (age.max(0.0) / interval).floor() as u64;
    if missed >= SILENT_AFTER_MISSED {
        Liveness::Silent
    } else if missed >= LATE_AFTER_MISSED {
        Liveness::Late
    } else if sensor.reported_stalled {
        Liveness::Stalled
    } else {
        Liveness::Reporting
    }
}

/// Whether a sensor has recorded loss that still matters (ongoing, or gaps).
pub fn has_loss(sensor: &Sensor) -> bool {
    !sensor.missing_ranges.is_empty()
        || sensor.ranges_truncated
        || sensor.intervals_truncated
        || sensor.loss_intervals.iter().any(|i| i.ended.is_none())
}

/// Whether the report itself is too old to describe the present.
pub fn report_is_stale(report: &SensorReport, now: f64) -> bool {
    !report.generated_at.is_finite() || now - report.generated_at > STALE_REPORT_SECONDS
}

/// Counts across a report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// All sensors.
    pub total: usize,
    /// Reporting.
    pub reporting: usize,
    /// Stuck.
    pub stalled: usize,
    /// Late.
    pub late: usize,
    /// Silent.
    pub silent: usize,
    /// Unknown.
    pub unknown: usize,
    /// With recorded loss.
    pub with_loss: usize,
}

/// Tally a report.
pub fn tally(report: &SensorReport, now: f64) -> Tally {
    let mut t = Tally { total: report.sensors.len(), ..Tally::default() };
    for s in &report.sensors {
        match assess(s, now) {
            Liveness::Reporting => t.reporting += 1,
            Liveness::Stalled => t.stalled += 1,
            Liveness::Late => t.late += 1,
            Liveness::Silent => t.silent += 1,
            Liveness::Unknown => t.unknown += 1,
        }
        if has_loss(s) {
            t.with_loss += 1;
        }
    }
    t
}

fn when(t: Option<f64>, now: f64) -> String {
    match t.filter(|t| t.is_finite()) {
        Some(t) => format!("{} ({})", format_age(Some(now - t)), format_time(Some(t))),
        None => "Never".to_owned(),
    }
}

fn range_text(first: u64, last: u64) -> String {
    if first == last {
        format!("#{first}")
    } else {
        format!("#{first}–#{last} ({} events)", last.saturating_sub(first).saturating_add(1))
    }
}

fn sensor_card(index: usize, s: &Sensor, now: f64) -> Markup {
    let live = assess(s, now);
    let interval = u64::from(s.heartbeat_seconds);
    let detail = match live {
        Liveness::Reporting => "Checking in on time.".to_owned(),
        Liveness::Stalled => {
            "Answering, but what it reads has not moved during a known test. Quiet logs alone do not mean this.".to_owned()
        }
        Liveness::Late | Liveness::Silent => {
            let missed = s
                .last_seen
                .map_or(0, |t| ((now - t).max(0.0) / f64::from(s.heartbeat_seconds.max(1))).floor() as u64);
            format!("Missed about {missed} check-ins. This does not say why; the sensor, the computer or the link may be down.")
        }
        Liveness::Unknown => {
            if s.last_seen.is_none() {
                "Never heard from, so its state is unknown.".to_owned()
            } else {
                "The sensor's clock and the manager's disagree, so lateness cannot be judged.".to_owned()
            }
        }
    };
    let kind = match s.kind {
        SensorKind::Endpoint => "Software on a computer",
        SensorKind::Network => "Watching the network",
    };
    let identity = if s.identity_authenticated {
        "Connection verified"
    } else {
        "Connection not verified. Its name is only a claim."
    };
    let counts = match s.counts {
        Some(c) => format!("{} accepted · {} rejected · {} dropped", c.accepted, c.rejected, c.dropped),
        None => "Unknown (no counts reported)".to_owned(),
    };
    let rows = vec![
        ("Last heard from", html! { (when(s.last_seen, now)) }),
        ("Should check in every", html! { (interval) " s" }),
        ("What it is", html! { (kind) }),
        ("Identity", html! { (identity) }),
        ("Lifetime totals", html! { (counts) " " span.fine { "(these never go down)" } }),
    ];
    let (label, host) = (safe_text(&s.label, 60), safe_text(&s.host, 120));
    html! {
        article.host id=(format!("sensor-{index}")) aria-label=(format!("Sensor {}", index + 1)) {
            // Wave 30E: the label and the machine's host each titled, when long, from its own
            // bounded value.
            header.host-head title=[super::long_name(&label)] {
                h3 { (label) }
                (badge(live.tone(), live.label()))
            }
            p.host-name title=[super::long_name(&host)] { (host) }
            p { (detail) }
            (kv(rows))
            (loss_block(s))
        }
    }
}

fn loss_block(s: &Sensor) -> Markup {
    if !has_loss(s) && s.loss_intervals.is_empty() {
        return html! { p.fine { "No lost events recorded for this sensor." } };
    }
    let shown_ranges = s.missing_ranges.iter().take(MAX_LISTED);
    let more_ranges = s.missing_ranges.len().saturating_sub(MAX_LISTED);
    let shown_intervals = s.loss_intervals.iter().take(MAX_LISTED);
    let more_intervals = s.loss_intervals.len().saturating_sub(MAX_LISTED);
    html! {
        section.loss aria-label="Lost events" {
            h4 { "Gaps and lost events" }
            @if !s.missing_ranges.is_empty() {
                p { "Events the manager never received:" }
                ul { @for r in shown_ranges { li { (range_text(r.first, r.last)) } } }
                @if more_ranges > 0 { p.fine { (more_ranges) " more ranges not listed." } }
            }
            @if s.ranges_truncated { p.notice.tone-warn { (crate::views::mark(crate::logic::Tone::Warn)) "There are more missing ranges than this sensor can list. The real loss is larger than shown." } }
            @if !s.loss_intervals.is_empty() {
                p { "Periods with loss:" }
                ul { @for i in shown_intervals { li {
                    (format_time(Some(i.started)))
                    @if let Some(e) = i.ended { " to " (format_time(Some(e))) } @else { " – " strong { "still going" } }
                    @if let Some(n) = i.events_lost { ", " (n) " events lost" } @else { ", amount unknown" }
                } } }
                @if more_intervals > 0 { p.fine { (more_intervals) " more periods not listed." } }
            }
            @if s.intervals_truncated { p.notice.tone-warn { (crate::views::mark(crate::logic::Tone::Warn)) "More loss periods happened than can be listed." } }
            p.fine { "Past loss stays on record. Recovery does not erase it." }
        }
    }
}

pub(crate) fn coverage_card(coverage: &Reading<CoverageReport>) -> Markup {
    let body = match coverage {
        Reading::Unavailable(why) => html! {
            (notice(Tone::Unknown, "Detection coverage is unknown.", why.plain()))
            p { "Until the rule list is connected, nothing here counts as covered." }
        },
        Reading::Available(c) => {
            let n = &c.counts;
            html! {
                p { strong { (n.implemented + n.adapter) } " of " strong { (n.total()) } " listed detections are written and tested on local sample data." }
                div.stats {
                    (super::stat("Written and tested", &n.implemented.to_string(), Some("numbered rules"), Some(Tone::Info), None))
                    (super::stat("Adapter signatures", &n.adapter.to_string(), Some("not numbered rules"), Some(Tone::Info), None))
                    (super::stat("Blocked", &n.blocked.to_string(), Some("cannot be written yet"), Some(if n.blocked > 0 { Tone::Warn } else { Tone::Info }), None))
                    (super::stat("Not written yet", &n.not_yet.to_string(), Some("no detection"), Some(if n.not_yet > 0 { Tone::Warn } else { Tone::Info }), None))
                }
                @if n.other > 0 { p.notice.tone-warn { (crate::views::mark(crate::logic::Tone::Warn)) (n.other) " entries have a status this console does not recognise. They are counted, not hidden." } }
                @if c.summary_mismatch { p.notice.tone-warn { (crate::views::mark(crate::logic::Tone::Warn)) "The census file's own totals do not match its rule list. The counts above come from the list." } }
                (kv(vec![
                    ("Switched on", html! { "Unknown. No live rule list is connected." }),
                    ("Seen working on real traffic", html! { "Unknown. Written and tested is not the same as working here." }),
                ]))
                @if !c.limitations.is_empty() {
                    h4 { "Limits recorded with the census" }
                    ul { @for l in &c.limitations { li { (safe_text(l, 400)) } } }
                }
                @if !c.source_sha256.is_empty() { p.fine { "Census built from source " code { (&c.source_sha256) } } }
            }
        }
    };
    html! { div id="coverage" { (card("Detection coverage", Some("What the product can recognise"), body)) } }
}

/// The sensors-and-coverage page body.
pub fn render_sensors(sensors: &Reading<SensorReport>, coverage: &Reading<CoverageReport>, now: f64) -> Markup {
    let list = match sensors {
        Reading::Unavailable(why) => card(
            "Sensors",
            Some("Who is watching, and are they reporting?"),
            html! {
                (notice(Tone::Unknown, "Sensor state is unknown.", why.plain()))
                p { "An empty page is not a healthy page. Nothing is shown as reporting without a report." }
            },
        ),
        Reading::Available(report) => {
            let t = tally(report, now);
            let stale = report_is_stale(report, now);
            html! {
                (card("Sensors", Some("Who is watching, and are they reporting?"), html! {
                    @if report.sensors.is_empty() {
                        (notice(Tone::Unknown, "No sensors in this report.", "That is not the same as everything being fine."))
                    } @else {
                        p {
                            strong { (t.reporting) } " of " strong { (t.total) } " reporting"
                            @if t.late + t.silent + t.stalled > 0 { ", " strong { (t.late + t.silent + t.stalled) } " need a look" }
                            @if t.unknown > 0 { ", " strong { (t.unknown) } " unknown" }
                            "."
                        }
                    }
                    @if stale { (notice(Tone::Warn, "This report is old.", &format!("Produced {}. Treat it as history.", format_age(Some(now - report.generated_at))))) }
                    p.fine { "Each sensor reports on itself. A computer that has been taken over could still say it is fine. \"Last heard from\" uses the manager's clock." }
                }))
                @for (i, s) in report.sensors.iter().take(MAX_SENSORS_SHOWN).enumerate() { (sensor_card(i, s, now)) }
                @if report.sensors.len() > MAX_SENSORS_SHOWN {
                    p.notice.tone-warn { (crate::views::mark(crate::logic::Tone::Warn)) (report.sensors.len() - MAX_SENSORS_SHOWN) " more sensors are not shown." }
                }
            }
        }
    };
    html! { (list) (coverage_card(coverage)) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::FixtureSensors;
    use crate::sources::{LossInterval, MissingRange, SensorSource, Why};

    fn sensor(last_seen: Option<f64>) -> Sensor {
        let mut s = match FixtureSensors::all_healthy().sensors(1000.0) {
            Reading::Available(r) => r.sensors.into_iter().next().unwrap(),
            _ => unreachable!(),
        };
        s.last_seen = last_seen;
        s
    }

    #[test]
    fn liveness_thresholds_follow_missed_check_ins() {
        let now = 10_000.0;
        assert_eq!(assess(&sensor(Some(now - 10.0)), now), Liveness::Reporting);
        assert_eq!(assess(&sensor(Some(now - 179.0)), now), Liveness::Reporting);
        assert_eq!(assess(&sensor(Some(now - 180.0)), now), Liveness::Late);
        assert_eq!(assess(&sensor(Some(now - 299.0)), now), Liveness::Late);
        assert_eq!(assess(&sensor(Some(now - 300.0)), now), Liveness::Silent);
        assert_eq!(assess(&sensor(None), now), Liveness::Unknown);
        // Far in the future: clocks disagree, not "fresh".
        assert_eq!(assess(&sensor(Some(now + 3600.0)), now), Liveness::Unknown);
        let mut zero = sensor(Some(now));
        zero.heartbeat_seconds = 0;
        assert_eq!(assess(&zero, now), Liveness::Unknown);
        let mut stuck = sensor(Some(now - 5.0));
        stuck.reported_stalled = true;
        assert_eq!(assess(&stuck, now), Liveness::Stalled);
        let mut nan = sensor(Some(f64::NAN));
        nan.heartbeat_seconds = 60;
        assert_eq!(assess(&nan, now), Liveness::Unknown);
    }

    #[test]
    fn loss_is_open_when_gaps_or_ongoing_intervals_exist() {
        let mut s = sensor(Some(1.0));
        assert!(!has_loss(&s));
        s.missing_ranges.push(MissingRange { first: 5, last: 9 });
        assert!(has_loss(&s));
        s.missing_ranges.clear();
        s.loss_intervals.push(LossInterval { started: 1.0, ended: Some(2.0), events_lost: Some(3) });
        assert!(!has_loss(&s));
        s.loss_intervals.push(LossInterval { started: 3.0, ended: None, events_lost: None });
        assert!(has_loss(&s));
        s.loss_intervals.clear();
        s.ranges_truncated = true;
        assert!(has_loss(&s));
    }

    #[test]
    fn demo_page_shows_each_state_gaps_and_intervals() {
        let now = 100_000.0;
        let report = FixtureSensors::demo().sensors(now);
        let html = render_sensors(&report, &Reading::Unavailable(Why::NotWired), now).into_string();
        for expected in [
            "Reporting", "Late", "Silent", "Unknown", "#1204–#1219 (16 events)", "#1301", "still going",
            "17 events lost", "Never heard from", "Connection not verified", "never go down", "Detection coverage is unknown",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
        assert!(!html.contains("tone-ok\"><span class=\"mark mark-bad"), "silent must not be green");
    }

    #[test]
    fn unavailable_sensors_are_unknown_never_green() {
        let html = render_sensors(&Reading::Unavailable(Why::NotWired), &Reading::Unavailable(Why::NotWired), 1.0)
            .into_string();
        assert!(html.contains("Sensor state is unknown."));
        assert!(!html.contains("tone-ok"));
        assert!(!html.contains("Reporting"));
        let empty = Reading::Available(SensorReport { generated_at: 1.0, sensors: vec![] });
        let html = render_sensors(&empty, &Reading::Unavailable(Why::NotWired), 1.0).into_string();
        assert!(html.contains("not the same as everything being fine"));
        assert!(!html.contains("tone-ok"));
    }

    #[test]
    fn old_report_is_flagged() {
        let report = FixtureSensors::all_healthy().generated_ago(STALE_REPORT_SECONDS + 1.0).sensors(5_000.0);
        let html = render_sensors(&report, &Reading::Unavailable(Why::NotWired), 5_000.0).into_string();
        assert!(html.contains("This report is old."));
    }

    #[test]
    fn hostile_sensor_text_is_escaped_and_defanged() {
        let mut s = sensor(Some(9_990.0));
        s.label = "<script>alert(1)</script>".into();
        s.host = "evil\u{1b}[31m\u{202e}gnp.exe<img src=x onerror=alert(2)>".into();
        let report = Reading::Available(SensorReport { generated_at: 10_000.0, sensors: vec![s] });
        let html = render_sensors(&report, &Reading::Unavailable(Why::NotWired), 10_000.0).into_string();
        assert!(!html.contains("<script"));
        assert!(!html.contains("<img"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains('\u{1b}') && !html.contains('\u{202e}'));
    }

    #[test]
    fn long_lists_are_bounded_with_a_visible_note() {
        let mut s = sensor(Some(9_990.0));
        s.missing_ranges = (0..20).map(|i| MissingRange { first: i * 10, last: i * 10 + 1 }).collect();
        s.ranges_truncated = true;
        let report = Reading::Available(SensorReport { generated_at: 10_000.0, sensors: vec![s] });
        let html = render_sensors(&report, &Reading::Unavailable(Why::NotWired), 10_000.0).into_string();
        assert!(html.contains("12 more ranges not listed."));
        assert!(html.contains("real loss is larger than shown"));
    }

    #[test]
    fn coverage_counts_and_honest_limits_render() {
        let cov = crate::fixtures::FixtureCoverage::demo();
        let html = render_sensors(
            &Reading::Unavailable(Why::NotWired),
            &crate::sources::CoverageSource::coverage(&cov),
            1.0,
        )
        .into_string();
        for expected in ["14</strong> of <strong>24", "Written and tested", "Adapter signatures", "Blocked", "Not written yet",
            "Switched on", "Unknown. No live rule list is connected."] {
            assert!(html.contains(expected), "missing {expected}");
        }
        let mut mismatch = cov.0.clone();
        mismatch.summary_mismatch = true;
        mismatch.counts.other = 2;
        let html = render_sensors(&Reading::Unavailable(Why::NotWired), &Reading::Available(mismatch), 1.0).into_string();
        assert!(html.contains("do not match its rule list"));
        assert!(html.contains("2 entries have a status this console does not recognise"));
    }

    /// Wave 30E: a sensor's label and its machine's host are each on their own line; a long one
    /// is titled from its own bounded value.
    #[test]
    fn a_sensor_s_long_label_and_host_are_titled_from_their_own_values() {
        let mut s = sensor(Some(1000.0));
        s.label = "a-sensor-with-a-rather-long-label".into();
        s.host = "short.example".into();
        let html = sensor_card(0, &s, 1000.0).into_string();
        assert!(html.contains("<header class=\"host-head\" title=\"a-sensor-with-a-rather-long-label\"><h3>a-sensor-with-a-rather-long-label</h3>"), "{html}");
        assert!(html.contains("<p class=\"host-name\">short.example</p>"), "{html}");
    }
}
