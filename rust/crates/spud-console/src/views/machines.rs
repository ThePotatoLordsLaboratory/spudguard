//! The Machines page: every machine the site names, and whether its sensor is reporting
//! (`UI-DESIGN.md` section 3).
//!
//! Each sensor is read once, by [`super::sensor_state`], as every other page reads it, so this
//! page never calls a sensor fine that Today calls in trouble. Rules:
//!
//! - The manager's record has to be current. When it is missing, old or not readable, nothing is
//!   said to be reporting: every state is "Can't tell", and so is whether its sources work.
//! - What is not known is said to be not known: a number the manager did not give, whether a
//!   machine is protected, a sensor's build.
//! - Names come from the site and the manager's record and are shown through [`safe_text`].

use std::collections::BTreeMap;

use maud::{Markup, html};

use super::live::{device_failing_sources, device_health_note, device_last_delivered, device_shortened, device_state_note};
use super::sensor_state::{Fleet, NotSeeing, Reading, State, Trouble};
use super::charts::{self, FleetMarks};
use super::{badge, card, kv, long_name, notice, safe_text, stat};
use crate::live::{AgentDevices, AgentDevicesReading, Freshness, LiveDevice, LiveReading, LiveSourceReport, MachineLoad, Overview, not_read_words};
use crate::logic::{Tone, format_age, format_duration};
use crate::machines::SiteMachine;

/// What a state that cannot be judged is called.
pub const CANT_TELL: &str = "Can't tell";
/// The longest name drawn.
const NAME_CHARS: usize = 48;
/// Characters of a device id drawn (the whole of it is the element's title).
const DEVICE_CHARS: usize = 12;

/// What one machine's line says first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Reporting,
    Stale,
    Silent,
    Never,
    Fault,
    Held,
    Unknown,
}

impl Status {
    /// `current` is whether the manager's record is. A sensor that reads fine but has been quiet
    /// for more than half its silence limit is stale: nothing is wrong with it yet.
    fn of(r: &Reading<'_>, limit: Option<u64>, current: bool) -> Self {
        if !current {
            return Status::Unknown;
        }
        match &r.state {
            State::Held => Status::Held,
            State::NotSeeing(NotSeeing::NeverDelivered) => Status::Never,
            State::NotSeeing(NotSeeing::Silent(_)) => Status::Silent,
            State::NotSeeing(NotSeeing::Holes) | State::PartlyFailing => Status::Fault,
            State::Unknown(_) => Status::Unknown,
            State::Fine if limit.zip(r.device.silent_seconds).is_some_and(|(limit, silent)| silent > limit / 2) => Status::Stale,
            State::Fine => Status::Reporting,
        }
    }

    const fn words(self) -> (Tone, &'static str) {
        match self {
            Status::Reporting => (Tone::Ok, "Reporting"),
            Status::Stale => (Tone::Warn, "Stale"),
            Status::Silent => (Tone::Bad, "Silent"),
            Status::Never => (Tone::Bad, "Never reported"),
            Status::Fault => (Tone::Bad, "Fault"),
            Status::Held => (Tone::Info, "Held back on purpose"),
            Status::Unknown => (Tone::Unknown, CANT_TELL),
        }
    }

    /// The worst first.
    const fn order(self) -> u8 {
        match self {
            Status::Silent | Status::Never => 0,
            Status::Fault => 1,
            Status::Unknown => 2,
            Status::Stale => 3,
            Status::Reporting => 4,
            Status::Held => 5,
        }
    }
}

/// What the page shows besides the manager's list: what each sensor used when it last reported,
/// and the fold that writes out the commands for one more sensor.
#[derive(Clone, Default)]
pub struct Extras<'a> {
    /// Whether the meters and their legend are drawn at all.
    pub meters: bool,
    /// What each sensor used; `None` when the manager does not count it.
    pub loads: Option<&'a [MachineLoad]>,
    /// The "Add a sensor" fold, already drawn.
    pub add: Option<Markup>,
    /// The black boxes' card ([`super::blackbox::storage_card`]), already drawn.
    pub blackbox: Option<Markup>,
    /// A single validated snapshot of the fleet plan, with optional admin controls.
    pub budgets: Option<super::resources::Budgets<'a>>,
    /// The machines a quarantine lease still holds (Wave 36A / Wave 57): the machine's name, lease
    /// id, and exact state badge `(label, tone)` from `views::quarantine::lease_state`.
    pub quarantined: Option<&'a [(String, String, &'static str, Tone)]>,
}

/// How many sensors are in each state, for the charts of them: the same reading this page
/// makes. `None` when the manager's record or its list of sensors cannot be read. A sensor the
/// site holds back on purpose is not counted; one whose state cannot be judged is unknown.
pub fn fleet_marks(health: &LiveReading<Overview>) -> Option<FleetMarks> {
    // The one projection the strips share (Wave 31): the same statuses, held left out.
    let p = fleet_projection(health, 0)?;
    let [ok, look, bad, unknown] = p.counts;
    Some(FleetMarks { ok, look, bad, unknown: unknown.saturating_add(p.not_shown) })
}

/// One watched sensor as the fleet's strips draw it (Wave 31): its name, its status in words,
/// how long it has been quiet, and for how long a moving mark of it would still be true.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SensorPulse {
    /// Its name, bounded and made safe; "Unnamed machine" when it has none.
    pub name: String,
    /// Its status's tone.
    pub tone: Tone,
    /// Its status's words, as the cards say them.
    pub words: &'static str,
    /// Seconds since it last delivered, as the manager reports it.
    pub silent_seconds: Option<u64>,
    /// How many more seconds its check-in is recent: only for a reporting sensor quiet for at most
    /// half its silence limit, on a current record, and bounded by both. `None`: draw it still.
    pub moving_for: Option<u64>,
}

/// The fleet as one projection (Wave 31), shared by the Machines strip and, later, the sensor
/// topology: the same reading, statuses and order as the cards. Held sensors are counted apart,
/// never as watched; a sensor whose state cannot be judged is "Can't tell".
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FleetProjection {
    /// The watched sensors, the worst first, at most the number asked for.
    pub sensors: Vec<SensorPulse>,
    /// Watched sensors past that number.
    pub omitted: u64,
    /// Named sensors the manager's record does not show.
    pub not_shown: u64,
    /// Sensors held back on purpose.
    pub held: u64,
    /// Whether states are judged at all (a current record, its own list read, a silence limit).
    pub judged: bool,
    /// The states counted over every watched sensor: reporting, stale, silent or never or fault,
    /// can't tell.
    pub counts: [u64; 4],
}

/// The projection of the manager's record, with at most `max` sensors listed. `None` when the
/// record or its list of sensors cannot be read.
pub(crate) fn fleet_projection(health: &LiveReading<Overview>, max: usize) -> Option<FleetProjection> {
    let LiveReading::Available(o) = health else { return None };
    let AgentDevicesReading::Reported(d) = &o.agent_devices else { return None };
    project(o, d, max)
}

fn project(o: &Overview, d: &AgentDevices, max: usize) -> Option<FleetProjection> {
    let named = d.named.as_deref()?;
    let limit = d.silent_after_seconds;
    let judged = o.is_live() && d.health_error.is_none() && limit.is_some();
    // The record's own time left: a moving mark never outlives the record it came from.
    let record_left = match o.freshness {
        Freshness::Fresh { age } if judged && age.is_finite() && age >= 0.0 => {
            let left = crate::live::STALE_AFTER_SECONDS - age;
            (left.is_finite() && left >= 0.0).then(|| left.floor() as u64)
        }
        _ => None,
    };
    let fleet = Fleet::read(limit, named, d.named_not_shown, o.notes.watch_totals);
    let mut all: Vec<(Status, SensorPulse)> = fleet
        .readings
        .iter()
        .map(|r| {
            let status = Status::of(r, limit, judged);
            let (tone, words) = status.words();
            let silent = r.device.silent_seconds;
            let moving_for = match (status, limit, silent, record_left) {
                (Status::Reporting, Some(limit), Some(s), Some(left)) if s <= limit / 2 => Some((limit / 2 - s).min(left)),
                _ => None,
            };
            let name = r.device.name.as_deref().map_or_else(|| "Unnamed machine".to_owned(), |n| safe_text(n, NAME_CHARS));
            (status, SensorPulse { name, tone, words, silent_seconds: silent, moving_for })
        })
        .collect();
    all.sort_by_key(|(s, _)| s.order());
    let held = all.iter().filter(|(s, _)| *s == Status::Held).count() as u64;
    let watched: Vec<(Status, SensorPulse)> = all.into_iter().filter(|(s, _)| *s != Status::Held).collect();
    let mut counts = [0u64; 4];
    for (s, _) in &watched {
        let i = match s {
            Status::Reporting => 0,
            Status::Stale => 1,
            Status::Silent | Status::Never | Status::Fault => 2,
            Status::Unknown | Status::Held => 3,
        };
        if let Some(c) = counts.get_mut(i) {
            *c += 1;
        }
    }
    let omitted = watched.len().saturating_sub(max) as u64;
    let sensors = watched.into_iter().take(max).map(|(_, p)| p).collect();
    Some(FleetProjection { sensors, omitted, not_shown: d.named_not_shown, held, judged, counts })
}

/// Sensors the telemetry map on Traffic draws (Wave 31 pass 2); the rest are counted.
const TOPOLOGY_SENSORS: usize = super::traffic::MAX_FLOW_ROWS;

/// The enrolled sensors' telemetry on Traffic (Wave 31 pass 2): each watched sensor to the
/// manager, the only direction there is, in uniform weight, with its status and the time since it
/// reported. A lane moves only for a sensor the fleet projection says is recently heard from on a
/// current record, for as long as both stay recent. Says nothing of the sensors' own traffic: no
/// service, address, rate, flag or flow count. Also whether the drawing is of a current record
/// (the timed page reloads only then).
pub(crate) fn sensor_topology(health: &LiveReading<Overview>) -> (Markup, bool) {
    use super::traffic::{FlowEnd, FlowMap, FlowRow, FlowSource, FlowWeight, flow_map};
    let head = html! { h2 id="sensor-topology-h" { "Sensor telemetry" } };
    let unknown = |why: &str| html! {
        section.card.sensor-topology aria-labelledby="sensor-topology-h" {
            (head) p { (super::line_mark(Tone::Unknown)) (why) " Which sensors are checking in is not known, and nothing is drawn as current." }
        }
    };
    let p = match health {
        LiveReading::Busy => return (unknown("The manager was busy and its health record was not read."), false),
        LiveReading::Unavailable(_) => return (unknown("The manager's health record could not be read."), false),
        LiveReading::Available(_) => match fleet_projection(health, TOPOLOGY_SENSORS) {
            Some(p) => p,
            None => return (unknown("The manager's record does not list its sensors."), false),
        },
    };
    let rows: Vec<FlowRow> = p
        .sensors
        .iter()
        .map(|s| FlowRow {
            left: FlowEnd::words(s.name.clone()),
            right: FlowEnd::words("Manager"),
            value: s.words.to_owned(),
            weight: FlowWeight::Medium,
            alert: false,
            fresh_for: s.moving_for,
            stale: !p.judged || s.tone != Tone::Ok,
            note: Some(match (p.judged, s.silent_seconds) {
                (true, Some(q)) => format!("checked in {}", format_age(Some(q as f64))),
                (true, None) => "no check-in time reported".to_owned(),
                (false, _) => "record not current".to_owned(),
            }),
        })
        .collect();
    let [ok, stale, bad, unknown_n] = p.counts;
    let watched = ok.saturating_add(stale).saturating_add(bad).saturating_add(unknown_n);
    let mut more = Vec::new();
    if p.omitted > 0 { more.push(format!("{} more watched not drawn", p.omitted)); }
    if p.not_shown > 0 { more.push(format!("{} named but not in the manager's record", p.not_shown)); }
    if p.held > 0 { more.push(format!("{} held back, not counted", p.held)); }
    let map = FlowMap {
        source: FlowSource::SensorTelemetry,
        caption: format!("{} of {watched} watched sensors to the manager", rows.len()),
        coverage: if p.judged {
            "From the manager's current health record: each lane is a sensor's last check-in with the manager. It says nothing of the sensor's traffic, its destinations or its rates.".to_owned()
        } else {
            "The manager's health record is not current, so no check-in is drawn as current and nothing moves.".to_owned()
        },
        hub: "Check-ins",
        legend: None,
        rows,
        summary: (!more.is_empty()).then(|| format!("{}.", more.join(", "))),
        link_base: None,
        // Wave 32: every check-in goes to the one manager, drawn once, not once a row.
        sink: Some("SpudGuard manager"),
        fold_key: true,
    };
    let markup = html! {
        section.card.sensor-topology aria-labelledby="sensor-topology-h" {
            (head)
            p.small { span.num { (ok) } " reporting \u{b7} " span.num { (stale) } " stale \u{b7} " span.num { (bad) } " silent or faulty \u{b7} " span.num { (unknown_n) } " can't tell. Status comes from the manager, not from the black boxes." }
            (flow_map(&map))
        }
    };
    (markup, p.judged)
}

/// How many sensors the heartbeat strip lists before it says how many more there are.
const STRIP_SENSORS: usize = 24;

/// The measured use of the fleet against its plan, counted over the sensors that reported it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BudgetCounts {
    rss_over_target: u64,
    rss_over_ceiling: u64,
    cpu_over: u64,
    not_reported: u64,
}

/// The heartbeat and budget strip above the cards (Wave 31): each watched sensor's status in
/// words, a small beat only for a check-in recent enough to be true until it stops, and the
/// fleet's use against its targets in words. No history is drawn: there is none to draw.
fn heartbeat_strip(p: &FleetProjection, budgets: Option<(&super::resources::Budgets<'_>, BudgetCounts)>) -> Markup {
    let [ok, stale, bad, unknown] = p.counts;
    html! {
        div.heartbeat-strip role="group" aria-label="Fleet heartbeat and budget" {
            h2.hb-title { "Fleet heartbeat" }
            p.small {
                @if p.judged {
                    span.num { (ok) } " reporting \u{b7} " span.num { (stale) } " stale \u{b7} " span.num { (bad) } " silent or faulty \u{b7} " span.num { (unknown) } " can't tell"
                    @if p.held > 0 { " \u{b7} " span.num { (p.held) } " held back, not counted" }
                    ". A beat means a recent check-in, nothing more."
                } @else {
                    "The manager's record is not current, so no sensor is said to be reporting and nothing beats."
                }
            }
            ol.hb-cells {
                @for s in &p.sensors {
                    li class={ "hb-cell" @if let Some(c) = charts::fresh_class(s.moving_for) { " is-live " (c) } } {
                        span.beacon aria-hidden="true" {}
                        span.hb-name { (s.name) }
                        (badge(s.tone, s.words))
                        @if p.judged { @if let Some(q) = s.silent_seconds { span.hb-age { "checked in " (format_age(Some(q as f64))) } } }
                    }
                }
            }
            @if p.omitted > 0 || p.not_shown > 0 { p.small { (p.omitted.saturating_add(p.not_shown)) " more not listed here." } }
            @if let Some((b, counts)) = budgets {
                @let defaults = &b.plan.sensor_defaults;
                p.small.hb-budget {
                    "Budget: " (cores(defaults.cpu_cores)) " average core \u{b7} " (defaults.ram_target_mb) " MB target \u{b7} " (defaults.ram_ceiling_mb) " MB ceiling, combined with helpers. "
                    span.num { (counts.rss_over_target) } " over the memory target"
                    @if counts.rss_over_ceiling > 0 { " (" span.num { (counts.rss_over_ceiling) } " over the ceiling)" }
                    ", " span.num { (counts.cpu_over) } " over the CPU target"
                    @if counts.not_reported > 0 { ", " span.num { (counts.not_reported) } " not reported" }
                    "."
                }
            }
        }
    }
}

/// The page body.
pub fn render(
    health: &LiveReading<Overview>,
    source: &LiveReading<LiveSourceReport>,
    site: &LiveReading<Vec<SiteMachine>>,
    now: f64,
) -> Markup {
    render_with(health, source, site, now, &Extras::default())
}

/// [`render`], with the meters and the "Add a sensor" fold.
pub fn render_with(
    health: &LiveReading<Overview>,
    source: &LiveReading<LiveSourceReport>,
    site: &LiveReading<Vec<SiteMachine>>,
    now: f64,
    extras: &Extras<'_>,
) -> Markup {
    html! {
        @if extras.meters { div.dash { (page(health, source, site, now, extras)) @if let Some(b) = &extras.blackbox { (b) } @if let Some(add) = &extras.add { (add) } } }
        @else { (page(health, source, site, now, extras)) }
    }
}

/// What the marks of a meter mean: said once, above the machines.
fn legend(budgets: Option<&super::resources::Budgets<'_>>) -> Markup {
    let Some(budgets) = budgets else { return super::resources::unavailable() };
    let defaults = &budgets.plan.sensor_defaults;
    let cores = if defaults.cpu_cores == 0.5 { "half a core".to_owned() } else { format!("{} CPU cores", cores(defaults.cpu_cores)) };
    html! {
        div.key {
            ul.leg.inl {
                li { (charts::bullet_key_now()) span { "Now" } }
                li { (charts::bullet_key_limit()) span { "Fleet Defaults · Target: " (defaults.ram_target_mb) " MB, " (cores) " · " (defaults.blackbox_max_mib) " MiB Black Box" } }
                li { strong.protected { "Protected" } span { "its cases never close without you" } }
            }
            details.fold {
                summary { "What the marks mean" }
                div.fold-body {
                    ul.marks {
                        li { (badge(Tone::Ok, "Reporting")) span { "The sensor sent a record within half of its silence limit, and nothing it reads is failing." } }
                        li { (badge(Tone::Warn, "Stale")) span { "Quiet for more than half of the limit. Nothing is wrong with it yet." } }
                        li { (badge(Tone::Bad, "Silent")) span { "Nothing from it for longer than the limit. \u{201c}Never reported\u{201d} and \u{201c}Fault\u{201d} are drawn the same way: something it should see, it does not." } }
                        li { (badge(Tone::Unknown, CANT_TELL)) span { "The manager's record is missing or old, so no state is claimed." } }
                    }
                    p.small { "A meter's bar is what the sensor and its helpers used when it last reported. Each tick marks the target in that sensor’s plan. A bar past the tick exceeds the target. Service limits change only after an attended rollout. A dashed line means the manager does not report the figure." }
                }
            }
        }
    }
}

/// Thousandths of a core, as a sensor counts them. What is not a count is `None`.
fn millicores(c: f64) -> Option<i64> {
    (c.is_finite() && c >= 0.0).then(|| (c * 1000.0).round().min(i64::MAX as f64) as i64)
}

/// Cores to at most three decimal places, a sensor's millicore precision: "0", "0.001", "0.5",
/// "0.501", "1.5". Never rounded to a figure that would say less than the bar shows.
fn cores(c: f64) -> String {
    let milli = millicores(c).unwrap_or(0);
    if milli == 0 {
        return "0".to_owned();
    }
    let text = format!("{}.{:03}", milli / 1000, milli % 1000);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// "21.4 MB".
fn megabytes(bytes: u64) -> String {
    format!("{} MB", charts::num(bytes as f64 / 1_000_000.0))
}

/// The meters compare observations with the plan. The Black Box card separately
/// reports how much storage is actually installed.
fn meters(load: Option<&MachineLoad>, used: Option<u64>, budget: &spud_proto::host_resources::SensorHostBudget) -> Markup {
    let rss = load.and_then(|l| l.rss_bytes);
    // Drawn, said and compared at the sensor's millicore precision, so the words, the bar and
    // the mark never disagree (including for fractional-millicore targets like 0.4999).
    let cpu_milli = load.and_then(|l| l.cpu_cores).and_then(millicores);
    let cpu_target_milli = millicores(budget.cpu_cores);
    let cpu = cpu_milli.map(|m| m as f64 / 1000.0);
    let cpu_target = cpu_target_milli.map_or(budget.cpu_cores, |m| m as f64 / 1000.0);
    let cpu_over = cpu_milli.zip(cpu_target_milli).is_some_and(|(c, b)| c > b);
    let rss_words = rss.map_or_else(|| "not reported".to_owned(), megabytes);
    let cpu_words = cpu.map_or_else(|| "not reported".to_owned(), |c| format!("{} cores", cores(c)));
    let used_words = used.map_or_else(|| "not reported".to_owned(), |u| format!("{u} MiB"));
    let memory = format!("{rss_words} / {} MB target · {} MB ceiling", budget.ram_target_mb, budget.ram_ceiling_mb);
    let processor = format!("{cpu_words} / {} cores target{}", cores(cpu_target), if cpu_over { " · over target" } else { "" });
    let storage = format!("{used_words} / {} MiB", budget.blackbox_max_mib);
    html! {
        dl.mm {
            div {
                dt { "Memory" }
                dd {
                    (charts::bullet(rss.map(|b| b as f64), budget.ram_target_bytes() as f64, &format!("Memory: {memory}")))
                    span.small { (memory) }
                    @if rss.is_some_and(|b| b > budget.ram_ceiling_bytes()) { (badge(Tone::Bad, "Over ceiling")) }
                    @else if rss.is_some_and(|b| b > budget.ram_target_bytes()) { (badge(Tone::Warn, "Over target")) }
                }
            }
            div {
                dt { "CPU" }
                dd {
                    (charts::bullet(cpu, cpu_target, &format!("CPU: {processor}")))
                    span.small { (processor) }
                    @if cpu_over { (badge(Tone::Warn, "Over target")) }
                }
            }
            div.box-storage {
                dt { "Black Box storage" }
                dd {
                    (charts::bullet(used.map(|u| u as f64), f64::from(budget.blackbox_max_mib), &format!("Black Box storage: {storage}")))
                    span.small { (storage) }
                    @if used.is_some_and(|u| u > u64::from(budget.blackbox_max_mib)) { (badge(Tone::Warn, "Over budget")) }
                }
            }
        }
    }
}

fn page(
    health: &LiveReading<Overview>,
    source: &LiveReading<LiveSourceReport>,
    site: &LiveReading<Vec<SiteMachine>>,
    now: f64,
    extras: &Extras<'_>,
) -> Markup {
    let o = match health {
        LiveReading::Available(o) => o,
        LiveReading::Busy => return unknown("The manager's record could not be read just now.", "The manager was writing. Reload in a moment.", None),
        LiveReading::Unavailable(code) => {
            return unknown(&format!("The manager's record {}.", not_read_words(code)), "No sensor is known to be reporting, and none is known to have stopped.", Some(code));
        }
    };
    let devices = match &o.agent_devices {
        AgentDevicesReading::Reported(d) => d,
        AgentDevicesReading::Absent => {
            return unknown("The manager reports no sensors.", "Its sensor input is not set up, or this manager does not report it.", None);
        }
        AgentDevicesReading::Unreadable => {
            return unknown("The manager's list of sensors could not be read.", "It is there, but not in a form this console knows.", None);
        }
    };
    html! {
        @match o.freshness {
            Freshness::Fresh { .. } => {},
            Freshness::Stale { age } => (notice(Tone::Unknown, "Can't tell how the machines are now.", &format!("The manager's record is from {}. What it said then is below, and nothing is said to be reporting.", format_age(Some(age))))),
            Freshness::Unknown => (notice(Tone::Unknown, "Can't tell how the machines are now.", "The manager's record carries no time this console can use. Nothing is said to be reporting.")),
        }
        @if devices.health_error.is_some() {
            (notice(Tone::Unknown, "The manager could not read its own list of sensors.", "So their states are not known."))
        }
        (fleet_body(o, devices, source, site, now, extras))
    }
}

/// The page when there is nothing to list: every number is unknown.
fn unknown(title: &str, body: &str, code: Option<&str>) -> Markup {
    html! {
        (notice(Tone::Unknown, title, body))
        @if let Some(code) = code { p.fine { "Code: " code { (code) } } }
        (tiles([("Sensors reporting", None), ("Stale or silent", None), ("Gaps or faults", None), ("Protected machines", None)]))
    }
}

/// The four figures at the top; one with no value is "Can't tell".
fn tiles(figures: [(&str, Option<(Tone, String)>); 4]) -> Markup {
    html! {
        div.stats {
            @for (label, figure) in figures {
                @match figure {
                    Some((tone, value)) => (stat(label, &value, None, Some(tone), None)),
                    None => (stat(label, CANT_TELL, None, Some(Tone::Unknown), None)),
                }
            }
        }
    }
}

fn fleet_body(o: &Overview, d: &AgentDevices, source: &LiveReading<LiveSourceReport>, site: &LiveReading<Vec<SiteMachine>>, now: f64, extras: &Extras<'_>) -> Markup {
    let limit = d.silent_after_seconds;
    let Some(named) = d.named.as_deref() else {
        return unknown("The manager's list of machines could not be read.", "It is there, but not in a form this console knows.", None);
    };
    // Without a current record, the manager's device table and the silence limit, no state holds.
    let current = o.is_live() && d.health_error.is_none();
    let judged = current && limit.is_some();
    let fleet = Fleet::read(limit, named, d.named_not_shown, o.notes.watch_totals);
    let site_list: Option<&[SiteMachine]> = match site {
        LiveReading::Available(list) => Some(list),
        _ => None,
    };
    let stored: Option<BTreeMap<&str, &LiveDevice>> = match source {
        LiveReading::Available(LiveSourceReport { devices: LiveReading::Available(list), .. }) => Some(list.iter().map(|d| (d.device.as_str(), d)).collect()),
        _ => None,
    };
    let mut rows: Vec<Row<'_>> = fleet
        .readings
        .iter()
        .map(|reading| {
            let machine = reading.device.agent_id.as_deref().and_then(|id| site_list?.iter().find(|m| m.agent_id == id));
            let device = machine.and_then(|m| m.device.as_deref());
            let stored = device.and_then(|id| stored.as_ref()?.get(id).copied());
            Row { reading, status: Status::of(reading, limit, judged), machine, stored }
        })
        .collect();
    rows.sort_by_key(|r| r.status.order());

    let total = fleet.watched() as u64 + d.named_not_shown;
    let heard = fleet.heard(limit) as u64;
    let reporting = judged.then(|| {
        let tone = match (fleet.all_fine(), heard < total) {
            (true, _) => Tone::Ok,
            (false, true) => Tone::Bad,
            (false, false) => Tone::Warn,
        };
        (tone, format!("{heard} of {total}"))
    });
    let many = |n: u64, tone: Tone| (if n == 0 { Tone::Ok } else { tone }, n.to_string());
    let quiet = rows.iter().filter(|r| matches!(r.status, Status::Stale | Status::Silent | Status::Never)).count() as u64;
    let faults = rows.iter().filter(|r| r.faulty()).count() as u64 + fleet.holes_unnamed + fleet.readers_unnamed;
    // A count over a list that was cut, or with a fact missing, is not a count of them all.
    let whole = judged && d.named_not_shown == 0 && rows.iter().all(|r| r.status != Status::Unknown);
    let protected = site_list.and_then(|list| list.iter().map(|m| m.protected.map(u64::from)).try_fold(0u64, |sum, p| Some(sum + p?)));
    let held = fleet.held();
    // Wave 31: the strip above the cards, from the same reading; the fleet's use against its
    // plan counted at the meters' own precision.
    let projection = project(o, d, STRIP_SENSORS);
    let budget_counts = extras.budgets.as_ref().map(|b| {
        let mut c = BudgetCounts::default();
        for r in rows.iter().filter(|r| r.status != Status::Held) {
            let dev = r.reading.device;
            let Some(id) = dev.agent_id.as_deref().or(dev.name.as_deref()) else { continue };
            let budget = b.plan.effective_sensor_budget(id);
            let load = r.load(extras.loads);
            let rss = load.and_then(|l| l.rss_bytes);
            let cpu = load.and_then(|l| l.cpu_cores).and_then(millicores);
            if rss.is_none() && cpu.is_none() {
                c.not_reported += 1;
            }
            if rss.is_some_and(|x| x > budget.ram_target_bytes()) {
                c.rss_over_target += 1;
            }
            if rss.is_some_and(|x| x > budget.ram_ceiling_bytes()) {
                c.rss_over_ceiling += 1;
            }
            if cpu.zip(millicores(budget.cpu_cores)).is_some_and(|(x, t)| x > t) {
                c.cpu_over += 1;
            }
        }
        (b, c)
    });
    html! {
        (tiles([
            ("Sensors reporting", reporting),
            ("Stale or silent", judged.then(|| many(quiet, Tone::Bad)).filter(|_| whole || quiet > 0)),
            ("Gaps or faults", judged.then(|| many(faults, Tone::Bad)).filter(|_| (whole && fleet.totals_known && stored.is_some()) || faults > 0)),
            ("Protected machines", protected.map(|n| (Tone::Info, n.to_string()))),
        ]))
        @if held > 0 { p { (held) " more held back on purpose by the site's settings, so not counted as reporting or silent." } }
        @if let Some(n) = d.unnamed_devices.filter(|n| *n > 0) { p { (badge(Tone::Warn, "Not named")) " " (n) " more sending records that the site does not name. " a href="/source" { "Sensors and inputs" } " has the count." } }
        @if d.named_not_shown > 0 { p { (badge(Tone::Unknown, "List cut")) " " (d.named_not_shown) " more named machines are not shown here." } }
        @if fleet.holes_unnamed > 0 || fleet.readers_unnamed > 0 {
            p { (badge(Tone::Bad, "Not shown per machine")) " The manager counts " (fleet.holes_unnamed) " more with folders they cannot watch and " (fleet.readers_unnamed) " more with a root reader not working than the machines below show." }
        }
        @if site_list.is_none() { p { (badge(Tone::Unknown, "Not known")) " Which machines are protected could not be read." } }
        @let fine = html! {
            p.fine { "The manager does not report which build a sensor runs. "
                @if let Some(limit) = limit { "A sensor counts as silent after " (format_duration(Some(limit as f64))) " with nothing from it, and as stale after half of that." }
                @else { "How long a sensor may be quiet is not known." } }
        };
        @if let Some(p) = &projection { (heartbeat_strip(p, budget_counts)) }
        @if extras.meters {
            // A panel a machine: never a panel inside a panel.
            section aria-labelledby="machines-h" {
                h2 id="machines-h" { "Per-Sensor Budgets" }
                (legend(extras.budgets.as_ref()))
                @if rows.is_empty() { p { "The site names no machine." } }
                div.grid.mgrid { @for r in &rows { (r.render(limit, judged, site_list.is_some(), stored.is_some(), now, Some(r.budget(extras, &o.blackbox)), r.lease(extras))) } }
                (fine)
            }
        } @else {
            (card("The machines", None, html! {
                @if rows.is_empty() { p { "The site names no machine." } }
                @for r in &rows { (r.render(limit, judged, site_list.is_some(), stored.is_some(), now, None, r.lease(extras))) }
                (fine)
            }))
        }
    }
}

/// One machine: its sensor as the manager reports it, with what the site and the store say.
struct Row<'a> {
    reading: &'a Reading<'a>,
    status: Status,
    machine: Option<&'a SiteMachine>,
    stored: Option<&'a LiveDevice>,
}

impl Row<'_> {
    /// Something it should see, it does not, or records of it were lost.
    fn faulty(&self) -> bool {
        self.status != Status::Held
            && (self.status == Status::Fault || self.reading.holes || !self.reading.troubles.is_empty() || self.stored.is_some_and(|s| s.sequence_gaps > 0))
    }

    /// Why it has its status, in a sentence, where the words alone do not say.
    fn why(&self, limit: Option<u64>) -> Option<String> {
        let held_for = format_duration(limit.map(|l| l as f64));
        Some(match self.status {
            Status::Silent => format!("Nothing from it for longer than the limit of {held_for}."),
            Status::Never => format!("Named for longer than the limit of {held_for}, and it has never sent a record."),
            Status::Stale => format!("Quiet for more than half of the limit of {held_for}."),
            Status::Fault => self.reading.troubles.iter().map(trouble_words).next().unwrap_or("It has folders it cannot watch.").to_owned(),
            _ => return None,
        })
    }

    /// What its sensor used, when the manager counts that: found by the machine's name or its
    /// sensor's id.
    fn load<'l>(&self, loads: Option<&'l [MachineLoad]>) -> Option<&'l MachineLoad> {
        let d = self.reading.device;
        loads?.iter().find(|l| d.name.as_deref() == Some(l.machine.as_str()) || d.agent_id.as_deref() == Some(l.machine.as_str()))
    }

    /// The stable site ID keys a budget. Black Box reports carry the device ID,
    /// which the trusted site mapping binds to that same sensor.
    fn budget(&self, extras: &Extras<'_>, boxes: &crate::blackbox::BlackboxReading) -> Markup {
        let Some(budgets) = &extras.budgets else { return html! {} };
        let d = self.reading.device;
        let Some(id) = d.agent_id.as_deref().or(d.name.as_deref()) else {
            return html! { p.small { "Sensor ID unavailable. No budget could be matched." } };
        };
        let plan = &budgets.plan;
        let b = plan.effective_sensor_budget(id);
        let device = self.machine.and_then(|m| m.device.as_deref());
        let used = boxes.rows.iter().find(|r| device == Some(r.device.as_str())).and_then(|r| r.used_mib);
        let custom = plan.sensors.contains_key(id);
        html! {
            p.small.resource-source {
                (badge(Tone::Info, if custom { "Custom Override" } else { "Fleet Defaults" }))
                span { (b.worker_threads) (if b.worker_threads == 1 { " worker" } else { " workers" }) }
            }
            (meters(self.load(extras.loads), used, b))
            (super::resources::sensor_controls(budgets, id))
        }
    }

    /// The lease that still holds this machine, found by its name or its sensor's id, with its exact state badge.
    fn lease<'l>(&self, extras: &Extras<'l>) -> Option<(&'l str, &'static str, Tone)> {
        let d = self.reading.device;
        extras
            .quarantined?
            .iter()
            .find(|(host, _, _, _)| d.name.as_deref() == Some(host.as_str()) || d.agent_id.as_deref() == Some(host.as_str()))
            .map(|(_, lease, label, tone)| (lease.as_str(), *label, *tone))
    }

    #[allow(clippy::too_many_arguments)]
    fn render(&self, limit: Option<u64>, judged: bool, site_known: bool, stored_known: bool, now: f64, budget: Option<Markup>, lease: Option<(&str, &'static str, Tone)>) -> Markup {
        let d = self.reading.device;
        let (tone, words) = self.status.words();
        let name = d.name.as_deref().map(|n| safe_text(n, NAME_CHARS));
        let protected = self.machine.and_then(|m| m.protected);
        // A name the search would change is not linked: it would find other machines' cases.
        let cases = d.name.as_deref().filter(|n| crate::case_list::clean_search(n).as_deref() == Some(*n));
        html! {
            article.host.card[budget.is_some()].m[budget.is_some()].stale[budget.is_some() && self.status == Status::Stale] {
                // Wave 30E: a long name also titles its head, from the same bounded value.
                @let display_name = name.as_deref().unwrap_or("Unnamed machine");
                div.host-head title=[long_name(display_name)] {
                    h3 { (display_name) }
                    (badge(tone, words))
                    // Wave 36A / Wave 57: show the exact lease state badge so unconfirmed isolation
                    // is never mislabeled as confirmed "Quarantined".
                    @if let Some((lease_id, lease_label, lease_tone)) = lease.filter(|(l, _, _)| crate::bridges::is_action_id(l)) {
                        a.host-quarantine href={ "/settings?tab=actions#lease-" (lease_id) } { (badge(lease_tone, lease_label)) span.host-quarantine-link { "View lease" } }
                    }
                }
                @if protected == Some(true) { p { strong.protected { "Protected" } ": its cases never close without you." } }
                @if let Some(why) = self.why(limit) { p { (why) } }
                @if judged { (device_state_note(self.reading)) }
                @if let Some(budget) = budget { (budget) }
                (kv(vec![
                    ("Sensor id", html! { code { (d.agent_id.as_deref().map_or_else(|| "not given".to_owned(), |id| safe_text(id, 40))) } }),
                    ("Device id", match self.machine.and_then(|m| m.device.as_deref()) {
                        Some(id) => html! { code title=(safe_text(id, 128)) { (safe_text(&id.chars().take(DEVICE_CHARS).collect::<String>(), DEVICE_CHARS)) } },
                        None => html! { span.not-known { "Not known" } },
                    }),
                    ("Last check-in", html! { (device_last_delivered(d)) @if !judged { " when the record was written" } }),
                    ("Sources", if judged { device_failing_sources(d.health.as_ref()) } else { badge(Tone::Unknown, CANT_TELL) }),
                    ("Gaps", self.gaps(stored_known, now)),
                    ("Protected", match protected {
                        Some(true) => html! { "Yes" },
                        Some(false) => html! { "No" },
                        None => badge(Tone::Unknown, if site_known { "Not said" } else { "Not known" }),
                    }),
                    ("Build", html! { span.not-known { "Not reported" } }),
                ]))
                (device_health_note(d.health.as_ref()))
                (device_shortened(d))
                @if let Some(n) = cases { p.need-link { a href=(format!("/case-list?q={}", crate::case_list::encode(n))) { "Cases on " (safe_text(n, NAME_CHARS)) } } }
            }
        }
    }

    /// Records of it the manager knows it never received.
    fn gaps(&self, stored_known: bool, now: f64) -> Markup {
        match self.stored {
            Some(s) if s.sequence_gaps == 0 => html! { "None recorded" },
            Some(s) => html! {
                (badge(Tone::Warn, &format!("{} recorded", s.sequence_gaps)))
                ": records the manager never received. Newest record stored " (format_age(s.last_seen.map(|t| now - t))) "."
            },
            None if stored_known => html! { span.not-known { "Not known: no stored records found for it" } },
            None => html! { span.not-known { "Not known" } },
        }
    }
}

fn trouble_words(t: &Trouble) -> &'static str {
    match t {
        Trouble::FailingSources(_, _) => "It reports, but something it reads is failing.",
        Trouble::NotRecovered => "It reports, but says it has not recovered from a loss.",
        Trouble::Reader(_) => "It reports, but its root reader is not working.",
        Trouble::LossUnrecovered(_) => "It reports, but lost file changes it could not read again.",
        Trouble::ReReading => "It reports, and is reading its folders again after a loss.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{DemoLive, DemoState};
    use crate::live::{LiveSource, STALE_AFTER_SECONDS};
    use serde_json::{Value as Json, json};

    const NOW: f64 = 1_700_000_200.0;

    fn health(state: DemoState) -> Json {
        let LiveReading::Available(h) = DemoLive::new(NOW, state).health() else { panic!("no health") };
        h
    }

    fn page_at(health: &Json, state: DemoState, now: f64) -> String {
        let live = DemoLive::new(NOW, state);
        render(&LiveReading::Available(Overview::from_health(health, now)), &live.source(), &live.site_machines(), now).into_string()
    }

    fn page(health: &Json) -> String {
        page_at(health, DemoState::Quiet, NOW)
    }

    /// The figure under `label`.
    fn tile(html: &str, label: &str) -> String {
        let at = html.find(&format!("<dt>{label}</dt>")).unwrap_or_else(|| panic!("no tile {label}"));
        html[at..].split("</dd>").next().unwrap().to_owned()
    }

    /// The part of the page about the machine named `name`.
    fn machine(html: &str, name: &str) -> String {
        html.split("<article").find(|p| p.contains(&format!("<h3>{name}</h3>"))).unwrap_or_else(|| panic!("no machine {name}")).to_owned()
    }

    #[test]
    fn a_quiet_day_counts_every_sensor_and_names_the_protected_machine() {
        let html = page(&health(DemoState::Quiet));
        assert!(tile(&html, "Sensors reporting").contains("3 of 3"), "{html}");
        assert!(tile(&html, "Stale or silent").contains(">0<") || tile(&html, "Stale or silent").contains("0</span>"));
        assert!(tile(&html, "Protected machines").contains('1'));
        let files = machine(&html, "files.example");
        assert!(files.contains("Reporting") && files.contains("mark-ok"), "{files}");
        assert!(files.contains("<strong class=\"protected\">Protected</strong>"));
        assert!(files.contains("href=\"/case-list?q=files.example\""));
        assert!(!machine(&html, "printer.example").contains("strong class=\"protected\""));
        assert!(machine(&html, "desk.example").contains("1 recorded"), "a sequence gap is shown: {html}");
        assert!(!html.contains("<form"));
    }

    #[test]
    fn a_silent_machine_and_a_faulty_one_come_first_and_are_counted() {
        let html = page_at(&health(DemoState::Wrong), DemoState::Wrong, NOW);
        assert!(tile(&html, "Sensors reporting").contains("2 of 3"), "{html}");
        let printer = machine(&html, "printer.example");
        assert!(printer.contains("Silent") && printer.contains("mark-bad"), "{printer}");
        assert!(html.find("<h3>printer.example").unwrap() < html.find("<h3>files.example").unwrap());
        // Its detail was cut, so nothing is claimed of it.
        assert!(machine(&html, "files.example").contains(CANT_TELL));
        // Quiet for over half the limit is stale, not in trouble.
        let mut h = health(DemoState::Quiet);
        h["agent_devices"]["named"][1]["silent_seconds"] = json!(600);
        let html = page(&h);
        assert!(machine(&html, "desk.example").contains("Stale"));
        assert!(tile(&html, "Sensors reporting").contains("3 of 3"));
        assert!(tile(&html, "Stale or silent").contains('1'));
        // Held back on purpose is neither.
        h["agent_devices"]["named"][1]["held"] = json!("being_rebuilt");
        let html = page(&h);
        assert!(machine(&html, "desk.example").contains("Held back on purpose"));
        assert!(tile(&html, "Sensors reporting").contains("2 of 2"));
    }

    #[test]
    fn without_a_current_record_nothing_is_said_to_be_reporting() {
        let h = health(DemoState::Quiet);
        for now in [NOW + STALE_AFTER_SECONDS + 60.0, NOW - 86_400.0] {
            let html = page_at(&h, DemoState::Quiet, now);
            assert!(html.contains("Can&#39;t tell how") || html.contains("Can't tell how"), "{html}");
            assert!(tile(&html, "Sensors reporting").contains("mark-unknown"));
            assert!(!html.contains("mark-ok"), "{html}");
            assert!(!html.contains(">Reporting<"));
        }
        let live = DemoLive::new(NOW, DemoState::Quiet);
        for reading in [LiveReading::Busy, LiveReading::Unavailable("health_missing")] {
            let html = render(&reading, &live.source(), &live.site_machines(), NOW).into_string();
            assert!(!html.contains("mark-ok"), "{html}");
            assert_eq!(html.matches("stat-value").count(), 4);
        }
        // No silence limit, no list, or a list the manager could not read itself.
        for edit in [
            |h: &mut Json| h["agent_devices"]["silent_after_seconds"] = Json::Null,
            |h: &mut Json| h["agent_devices"]["named"] = json!("x"),
            |h: &mut Json| h["agent_devices"] = json!("x"),
            |h: &mut Json| h["agent_devices"] = Json::Null,
        ] {
            let mut h = health(DemoState::Quiet);
            edit(&mut h);
            let html = page(&h);
            assert!(tile(&html, "Sensors reporting").contains("mark-unknown"), "{html}");
            assert!(!html.contains(">Reporting<"));
        }
    }

    /// What the machine named `name` says of its sources.
    fn sources(html: &str, name: &str) -> String {
        let machine = machine(html, name);
        machine[machine.find("<dt>Sources</dt>").expect("a sources row")..].split("</dd>").next().unwrap().to_owned()
    }

    /// The machines are listed, and none is drawn with a tick, its sources included.
    fn assert_no_tick(html: &str) {
        assert!(!html.contains("mark-ok"), "{html}");
        for name in ["files.example", "desk.example", "printer.example"] {
            let sources = sources(html, name);
            assert!(sources.contains("mark-unknown") && sources.contains(CANT_TELL) && !sources.contains("failing"), "{name}: {sources}");
        }
    }

    #[test]
    fn a_stale_record_ticks_no_sources() {
        let h = health(DemoState::Quiet);
        // Current to the last second, then not.
        assert!(sources(&page_at(&h, DemoState::Quiet, NOW), "files.example").contains("mark-ok"));
        assert_no_tick(&page_at(&h, DemoState::Quiet, NOW + STALE_AFTER_SECONDS + 60.0));
    }

    #[test]
    fn a_record_from_the_future_ticks_no_sources() {
        assert_no_tick(&page_at(&health(DemoState::Quiet), DemoState::Quiet, NOW - 86_400.0));
    }

    #[test]
    fn without_a_silence_limit_no_sources_are_ticked() {
        let mut h = health(DemoState::Quiet);
        h["agent_devices"]["silent_after_seconds"] = Json::Null;
        assert_no_tick(&page(&h));
    }

    #[test]
    fn a_list_the_manager_could_not_read_ticks_no_sources() {
        let mut h = health(DemoState::Quiet);
        h["agent_devices"]["health_error"] = json!("agent_store_busy");
        assert_no_tick(&page(&h));
    }

    #[test]
    fn sources_left_out_of_a_report_are_not_ticked() {
        let mut h = health(DemoState::Quiet);
        h["agent_devices"]["named"][0]["health"]["sources_omitted"] = json!(2);
        let html = page(&h);
        let files = sources(&html, "files.example");
        assert!(files.contains("mark-unknown") && files.contains("0 failing") && files.contains("2 source(s) left out of the report"), "{files}");
        assert!(!machine(&html, "files.example").contains("mark-ok"), "{html}");
        assert!(sources(&html, "desk.example").contains("mark-ok"), "a full report still is: {html}");
        // From every machine: no tick on the page at all.
        for d in h["agent_devices"]["named"].as_array_mut().unwrap() {
            d["health"]["sources_omitted"] = json!(1);
        }
        let html = page(&h);
        assert!(!html.contains("mark-ok"), "{html}");
    }

    #[test]
    fn what_the_site_or_the_store_does_not_say_is_not_known() {
        let o = LiveReading::Available(Overview::from_health(&health(DemoState::Quiet), NOW));
        let html = render(&o, &LiveReading::Busy, &LiveReading::Unavailable("settings_not_supplied"), NOW).into_string();
        assert!(tile(&html, "Protected machines").contains("mark-unknown"));
        assert!(tile(&html, "Gaps or faults").contains("mark-unknown"));
        assert!(machine(&html, "files.example").contains("Not known"));
        // One machine whose protection is not said: no total is made up.
        let site = LiveReading::Available(vec![SiteMachine { agent_id: "001".into(), device: None, protected: None, role: None }]);
        assert!(tile(&render(&o, &LiveReading::Busy, &site, NOW).into_string(), "Protected machines").contains("mark-unknown"));
    }

    #[test]
    fn a_hostile_name_is_inert_and_has_no_misleading_link() {
        let mut h = health(DemoState::Quiet);
        h["agent_devices"]["named"][0]["name"] = json!("<script>x</script>\u{202e}a");
        h["agent_devices"]["named"][1]["name"] = json!("a & b");
        let html = page(&h);
        assert!(!html.contains("<script") && !html.contains('\u{202e}'));
        assert_eq!(html.matches("href=\"/case-list").count(), 2);
        assert!(html.contains("href=\"/case-list?q=a%20%26%20b\""), "{html}");
    }

    /// 28E-L2 and L3: a CPU meter says its figure to the sensor's millicore precision, calls the
    /// mark the target, and says "over target" exactly when the bar is past the mark.
    #[test]
    fn a_cpu_meter_says_millicores_and_over_target_as_its_bar_shows() {
        let budget = spud_proto::host_resources::SensorHostBudget::default();
        assert_eq!(budget.cpu_cores, 0.5);
        let load = |c: Option<f64>| MachineLoad { machine: "files.example".into(), rss_bytes: None, cpu_cores: c, protected: false };
        for (cpu, words, over) in [
            (None, "not reported / 0.5 cores target", false),
            (Some(0.0), "0 cores / 0.5 cores target", false),
            (Some(0.001), "0.001 cores / 0.5 cores target", false),
            (Some(0.499), "0.499 cores / 0.5 cores target", false),
            (Some(0.5), "0.5 cores / 0.5 cores target", false),
            (Some(0.501), "0.501 cores / 0.5 cores target · over target", true),
        ] {
            let html = meters(Some(&load(cpu)), None, &budget).into_string();
            assert!(html.contains(&format!("<span class=\"small\">{words}</span>")), "{cpu:?}: {html}");
            assert!(html.contains(&format!("aria-label=\"CPU: {words}\"")), "{cpu:?}: the spoken words are the shown ones");
            assert_eq!(html.contains("Over target</span>"), over, "{cpu:?}");
            assert_eq!(html.contains("bar past"), over, "{cpu:?}: the bar is past the mark exactly when the words say so");
        }
        assert_eq!((cores(0.0005), cores(1.5), cores(2.0), cores(0.25)), ("0.001".to_owned(), "1.5".to_owned(), "2".to_owned(), "0.25".to_owned()));
        // Fractional-millicore target (0.4999 rounds to 500 mcores): bar, words, and badge agree.
        let fractional = spud_proto::host_resources::SensorHostBudget { cpu_cores: 0.4999, ..budget };
        for (cpu, words, over) in [
            (Some(0.500), "0.5 cores / 0.5 cores target", false),
            (Some(0.501), "0.501 cores / 0.5 cores target · over target", true),
        ] {
            let html = meters(Some(&load(cpu)), None, &fractional).into_string();
            assert!(html.contains(&format!("<span class=\"small\">{words}</span>")), "{cpu:?}: {html}");
            assert_eq!(html.contains("Over target</span>"), over, "{cpu:?}");
            assert_eq!(html.contains("bar past"), over, "{cpu:?}: chart bar must match millicore target");
        }
    }

    #[test]
    fn the_legend_calls_the_fleet_defaults_targets() {
        let live = DemoLive::new(NOW, DemoState::Waiting);
        let budgets = super::super::resources::Budgets::read(&live, crate::views::desk::Desk::OFF, false).expect("the demo's plan");
        let html = legend(Some(&budgets)).into_string();
        assert!(html.contains("Fleet Defaults · Target: ") && !html.contains("Limit:"), "{html}");
    }

    /// Wave 30E: a machine's name is still a bare heading beside its status; a long one also
    /// titles its head, from the same bounded value, and a short one does not.
    #[test]
    fn a_machine_s_name_is_a_bare_heading_and_a_long_one_titles_its_head() {
        let html = page(&health(DemoState::Quiet));
        assert!(machine(&html, "files.example").contains("<div class=\"host-head\"><h3>files.example</h3><span class=\"status "), "{html}");
        const LONG: &str = "a-machine-with-a-rather-long-name.example";
        let long: Json = serde_json::from_str(&serde_json::to_string(&health(DemoState::Quiet)).unwrap().replace("files.example", LONG)).unwrap();
        let html = page(&long);
        assert!(machine(&html, LONG).contains(&format!("<div class=\"host-head\" title=\"{LONG}\"><h3>{LONG}</h3><span class=\"status ")), "{html}");
        assert_eq!(crate::views::long_name("twenty-four characters!!"), None);
        assert_eq!(crate::views::long_name("twenty-five characters!!!"), Some("twenty-five characters!!!"));
    }

    /// Wave 31: the heartbeat strip says each watched sensor's status in words, in the cards'
    /// order, beats only for a recent check-in on a current record, and says nothing is reporting
    /// on a record that is not current.
    #[test]
    fn the_heartbeat_strip_beats_only_for_a_recent_check_in() {
        let strip = |html: &str| html[html.find("<div class=\"heartbeat-strip\"").unwrap()..].split("</ol>").next().unwrap().to_owned();
        let quiet = strip(&page(&health(DemoState::Quiet)));
        assert!(quiet.contains("<span class=\"num\">3</span> reporting"), "{quiet}");
        assert_eq!(quiet.matches("<li class=\"hb-cell").count(), 3, "{quiet}");
        assert!(quiet.contains("is-live sg-fresh-") && quiet.contains("files.example"), "{quiet}");
        let wrong = strip(&page_at(&health(DemoState::Wrong), DemoState::Wrong, NOW));
        let silent = wrong.find("printer.example").unwrap();
        assert!(silent < wrong.find("desk.example").unwrap(), "the worst first: {wrong}");
        let printer = &wrong[wrong[..silent].rfind("<li").unwrap()..];
        assert!(printer.starts_with("<li class=\"hb-cell\">"), "a silent sensor never beats: {printer}");
        // Stale for more than half its limit: no beat.
        let mut h = health(DemoState::Quiet);
        h["agent_devices"]["named"][1]["silent_seconds"] = json!(600);
        let stale = strip(&page(&h));
        let desk = &stale[stale[..stale.find("desk.example").unwrap()].rfind("<li").unwrap()..];
        assert!(desk.starts_with("<li class=\"hb-cell\">") && desk.contains("Stale"), "{desk}");
        // Not current: nothing reports and nothing beats.
        let old = strip(&page_at(&health(DemoState::Quiet), DemoState::Quiet, NOW + STALE_AFTER_SECONDS + 60.0));
        assert!(!old.contains("is-live") && !old.contains("mark-ok") && old.contains("not current"), "{old}");
        // The projection keeps held sensors out of the watched count.
        h["agent_devices"]["named"][1]["held"] = json!("being_rebuilt");
        let p = fleet_projection(&LiveReading::Available(Overview::from_health(&h, NOW)), 6).unwrap();
        assert_eq!((p.held, p.sensors.len(), p.counts.iter().sum::<u64>()), (1, 2, 2));
        assert!(fleet_projection(&LiveReading::Busy, 6).is_none());
    }
}
