//! Resource plans shown separately from the last measured manager state.
//! The console renders reviewed text only. It cannot install a service limit.

use super::desk::{Desk, Draw};
use super::{badge, kv_text, notice};
use crate::live::{Freshness, LiveReading, LiveSource, Overview};
use crate::logic::{Tone, format_age};
use crate::resources::revision;
use maud::{Markup, html};
use spud_proto::host_resources::{
    HostResourcesConfig, ProgramHostResources, ResourcePreset, SensorHostBudget, ThreadMode, validate_host_id,
};

const SAVE: &str = "/settings/resources";
/// Where the program host's card is, with its fold open.
pub const HOST_ANCHOR: &str = "/settings?open=resources#host-resources";
/// Where the fleet's sensor defaults are, with their fold open.
pub const FLEET_ANCHOR: &str = "/settings?open=resources#fleet-resources";

/// One snapshot and digest for the whole page, including every sensor form.
#[derive(Clone)]
pub struct Budgets<'a> {
    pub(super) plan: HostResourcesConfig,
    editor: Option<(Draw<'a>, String)>,
}

impl<'a> Budgets<'a> {
    /// Never substitute defaults for an unreadable plan, or draw a form in a preview.
    pub(crate) fn read(source: &dyn LiveSource, desk: Desk<'a>, enabled: bool) -> Option<Self> {
        let LiveReading::Available(plan) = source.resource_plan() else { return None };
        plan.validate().ok()?;
        let editor = match desk.admin() {
            Some(draw @ Draw::Form(_)) if enabled => Some((draw, revision(&plan).ok()?)),
            _ => None,
        };
        Some(Self { plan, editor })
    }
}

fn preset_name(preset: ResourcePreset) -> &'static str {
    match preset {
        ResourcePreset::Lightweight => "Lightweight",
        ResourcePreset::Balanced => "Balanced",
        ResourcePreset::HighThroughput => "High Throughput",
        ResourcePreset::Custom => "Custom",
    }
}

fn mode(threads: ThreadMode) -> String {
    match threads {
        ThreadMode::Single => "Single".into(),
        ThreadMode::Auto => "Auto".into(),
        ThreadMode::Fixed(n) => format!("Fixed {n}"),
    }
}

fn cache(kib: u32) -> String {
    if kib.is_multiple_of(1024) { format!("{} MiB ({kib} KiB)", kib / 1024) } else { format!("{kib} KiB") }
}

/// Only a consistent, bounded manager report can describe an active runtime.
#[derive(serde::Deserialize)]
struct Report {
    preset: ResourcePreset,
    threads: ThreadMode,
    max_blocking_threads: u16,
    memory_budget_mib: u32,
    cpu_cores: f64,
    worker_threads: usize,
    multi_thread: bool,
    sqlite_cache_kib: u32,
    max_concurrent_ai_reviews: usize,
    ingest_batch_limit: usize,
}

impl Report {
    fn host(&self) -> ProgramHostResources {
        ProgramHostResources {
            preset: self.preset,
            threads: self.threads,
            max_blocking_threads: self.max_blocking_threads,
            memory_budget_mib: self.memory_budget_mib,
            cpu_cores: self.cpu_cores,
        }
    }

    fn read(source: &dyn LiveSource, now: f64) -> Option<(Self, Freshness)> {
        let LiveReading::Available(health) = source.health() else { return None };
        let report: Self = serde_json::from_value(health.get("host_resources")?.clone()).ok()?;
        let plan = report.host();
        plan.validate().ok()?;
        let workers = report.worker_threads;
        if workers != plan.resolve_worker_threads(workers)
            || (workers > 1) != report.multi_thread
            || report.sqlite_cache_kib != plan.sqlite_cache_size_kib()
            || report.max_concurrent_ai_reviews != plan.max_concurrent_ai_reviews_for(workers)
            || !(1..=2048).contains(&report.ingest_batch_limit)
        {
            return None;
        }
        Some((report, Overview::from_health(&health, now).freshness))
    }
}

fn report_card(report: Option<(Report, Freshness)>, planned: Option<ProgramHostResources>) -> Markup {
    let Some((r, freshness)) = report else {
        return html! { p.small { "Active worker count and power settings are unavailable. Check the manager’s health report." } };
    };
    let runtime = if r.multi_thread { "multi-threaded" } else { "single-threaded" };
    html! {
        div.ch {
            h3 { "Manager report" }
            @match freshness {
                Freshness::Fresh { age } => (badge(Tone::Ok, &format!("Live · {}", format_age(Some(age))))),
                Freshness::Stale { age } => (badge(Tone::Warn, &format!("Stale · {}", format_age(Some(age))))),
                Freshness::Unknown => (badge(Tone::Unknown, "Time unknown")),
            }
        }
        p.resource-summary {
            strong { (r.worker_threads) (if r.worker_threads == 1 { " worker" } else { " workers" }) }
            " · " (runtime) " · " (r.memory_budget_mib) " MiB RAM · " (r.cpu_cores) " CPU cores"
        }
        (kv_text(vec![
            ("Profile", format!("{} · {}", preset_name(r.preset), mode(r.threads))),
            ("SQLite cache", cache(r.sqlite_cache_kib)),
            ("Blocking threads", r.max_blocking_threads.to_string()),
            ("AI review capacity", r.max_concurrent_ai_reviews.to_string()),
            ("Ingest batch", format!("Up to {} records", r.ingest_batch_limit)),
        ]))
        @if matches!(freshness, Freshness::Fresh { .. }) && planned.is_some_and(|p| p != r.host()) {
            p.small { (badge(Tone::Warn, "Different plan")) " Check the service environment and restart after review to use the saved settings." }
        }
        p.small { "Review policy can further restrict concurrency. The manager currently runs one review at a time." }
    }
}

fn hidden(draw: Draw<'_>, rev: &str, scope: &str) -> Markup {
    html! { (draw.hidden("revision", rev)) (draw.hidden("scope", scope)) }
}

fn number(name: &str, label: &str, value: impl ToString, min: &str, max: &str) -> Markup {
    let (step, keys) = if name == "cpu_cores" { ("any", "decimal") } else { ("1", "numeric") };
    html! {
        label {
            span { (label) }
            input type="number" inputmode=(keys) name=(name) value=(value.to_string()) min=(min) max=(max) step=(step) required;
        }
    }
}

fn host_forms(host: ProgramHostResources, draw: Draw<'_>, rev: &str) -> Markup {
    let threads = match host.threads {
        ThreadMode::Single => "single".to_owned(),
        ThreadMode::Auto => "auto".to_owned(),
        ThreadMode::Fixed(n) => n.to_string(),
    };
    html! {
        details.fold {
            summary { "Change the program host plan" }
            div.fold-body {
                (draw.post(SAVE, html! {
                    (hidden(draw, rev, "preset"))
                    label {
                        span { "Preset" }
                        select name="preset" required {
                            option value="" selected[host.preset == ResourcePreset::Custom] { "Choose a preset" }
                            @for (word, preset) in [
                                ("lightweight", ResourcePreset::Lightweight), ("balanced", ResourcePreset::Balanced),
                                ("high_throughput", ResourcePreset::HighThroughput)
                            ] {
                                @let p = ProgramHostResources::from_preset(preset);
                                option value=(word) selected[host.preset == preset] {
                                    (preset_name(preset)) " · " (mode(p.threads)) " · " (p.memory_budget_mib) " MiB"
                                }
                            }
                        }
                    }
                    (draw.button("Save preset"))
                }))
                (draw.post(SAVE, html! {
                    (hidden(draw, rev, "program"))
                    fieldset {
                        legend { "Custom plan" }
                        div.resource-fields {
                            label {
                                span { "Workers (single, auto or 1–64)" }
                                input type="text" name="threads" value=(threads) required maxlength="6" spellcheck="false" autocapitalize="none";
                            }
                            (number("memory_budget_mib", "RAM in MiB (128–65536)", host.memory_budget_mib, "128", "65536"))
                            (number("cpu_cores", "CPU cores (0.25–64)", host.cpu_cores, "0.25", "64"))
                            (number("max_blocking_threads", "Blocking threads (2–128)", host.max_blocking_threads, "2", "128"))
                        }
                    }
                    (draw.main_button("Save custom plan"))
                }))
            }
        }
    }
}

fn planned(budgets: &Budgets<'_>) -> Markup {
    let host = budgets.plan.program_host;
    html! {
        h3 { "Planned settings" }
        (kv_text(vec![
            ("Profile", preset_name(host.preset).to_owned()),
            ("Worker mode", mode(host.threads)),
            ("RAM budget", format!("{} MiB", host.memory_budget_mib)),
            ("CPU budget", format!("{} cores", host.cpu_cores)),
            ("SQLite cache", cache(host.sqlite_cache_size_kib())),
            ("Blocking threads", host.max_blocking_threads.to_string()),
        ]))
        p.small { "Choose 128 MiB to 64 GiB of RAM and 0.25 to 64 CPU cores. Auto resolves the worker count on the program host." }
        @if let Some((draw, rev)) = &budgets.editor { (host_forms(host, *draw, rev)) }
        @if let Ok(text) = host.render_systemd_dropin("spudguard-shadow.service") {
            details.fold {
                summary { "Review the systemd drop-in" }
                div.fold-body {
                    p { "A restart applies the Tokio worker count. Service environment values take precedence over the saved plan." }
                    p { "Review and install the drop-in on one machine at a time. Run the command in the comment to reload systemd and apply the cgroup limits. Record the result." }
                    pre.cmd { code { (text) } }
                }
            }
        }
    }
}

fn sensor_form(b: &SensorHostBudget, draw: Draw<'_>, rev: &str, id: Option<&str>, custom: bool) -> Markup {
    let (scope, title, save) = if id.is_some() {
        ("sensor", "Edit sensor budget", "Save sensor budget")
    } else {
        ("fleet", "Edit fleet defaults", "Save fleet defaults")
    };
    html! {
        details.fold {
            summary { (title) }
            div.fold-body {
                (draw.post(SAVE, html! {
                    (hidden(draw, rev, scope))
                    @if let Some(id) = id { (draw.hidden("machine_id", id)) }
                    fieldset {
                        legend { (id.map_or_else(|| "Fleet defaults".to_owned(), |id| format!("Sensor {id}"))) }
                        div.resource-fields {
                            (number("ram_target_mb", "RAM target in MB (16–4096)", b.ram_target_mb, "16", "4096"))
                            (number("ram_ceiling_mb", "RAM ceiling in MB (target–8192)", b.ram_ceiling_mb, "16", "8192"))
                            (number("cpu_cores", "CPU cores (0.1–16)", b.cpu_cores, "0.1", "16"))
                            (number("blackbox_max_mib", "Black Box in MiB (1–10240)", b.blackbox_max_mib, "1", "10240"))
                            (number("worker_threads", "Worker threads (1–8)", b.worker_threads, "1", "8"))
                        }
                    }
                    (draw.main_button(save))
                }))
                @if let Some(id) = id && custom {
                    (draw.post(SAVE, html! {
                        (hidden(draw, rev, "reset"))
                        (draw.hidden("machine_id", id))
                        (draw.button("Reset to fleet defaults"))
                    }))
                }
            }
        }
    }
}

/// The title of the Settings page's fold of both cards.
pub const RESOURCES_TITLE: &str = "Resource limits \u{2014} Host power & fleet sensor defaults";

/// Both cards in one fold of the Settings page (Wave 30D), from the same validated plan and one
/// read of the manager report. Its line names the plan's preset and how many sensors have their
/// own budget, or that the plan could not be read. It opens when the page is asked for it, as the
/// page a saved change comes back to is (`?open=resources`).
pub(crate) fn settings_fold(source: &dyn LiveSource, desk: Desk<'_>, enabled: bool, now: f64) -> super::settings::FoldPart {
    let budgets = Budgets::read(source, desk, enabled);
    let (status, note) = match &budgets {
        Some(b) => {
            let custom = b.plan.sensors.len();
            let mut note = match custom {
                0 => "every sensor on the fleet defaults".to_owned(),
                1 => "1 sensor with its own budget".to_owned(),
                n => format!("{n} sensors with their own budget"),
            };
            if !enabled {
                note.push_str("; editing off");
            }
            (badge(Tone::Info, &format!("Plan: {}", preset_name(b.plan.program_host.preset))), Some(note))
        }
        None => (badge(Tone::Warn, "Plan unavailable"), None),
    };
    super::settings::FoldPart {
        fold: crate::settings::PageFold::Resources,
        title: RESOURCES_TITLE.to_owned(),
        status,
        note,
        open: false,
        body: settings_body(source, budgets, desk, enabled, now),
    }
}

fn settings_body(source: &dyn LiveSource, budgets: Option<Budgets<'_>>, desk: Desk<'_>, enabled: bool, now: f64) -> Markup {
    let report = Report::read(source, now);
    html! {
        section.card.resources id="host-resources" aria-labelledby="host-resources-h" {
            h2 id="host-resources-h" { "Program Host Power & Multi-Threading" }
            p { "Saving changes the plan only. All service and sensor changes require an attended rollout." }
            div.resource-compare {
                div { (report_card(report, budgets.as_ref().map(|b| b.plan.program_host))) }
                div {
                    @if let Some(budgets) = &budgets { (planned(budgets)) }
                    @else { (unavailable()) }
                }
            }
            @if enabled { (desk.admin_note(HOST_ANCHOR)) }
            @else { p.small { "Resource editing is off. Both the site and the console must allow it." } }
        }
        @if let Some(budgets) = &budgets {
            @let b = &budgets.plan.sensor_defaults;
            section.card.resources id="fleet-resources" aria-labelledby="fleet-resources-h" {
                h2 id="fleet-resources-h" { "Fleet Sensor Defaults" }
                p { "These budgets apply to every sensor without a custom override. RAM includes collection helpers." }
                (kv_text(vec![
                    ("RAM target / ceiling", format!("{} MB / {} MB", b.ram_target_mb, b.ram_ceiling_mb)),
                    ("CPU budget", format!("{} cores", b.cpu_cores)),
                    ("Black Box storage", format!("{} MiB", b.blackbox_max_mib)),
                    ("Worker threads", b.worker_threads.to_string()),
                ]))
                @if let Some((draw, rev)) = &budgets.editor { (sensor_form(b, *draw, rev, None, false)) }
                p.small { "Review individual sensor budgets on " a href="/machines" { "Machines" } "." }
            }
        }
    }
}

pub(super) fn unavailable() -> Markup {
    notice(Tone::Warn, "Resource plan unavailable.", "Check the private resource plan before changing any budgets.")
}

/// Text for one machine. Do not produce a configuration for a missing or invalid identity.
pub(super) fn sensor_controls(budgets: &Budgets<'_>, id: &str) -> Markup {
    if validate_host_id(id).is_err() {
        return html! { p.small { "A valid sensor ID is needed for rollout." } };
    }
    let budget = budgets.plan.effective_sensor_budget(id);
    html! {
        div.resources {
            @if let Some((draw, rev)) = &budgets.editor {
                (sensor_form(budget, *draw, rev, Some(id), budgets.plan.sensors.contains_key(id)))
            }
            @if let Ok(text) = budget.render_sensor_config_snippet(id) {
                details.fold {
                    summary { "Review sensor configuration and systemd drop-in" }
                    div.fold-body {
                        p { "Copy the sensor TOML and the service limits separately. Roll out to one machine at a time with an operator present. Record measured use and the reason for any increase." }
                        pre.cmd { code { (text) } }
                    }
                }
            }
        }
    }
}
