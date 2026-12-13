//! Inspect and edit private resource plans. No command here invokes systemd,
//! changes a running service or writes a sensor's configuration.

use crate::{
    error::{Result, ensure, rej},
    ops_cli::{Opts, parse, wants_apply},
};
use spud_proto::{
    Value,
    host_resources::{
        HostResourcesConfig, ProgramHostResources, ResourcePreset, SensorHostBudget, ThreadMode, validate_host_id,
    },
};
use spudd::site::SiteConfig;
use std::fmt::Write;

const HELP: &str = "\
spudctl resources COMMAND --state DIR [--site FILE]
  show [--json]
  set-host --preset lightweight|balanced|high-throughput|custom
  set-host [--threads single|auto|1..64] [--memory-mib 128..65536]
           [--cpu-cores 0.25..64] [--blocking-threads 2..128]
  set-sensor HOST-ID [--ram-target-mb 16..4096] [--ram-ceiling-mb 16..8192]
             [--cpu-cores 0.1..16] [--blackbox-mib 1..10240] [--threads 1..8]
  reset-sensor HOST-ID
  render-dropin --unit NAME | --sensor HOST-ID
Use absolute paths and the same private state directory and site file as the service.
Changes show the proposed plan by default. Add --apply to save or --plan to preview.
Show includes this process's environment overrides. They are never saved implicitly.
Restart for runtime changes. Review snippets and apply limits one machine at a time.";

const HOST_KEYS: &[&str] = &["threads", "memory-mib", "cpu-cores", "blocking-threads"];
const SENSOR_KEYS: &[&str] = &["ram-target-mb", "ram-ceiling-mb", "cpu-cores", "blackbox-mib", "threads"];

fn update<T: std::str::FromStr>(opts: &Opts, key: &str, dest: &mut T, code: &'static str) -> Result<()> {
    if let Some(raw) = opts.opt(key) {
        *dest = raw.parse().map_err(|_| rej(code))?;
    }
    Ok(())
}

fn set_host(host: &mut ProgramHostResources, opts: &Opts) -> Result<()> {
    let custom = HOST_KEYS.iter().any(|key| opts.opt(key).is_some());
    ensure(custom != opts.opt("preset").is_some(), "resource_preset_or_fields")?;
    if let Some(name) = opts.opt("preset") {
        *host = ProgramHostResources::from_preset(name.parse()?);
    } else {
        host.preset = ResourcePreset::Custom;
        update(opts, "threads", &mut host.threads, "program_worker_threads")?;
        update(opts, "memory-mib", &mut host.memory_budget_mib, "program_memory_budget_mib")?;
        update(opts, "cpu-cores", &mut host.cpu_cores, "program_cpu_cores")?;
        update(opts, "blocking-threads", &mut host.max_blocking_threads, "program_blocking_threads")?;
    }
    host.validate()?;
    Ok(())
}

fn set_sensor(plan: &mut HostResourcesConfig, id: &str, opts: &Opts) -> Result<()> {
    ensure(SENSOR_KEYS.iter().any(|key| opts.opt(key).is_some()), "resource_sensor_fields")?;
    let mut budget = *plan.effective_sensor_budget(id);
    update(opts, "ram-target-mb", &mut budget.ram_target_mb, "sensor_ram_target_mb")?;
    update(opts, "ram-ceiling-mb", &mut budget.ram_ceiling_mb, "sensor_ram_ceiling_mb")?;
    update(opts, "cpu-cores", &mut budget.cpu_cores, "sensor_cpu_cores")?;
    update(opts, "blackbox-mib", &mut budget.blackbox_max_mib, "sensor_blackbox_max_mib")?;
    update(opts, "threads", &mut budget.worker_threads, "sensor_worker_threads")?;
    plan.set_sensor_budget(id.to_owned(), budget)?;
    Ok(())
}

fn describe(plan: &HostResourcesConfig) -> String {
    let host = &plan.program_host;
    let workers = host.resolve_worker_threads(std::thread::available_parallelism().map_or(1, usize::from));
    let preset = match host.preset {
        ResourcePreset::Lightweight => "Lightweight",
        ResourcePreset::Balanced => "Balanced",
        ResourcePreset::HighThroughput => "High Throughput",
        ResourcePreset::Custom => "Custom",
    };
    let mode = match host.threads {
        ThreadMode::Auto => "Auto".to_owned(),
        ThreadMode::Single => "Single".to_owned(),
        ThreadMode::Fixed(n) => format!("Fixed {n}"),
    };
    let mut text = format!(
        "Program host  {preset}  {mode}  {workers} worker(s)  {} MiB  {} cores  {} blocking threads  {} KiB SQLite cache\n",
        host.memory_budget_mib,
        host.cpu_cores,
        host.max_blocking_threads,
        host.sqlite_cache_size_kib()
    );
    let mut row = |label: &str, b: &SensorHostBudget| {
        let _ = writeln!(
            text,
            "{label}  {} MB target  {} MB ceiling  {} cores  {} MiB Black Box  {} worker(s)",
            b.ram_target_mb, b.ram_ceiling_mb, b.cpu_cores, b.blackbox_max_mib, b.worker_threads
        );
    };
    row("Fleet sensor defaults", &plan.sensor_defaults);
    for (id, budget) in &plan.sensors {
        row(&format!("Sensor {id}"), budget);
    }
    text.trim_end().to_owned()
}

/// Parse the complete command before touching state. A refusal only exposes a stable code.
pub fn execute(args: &[String]) -> Result<Value> {
    if matches!(args, [arg] if arg == "--help" || arg == "-h") {
        return Ok(HELP.into());
    }
    let (verb, tail) = args.split_first().ok_or(rej("invalid_arguments"))?;
    let (sensor, tail) = match verb.as_str() {
        "set-sensor" | "reset-sensor" => {
            let (id, tail) = tail.split_first().ok_or(rej("invalid_arguments"))?;
            validate_host_id(id)?;
            (Some(id.as_str()), tail)
        }
        _ => (None, tail),
    };
    let mut keys = vec!["state", "site"];
    let flags: &[&str] = match verb.as_str() {
        "show" => &["json"],
        "render-dropin" => {
            keys.extend(["unit", "sensor"]);
            &[]
        }
        "set-host" => {
            keys.extend(HOST_KEYS);
            keys.push("preset");
            &["apply", "plan"]
        }
        "set-sensor" => {
            keys.extend(SENSOR_KEYS);
            &["apply", "plan"]
        }
        "reset-sensor" => &["apply", "plan"],
        _ => return Err(rej("invalid_arguments")),
    };
    let opts = parse(tail, &keys, flags)?;
    let state = opts.path("state")?;
    let apply = wants_apply(&opts)?;
    let site = if opts.opt("site").is_some() {
        SiteConfig::load(&opts.path("site")?).map_err(|e| rej(e.code))?
    } else {
        SiteConfig::unconfigured()
    };
    let path = state.join(spud_store::HOST_RESOURCES_FILENAME);
    spud_store::fs::check_private_dir(&state)?;
    let _guard = apply.then(|| spud_store::host_resources::lock_host_resources(&path)).transpose()?;
    let mut plan = site.resource_plan(&state).map_err(|e| rej(e.code()))?;
    match (verb.as_str(), sensor) {
        ("show", _) => {
            plan.program_host =
                spudd::site::resources::with_environment(plan.program_host).map_err(|e| rej(e.code()))?;
            return if opts.flag("json") { Ok(spud_proto::to_value(&plan)?) } else { Ok(describe(&plan).into()) };
        }
        ("render-dropin", _) => {
            let snippet = match (opts.opt("unit"), opts.opt("sensor")) {
                (Some(unit), None) => plan.program_host.render_systemd_dropin(unit)?,
                (None, Some(id)) => plan.effective_sensor_budget(id).render_sensor_config_snippet(id)?,
                _ => return Err(rej("resource_unit_or_sensor")),
            };
            return Ok(snippet.trim_end().into());
        }
        ("set-host", _) => set_host(&mut plan.program_host, &opts)?,
        ("set-sensor", Some(id)) => set_sensor(&mut plan, id, &opts)?,
        ("reset-sensor", Some(id)) => {
            if !plan.remove_sensor_budget(id) {
                return Ok(Value::Object(spud_proto::map_of([("status", "already_default"), ("execution", "none")])));
            }
        }
        _ => return Err(rej("invalid_arguments")),
    }
    plan.validate()?;
    let mut result = spud_proto::map_of([
        ("status", Value::from(if apply { "saved" } else { "plan" })),
        ("execution", Value::from(if apply { "saved_plan_only" } else { "none" })),
        ("resources", spud_proto::to_value(&plan)?),
    ]);
    if apply {
        spud_store::save_host_resources(&path, &plan)?;
    } else {
        result.insert("apply_with".into(), "--apply".into());
    }
    Ok(Value::Object(result))
}

#[cfg(test)]
mod tests;
