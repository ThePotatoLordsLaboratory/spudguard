use super::*;
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

fn state() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn run(dir: &Path, args: &[&str]) -> (u8, String) {
    let argv: Vec<_> = std::iter::once("resources")
        .chain(args.iter().copied())
        .chain(["--state", dir.to_str().unwrap()])
        .map(str::to_owned)
        .collect();
    let result = crate::cli::main_result(&argv);
    assert!(!result.1.contains(dir.to_str().unwrap()), "private path in output");
    result
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let (code, text) = run(dir, args);
    assert_eq!(code, 0, "{args:?} {text}");
    text
}

fn read(dir: &Path) -> HostResourcesConfig {
    HostResourcesConfig::from_strict_json(ok(dir, &["show", "--json"]).as_bytes()).unwrap()
}

#[test]
fn resources_cli_plans_by_default_and_applies_only_requested_fields() {
    let tmp = state();
    let dir = tmp.path();
    let help = crate::cli::main_result(&["resources".into(), "--help".into()]);
    assert_eq!(help.0, 0);
    for command in ["show", "set-host", "set-sensor", "reset-sensor", "render-dropin", "--apply"] {
        assert!(help.1.contains(command));
    }
    assert!(!help.1.to_lowercase().contains("agent"));
    assert_eq!(read(dir), HostResourcesConfig::default());
    assert!(ok(dir, &["show"]).contains("Fleet sensor defaults"));
    assert!(ok(dir, &["set-host", "--preset", "balanced"]).contains("apply_with"));
    assert!(ok(dir, &["set-sensor", "example-1", "--threads", "3", "--plan"]).contains("apply_with"));
    assert!(ok(dir, &["reset-sensor", "example-1", "--apply"]).contains("already_default"));
    assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
    assert!(ok(dir, &["show"]).contains("Lightweight  Single  1 worker"));
    for (name, preset) in [
        ("balanced", ResourcePreset::Balanced),
        ("high-throughput", ResourcePreset::HighThroughput),
        ("lightweight", ResourcePreset::Lightweight),
        ("custom", ResourcePreset::Custom),
    ] {
        assert!(ok(dir, &["set-host", "--preset", name, "--apply"]).contains("saved_plan_only"));
        assert_eq!(read(dir).program_host, ProgramHostResources::from_preset(preset));
    }
    ok(
        dir,
        &[
            "set-host",
            "--memory-mib",
            "4096",
            "--threads",
            "auto",
            "--cpu-cores",
            "2.25",
            "--blocking-threads",
            "9",
            "--apply",
        ],
    );
    let host = read(dir).program_host;
    assert_eq!(host.preset, ResourcePreset::Custom);
    assert_eq!(host.threads, spud_proto::host_resources::ThreadMode::Auto);
    assert_eq!((host.memory_budget_mib, host.max_blocking_threads, host.cpu_cores), (4096, 9, 2.25));
    ok(
        dir,
        &[
            "set-sensor",
            "example-1",
            "--ram-target-mb",
            "128",
            "--ram-ceiling-mb",
            "160",
            "--threads",
            "4",
            "--cpu-cores",
            "1.25",
            "--blackbox-mib",
            "10240",
            "--apply",
        ],
    );
    ok(dir, &["set-sensor", "example-1", "--threads", "2", "--apply"]);
    ok(dir, &["set-sensor", "example-2", "--threads", "3", "--apply"]);
    let plan = read(dir);
    assert_eq!(
        plan.sensors["example-1"],
        SensorHostBudget {
            ram_target_mb: 128,
            ram_ceiling_mb: 160,
            cpu_cores: 1.25,
            blackbox_max_mib: 10240,
            worker_threads: 2
        }
    );
    assert_eq!(plan.sensors["example-2"].ram_target_mb, 32);
    assert_eq!(plan.program_host, host);
    let text = ok(dir, &["show"]);
    assert!(text.contains("example-1") && text.contains("example-2") && text.contains("4096 MiB"));
    assert_eq!(
        ok(dir, &["render-dropin", "--unit", "example.service"]),
        host.render_systemd_dropin("example.service").unwrap().trim_end()
    );
    assert_eq!(
        ok(dir, &["render-dropin", "--sensor", "example-1"]),
        plan.sensors["example-1"].render_sensor_config_snippet("example-1").unwrap().trim_end()
    );
    ok(dir, &["reset-sensor", "example-1", "--apply"]);
    assert!(!read(dir).sensors.contains_key("example-1"));
    assert_eq!(
        ok(dir, &["render-dropin", "--sensor", "example-1"]),
        plan.sensor_defaults.render_sensor_config_snippet("example-1").unwrap().trim_end()
    );
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
    assert_eq!(
        fs::metadata(dir.join(spud_store::HOST_RESOURCES_FILENAME)).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn resources_cli_validation_rejects_bad_input_without_saving() {
    let tmp = state();
    let dir = tmp.path();
    for args in [
        vec!["set-host"],
        vec!["set-host", "--threads", "65"],
        vec!["set-host", "--threads", "0"],
        vec!["set-host", "--threads", "AUTO"],
        vec!["set-host", "--memory-mib", "127"],
        vec!["set-host", "--memory-mib", "65537"],
        vec!["set-host", "--memory-mib", "not-a-number"],
        vec!["set-host", "--blocking-threads", "129"],
        vec!["set-host", "--blocking-threads", "1"],
        vec!["set-host", "--cpu-cores", "NaN"],
        vec!["set-host", "--cpu-cores", "0.24"],
        vec!["set-host", "--cpu-cores", "65"],
        vec!["set-host", "--preset", "huge"],
        vec!["set-host", "--preset", "balanced", "--threads", "3"],
        vec!["set-host", "--preset", "balanced", "--plan"],
        vec!["set-host", "--threads", "1", "--threads", "2"],
        vec!["set-sensor", "a"],
        vec!["set-sensor", "../a", "--threads", "1"],
        vec!["set-sensor", "a", "--threads", "9"],
        vec!["set-sensor", "a", "--blackbox-mib", "10241"],
        vec!["set-sensor", "a", "--blackbox-mib", "0"],
        vec!["set-sensor", "a", "--cpu-cores", "inf"],
        vec!["set-sensor", "a", "--ram-target-mb", "41"],
        vec!["set-sensor", "a", "--ram-ceiling-mb", "31"],
        vec!["set-sensor", "a", "--ram-target-mb", "15"],
        vec!["reset-sensor", "bad/id"],
        vec!["show"],
        vec!["unknown"],
    ] {
        let mut apply = args;
        apply.push("--apply");
        assert_eq!(run(dir, &apply).0, 2, "{apply:?}");
    }
    for args in [
        vec!["render-dropin"],
        vec!["render-dropin", "--unit", ".hidden"],
        vec!["render-dropin", "--sensor", ".."],
        vec!["render-dropin", "--unit", "example.service", "--sensor", "example"],
        vec!["show", "--json", "--json"],
    ] {
        assert_eq!(run(dir, &args).0, 2, "{args:?}");
    }
    assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
}

#[test]
fn resources_cli_honors_site_fallback_writer_lock_and_damaged_state() {
    let tmp = state();
    let dir = tmp.path();
    let site = dir.join("example.toml");
    let base = HostResourcesConfig {
        program_host: ProgramHostResources::from_preset(ResourcePreset::Balanced),
        sensor_defaults: SensorHostBudget { cpu_cores: 0.75, ..Default::default() },
        ..Default::default()
    };
    let text = toml::to_string(&serde_json::json!({"schema":1, "host_resources":base})).unwrap();
    spud_store::fs::write_private_file_atomic(&site, text.as_bytes()).unwrap();
    let args = ["set-sensor", "one", "--threads", "2", "--site", site.to_str().unwrap(), "--apply"];
    ok(dir, &args);
    assert_eq!(read(dir).program_host, base.program_host);
    assert_eq!(read(dir).sensors["one"].cpu_cores, 0.75);
    let path = dir.join(spud_store::HOST_RESOURCES_FILENAME);
    let guard = spud_store::host_resources::lock_host_resources(&path).unwrap();
    assert_eq!(run(dir, &["reset-sensor", "one", "--apply"]).0, 2);
    assert!(read(dir).sensors.contains_key("one"));
    drop(guard);
    spud_store::fs::write_private_file_atomic(&path, b"{broken").unwrap();
    assert_eq!(run(dir, &args).0, 2);
    assert_eq!(run(dir, &["show"]).0, 2);
    assert_eq!(fs::read(&path).unwrap(), b"{broken");
}
