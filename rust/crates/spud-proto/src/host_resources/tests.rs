use super::*;

#[test]
fn presets_and_custom_settings() {
    use ResourcePreset::*;
    for (preset, threads, blocking, memory, cpu) in [
        (Lightweight, ThreadMode::Single, 4, 256, 1.0),
        (Balanced, ThreadMode::Fixed(4), 8, 512, 2.0),
        (HighThroughput, ThreadMode::Fixed(8), 16, 2048, 4.0),
        (Custom, ThreadMode::Single, 4, 256, 1.0),
    ] {
        let host = ProgramHostResources::from_preset(preset);
        assert_eq!(host.preset, preset);
        assert_eq!((host.threads, host.max_blocking_threads), (threads, blocking));
        assert_eq!((host.memory_budget_mib, host.cpu_cores), (memory, cpu));
        host.validate().unwrap();
        let plan = HostResourcesConfig { program_host: host, ..Default::default() };
        assert_eq!(HostResourcesConfig::from_strict_json(&plan.to_canonical_json().unwrap()).unwrap(), plan);
    }
    assert_eq!(ProgramHostResources::default(), ProgramHostResources::from_preset(Lightweight));
    let host = ProgramHostResources {
        preset: Custom,
        threads: ThreadMode::Auto,
        max_blocking_threads: 17,
        memory_budget_mib: 3072,
        cpu_cores: 3.25,
    };
    host.validate().unwrap();
    assert_eq!(host.max_concurrent_ai_reviews(), 3);
    assert_eq!(host.max_concurrent_ai_reviews_for(0), 1);
    assert_eq!(host.max_concurrent_ai_reviews_for(4), 4);
    assert_eq!(host.max_concurrent_ai_reviews_for(128), 8);
    let plan = HostResourcesConfig { program_host: host, ..Default::default() };
    assert_eq!(HostResourcesConfig::from_strict_json(&plan.to_canonical_json().unwrap()).unwrap(), plan);
}

#[test]
fn operator_input_recognizes_only_supported_profiles_and_worker_counts() {
    for (s, mode) in [("auto", ThreadMode::Auto), ("single", ThreadMode::Single), ("1", ThreadMode::Fixed(1)),
                      ("64", ThreadMode::Fixed(64))] {
        assert_eq!(s.parse::<ThreadMode>().unwrap(), mode);
    }
    for bad in ["", "0", "65", " 1", "-1", "+1", "1.2", "0001", "MAX"] {
        assert!(bad.parse::<ThreadMode>().is_err());
    }
    for name in ["lightweight", "balanced", "high-throughput", "high_throughput", "custom"] {
        assert!(name.parse::<ResourcePreset>().is_ok());
    }
    assert!("unlimited".parse::<ResourcePreset>().is_err());
}

#[test]
fn thread_resolution_and_pool_limits() {
    let mut host = ProgramHostResources::from_preset(ResourcePreset::Custom);
    for (available, auto) in [(0, 1), (1, 1), (2, 2), (4, 4), (64, 64), (128, 64), (usize::MAX, 64)] {
        for (threads, expected) in [
            (ThreadMode::Single, 1),
            (ThreadMode::Auto, auto),
            (ThreadMode::Fixed(1), 1),
            (ThreadMode::Fixed(2), 2),
            (ThreadMode::Fixed(64), 64),
        ] {
            host.threads = threads;
            host.validate().unwrap();
            assert_eq!(host.resolve_worker_threads(available), expected);
            assert_eq!(host.use_multi_thread(available), expected > 1);
        }
    }
    for (n, expected) in [(0, 1), (999, 64)] {
        host.threads = ThreadMode::Fixed(n);
        assert_eq!(host.resolve_worker_threads(4), expected);
        assert!(host.validate().is_err());
    }
    for bad in [0, 65, u16::MAX] {
        host.threads = ThreadMode::Fixed(bad);
        assert_eq!(host.validate().unwrap_err().code(), "program_worker_threads");
        assert!(host.render_systemd_dropin("manager.service").is_err());
    }
    host.threads = ThreadMode::Single;
    for n in [0, 1, 2, 128, 129, u16::MAX] {
        host.max_blocking_threads = n;
        assert_eq!(host.validate().is_ok(), matches!(n, 2 | 128));
    }
}

#[test]
fn memory_sizing_is_bounded_and_monotone() {
    let mut host = ProgramHostResources::from_preset(ResourcePreset::Custom);
    host.threads = ThreadMode::Fixed(64);
    for (memory, cache, reviews, batch) in [
        (128, 256, 1, 64),
        (255, 256, 1, 127),
        (256, 32_768, 1, 128),
        (512, 65_536, 2, 256),
        (1024, 131_072, 4, 512),
        (2048, 262_144, 8, 1024),
        (4096, 262_144, 8, 2048),
        (65_536, 262_144, 8, 2048),
    ] {
        host.memory_budget_mib = memory;
        host.validate().unwrap();
        assert_eq!(host.sqlite_cache_size_kib(), cache);
        assert_eq!(host.max_concurrent_ai_reviews(), reviews);
        assert_eq!(host.ingest_batch_limit(), batch);
    }
    host.threads = ThreadMode::Single;
    assert_eq!(host.max_concurrent_ai_reviews(), 1);
    for bad in [0, 127, 65_537, u32::MAX] {
        host.memory_budget_mib = bad;
        assert_eq!(host.validate().unwrap_err().code(), "program_memory_budget_mib");
        assert!((256..=262_144).contains(&host.sqlite_cache_size_kib()));
        assert!((64..=2048).contains(&host.ingest_batch_limit()));
        assert!(host.render_systemd_dropin("manager.service").is_err());
    }
}

#[test]
fn cpu_is_finite_and_within_the_right_host_limits() {
    for (cpu, valid_program, valid_sensor) in [
        (f64::NAN, false, false),
        (f64::INFINITY, false, false),
        (f64::NEG_INFINITY, false, false),
        (-1.0, false, false),
        (0.0, false, false),
        (0.0999, false, false),
        (0.1, false, true),
        (0.2499, false, true),
        (0.25, true, true),
        (16.0, true, true),
        (16.01, true, false),
        (64.0, true, false),
        (64.01, false, false),
    ] {
        let program = ProgramHostResources { cpu_cores: cpu, ..Default::default() };
        let sensor = SensorHostBudget { cpu_cores: cpu, ..Default::default() };
        assert_eq!(program.validate().is_ok(), valid_program, "{cpu}");
        assert_eq!(program.render_systemd_dropin("manager.service").is_ok(), valid_program);
        assert_eq!(sensor.validate().is_ok(), valid_sensor, "{cpu}");
        assert_eq!(sensor.render_sensor_config_snippet("sample").is_ok(), valid_sensor);
    }
}

#[test]
fn sensor_memory_workers_and_decimal_units() {
    let sensor = SensorHostBudget::default();
    assert_eq!((sensor.ram_target_bytes(), sensor.ram_ceiling_bytes()), (32_000_000, 40_000_000));
    assert_eq!((sensor.cpu_cores, sensor.worker_threads), (0.5, 1));
    for (target, ceiling, ok) in [
        (15, 40, false),
        (16, 16, true),
        (32, 31, false),
        (32, 32, true),
        (4096, 8192, true),
        (4097, 8192, false),
        (4096, 8193, false),
    ] {
        let budget = SensorHostBudget { ram_target_mb: target, ram_ceiling_mb: ceiling, ..sensor };
        assert_eq!(budget.validate().is_ok(), ok);
        assert_eq!(budget.render_sensor_config_snippet("example").is_ok(), ok);
    }
    for n in [0, 1, 8, 9, u16::MAX] {
        let budget = SensorHostBudget { worker_threads: n, ..sensor };
        assert_eq!(budget.validate().is_ok(), matches!(n, 1 | 8));
    }
}

#[test]
fn blackbox_limits_and_segment_fit() {
    let sensor = SensorHostBudget::default();
    assert_eq!(sensor.blackbox_max_mib, 5120);
    assert_eq!(sensor.blackbox_max_bytes(), 5_368_709_120);
    for (mib, bytes) in [(1, 1_048_576), (15, 15_728_640), (16, 16_777_216), (10_240, 10_737_418_240)] {
        let budget = SensorHostBudget { blackbox_max_mib: mib, ..sensor };
        budget.validate().unwrap();
        assert_eq!(budget.blackbox_max_bytes(), bytes);
        let text = budget.render_sensor_config_snippet("sample").unwrap();
        assert!(text.contains(&format!("[blackbox]\nmax_bytes = {bytes}\n")));
        assert_eq!(text.contains(&format!("segment_max_bytes = {bytes}\n")), mib < 16);
    }
    for bad in [0, 10_241, u32::MAX] {
        let budget = SensorHostBudget { blackbox_max_mib: bad, ..sensor };
        assert_eq!(budget.validate().unwrap_err().code(), "sensor_blackbox_max_mib");
        assert!(budget.render_sensor_config_snippet("sample").is_err());
    }
}

#[test]
fn generated_limits_and_worker_environment() {
    let host = ProgramHostResources::default();
    let unit = "Manager_1-x@west.service";
    let text = host.render_systemd_dropin(unit).unwrap();
    assert!(text.contains("Attended"));
    assert!(text.contains(&format!("# systemctl daemon-reload && systemctl restart {unit}\n")));
    assert!(text.contains("[Service]\nMemoryHigh=230M\nMemoryMax=256M\nCPUQuota=100%\n"));
    assert!(text.contains("Environment=\"SPUDD_WORKER_THREADS=1\"\n"));
    assert!(text.contains("Environment=\"SPUDD_MEMORY_BUDGET_MIB=256\"\n"));
    for (mode, workers) in [(ThreadMode::Auto, "auto"), (ThreadMode::Fixed(1), "1"), (ThreadMode::Fixed(64), "64")] {
        let custom = ProgramHostResources {
            preset: ResourcePreset::Custom,
            threads: mode,
            memory_budget_mib: 65_536,
            cpu_cores: 1.25,
            ..host
        };
        let text = custom.render_systemd_dropin(unit).unwrap();
        assert!(text.contains("MemoryHigh=58982M\nMemoryMax=65536M\nCPUQuota=125%\n"));
        assert!(text.contains(&format!("Environment=\"SPUDD_WORKER_THREADS={workers}\"\n")));
        assert!(text.contains("Environment=\"SPUDD_MEMORY_BUDGET_MIB=65536\"\n"));
    }
    let sensor = SensorHostBudget::default();
    let text = sensor.render_sensor_config_snippet("Sample_1-x.test").unwrap();
    assert!(text.contains("Sensor Sample_1-x.test"));
    assert!(text.contains("Attended"));
    assert!(text.contains("[blackbox]\nmax_bytes = 5368709120\n\n"));
    assert!(text.contains("[Service]\nMemoryHigh=32000000\nMemoryMax=40000000\nCPUQuota=50%\n"));
    let custom = SensorHostBudget { ram_target_mb: 48, ram_ceiling_mb: 49, cpu_cores: 0.125, ..sensor };
    assert!(
        custom
            .render_sensor_config_snippet("a")
            .unwrap()
            .contains("MemoryHigh=48000000\nMemoryMax=49000000\nCPUQuota=12.5%\n")
    );
}

#[test]
fn host_and_unit_names_do_not_inject_text() {
    let program = ProgramHostResources::default();
    let sensor = SensorHostBudget::default();
    let mut plan = HostResourcesConfig::default();
    for name in [
        "",
        ".",
        "..",
        ".dot",
        "a..b",
        "_unit",
        "@unit",
        "-opt",
        "../etc",
        "unit file",
        "a\nb",
        "a\n[Service]",
        "a\r",
        "b\t",
        "a\0b",
        "a/b",
        r"a\b",
        "c;id",
        "a$(x)",
        "a&b",
        "a|b",
        "a=b",
        "a\"b",
        "a'b",
        "a%b",
        "a\x60x\x60",
        "aé",
        &"x".repeat(129),
    ] {
        assert!(program.render_systemd_dropin(name).is_err(), "{name:?}");
        assert!(sensor.render_sensor_config_snippet(name).is_err(), "{name:?}");
        assert!(plan.set_sensor_budget(name.to_owned(), sensor).is_err());
    }
    for name in [".dot", "_start", "a..b", "a@b", &"x".repeat(65)] {
        assert!(validate_host_id(name).is_err(), "{name:?}");
        assert!(sensor.render_sensor_config_snippet(name).is_err());
        assert!(plan.set_sensor_budget(name.to_owned(), sensor).is_err());
    }
    assert!(plan.sensors.is_empty());
    for id in ["0", "A-b_c.2", &"x".repeat(64)] {
        validate_host_id(id).unwrap();
        sensor.render_sensor_config_snippet(id).unwrap();
    }
    for unit in ["a", "m@one.service", &"Z".repeat(128)] {
        program.render_systemd_dropin(unit).unwrap();
    }
}

#[test]
fn complete_override_map_is_bounded_and_updates_are_atomic() {
    let mut plan = HostResourcesConfig::default();
    let custom = SensorHostBudget { worker_threads: 8, blackbox_max_mib: 10_240, ..Default::default() };
    let first = format!("{:064}", 0);
    assert_eq!(plan.effective_sensor_budget(&first), &plan.sensor_defaults);
    for index in 0..256 {
        plan.set_sensor_budget(format!("{index:064}"), custom).unwrap();
    }
    assert_eq!(plan.effective_sensor_budget(&first), &custom);
    let bytes = plan.to_canonical_json().unwrap();
    assert_eq!(HostResourcesConfig::from_strict_json(&bytes).unwrap(), plan);
    assert!(plan.set_sensor_budget("extra".into(), custom).is_err());
    let invalid = SensorHostBudget { worker_threads: 0, ..custom };
    assert!(plan.set_sensor_budget(first.clone(), invalid).is_err());
    assert_eq!(plan.to_canonical_json().unwrap(), bytes);
    plan.set_sensor_budget(first.clone(), plan.sensor_defaults).unwrap();
    assert_eq!(plan.sensors.len(), 256);
    assert_eq!(plan.effective_sensor_budget(&first), &plan.sensor_defaults);
    plan.sensors.insert("overflow".into(), custom);
    assert!(plan.to_canonical_json().is_err());
    assert!(HostResourcesConfig::from_strict_json(&canonical::to_vec_serialize(&plan).unwrap()).is_err());
    assert!(plan.remove_sensor_budget("overflow"));
    assert!(!plan.remove_sensor_budget("overflow"));
    plan.set_sensor_budget(first.clone(), custom).unwrap();
    assert!(plan.remove_sensor_budget(&first));
    assert_eq!(plan.effective_sensor_budget(&first), &plan.sensor_defaults);
}

#[test]
fn canonical_plan_and_exact_input_limit() {
    let plan = HostResourcesConfig::default();
    let expected = br#"{"program_host":{"cpu_cores":1.0,"max_blocking_threads":4,"memory_budget_mib":256,"preset":"lightweight","threads":"single"},"schema_version":1,"sensor_defaults":{"blackbox_max_mib":5120,"cpu_cores":0.5,"ram_ceiling_mb":40,"ram_target_mb":32,"worker_threads":1},"sensors":{}}"#;
    let mut bytes = plan.to_canonical_json().unwrap();
    assert_eq!(&bytes, expected);
    bytes.resize(128 * 1024, b' ');
    assert_eq!(HostResourcesConfig::from_strict_json(&bytes).unwrap(), plan);
    bytes.push(b' ');
    assert_eq!(HostResourcesConfig::from_strict_json(&bytes).unwrap_err().code(), "json_too_large");
}

#[test]
fn strict_parser_rejects_malformed_or_invalid_plans() {
    let mut plan = HostResourcesConfig::default();
    plan.set_sensor_budget("sample".into(), SensorHostBudget::default()).unwrap();
    let text = crate::canonical(&plan).unwrap();
    for (needle, replacement) in [
        (r#""schema_version":1"#, r#""schema_version":1,"schema_version":1"#),
        (r#""schema_version":1"#, r#""schema_version":1,"extra":2"#),
        (r#""schema_version":1"#, r#""schema_version":2"#),
        (r#""schema_version":1,"#, ""),
        (r#""memory_budget_mib":256"#, r#""memory_budget_mib":256,"unknown":1"#),
        (r#""memory_budget_mib":256"#, r#""memory_budget_mib":256.0"#),
        (r#""memory_budget_mib":256"#, r#""memory_budget_mib":4294967296"#),
        (r#""memory_budget_mib":256"#, r#""memory_budget_mib":127"#),
        (r#""single""#, r#"{"single":null}"#),
        (r#""single""#, r#"{"fixed":0}"#),
        (r#""single""#, r#"{"fixed":65}"#),
        (r#""single""#, r#"{"fixed":2,"invalid":1}"#),
        (r#""single""#, r#""unrecognized""#),
        (r#""worker_threads":1"#, r#""worker_threads":1,"bogus":1"#),
        (r#""worker_threads":1"#, r#""worker_threads":1,"worker_\u0074hreads":2"#),
        (r#""sample""#, r#""a..b""#),
        (r#""sample""#, r#""a\nb""#),
        (r#""sample""#, r#""../etc""#),
        (r#""sample""#, r#""""#),
        (r#""sample""#, r#""a b""#),
        (r#""ram_ceiling_mb":40"#, r#""ram_ceiling_mb":31"#),
        (r#""cpu_cores":0.5"#, r#""cpu_cores":NaN"#),
        (r#""cpu_cores":0.5"#, r#""cpu_cores":Infinity"#),
        (r#""cpu_cores":0.5"#, r#""cpu_cores":1e400"#),
        (r#""cpu_cores":0.5"#, r#""cpu_cores":-1"#),
    ] {
        let bad = text.replacen(needle, replacement, 1);
        assert_ne!(bad, text);
        assert!(HostResourcesConfig::from_strict_json(bad.as_bytes()).is_err(), "{replacement}");
    }
    let sensor = crate::canonical(&SensorHostBudget::default()).unwrap();
    let duplicate = text.replace(r#""sample":"#, &format!(r#""sample":{sensor},"sam\u0070le":"#));
    let array = text.replacen(&sensor, "[32,40,0.5,5120,1]", 1);
    for bad in [duplicate, array, format!("{text} trailing"), text.replace("sample", &"a".repeat(65))] {
        assert!(HostResourcesConfig::from_strict_json(bad.as_bytes()).is_err());
    }
}

#[test]
fn validate_public_fields_before_encoding() {
    let mut plan = HostResourcesConfig { schema_version: 2, ..Default::default() };
    assert!(plan.to_canonical_json().is_err());
    plan.schema_version = 1;
    plan.program_host.cpu_cores = 0.0;
    assert!(plan.to_canonical_json().is_err());
    plan.program_host = ProgramHostResources::default();
    plan.sensor_defaults.worker_threads = 0;
    assert!(plan.to_canonical_json().is_err());
    plan.sensor_defaults = SensorHostBudget::default();
    plan.sensors.insert("bad name".into(), plan.sensor_defaults);
    assert!(plan.to_canonical_json().is_err());
    plan.remove_sensor_budget("bad name");
    plan.sensors.insert("a".into(), SensorHostBudget { cpu_cores: 16.1, ..Default::default() });
    assert!(plan.to_canonical_json().is_err());
    assert!(HostResourcesConfig::from_strict_json(&canonical::to_vec_serialize(&plan).unwrap()).is_err());
}

#[cfg(feature = "serde-json")]
#[test]
fn serde_json_and_strict_encoders_interoperate() {
    let plan = HostResourcesConfig {
        program_host: ProgramHostResources::from_preset(ResourcePreset::HighThroughput),
        ..Default::default()
    };
    let bytes = serde_json::to_vec(&plan).unwrap();
    assert_eq!(HostResourcesConfig::from_strict_json(&bytes).unwrap(), plan);
    assert_eq!(serde_json::from_slice::<HostResourcesConfig>(&plan.to_canonical_json().unwrap()).unwrap(), plan);
    let mut value = serde_json::to_value(&plan).unwrap();
    assert_eq!(value["program_host"]["threads"], serde_json::json!({"fixed": 8}));
    value["sensor_defaults"]["extra"] = serde_json::json!(true);
    assert!(serde_json::from_value::<HostResourcesConfig>(value).is_err());
}
