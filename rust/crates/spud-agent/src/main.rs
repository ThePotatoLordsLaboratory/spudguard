//! Explicit endpoint modes: finite (`--once`, `--upload-once`, `--supervise
//! --ticks N`), continuous (`--supervise --service`, until SIGTERM/SIGINT) and
//! the operator-run `--enroll`. No implicit host discovery or installation.
#![forbid(unsafe_code)]
use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(long)]
    config: std::path::PathBuf,
    /// Validate configuration without opening state or collecting: everything start
    /// checks except what needs the state database (see `collectors::check`).
    #[arg(long)]
    check: bool,
    /// With --supervise --check: also compare the configuration with the saved state, opened
    /// read-only (safe while the sensor runs). Run as the sensor’s user. Finds the two refusals
    /// only the state shows: a source id reused for a different file, and a full registry.
    #[arg(long)]
    state: bool,
    /// Collect one bounded pass into the local spool; no network delivery.
    #[arg(long)]
    once: bool,
    /// Deliver pending records over the explicitly configured pinned mTLS uplink.
    #[arg(long)]
    upload_once: bool,
    /// Use the bounded multi-source supervisor config schema.
    #[arg(long)]
    supervise: bool,
    /// Required finite tick count in supervisor execution mode (1..=86400).
    #[arg(long)]
    ticks: Option<u32>,
    /// With --supervise: run continuously until SIGTERM or SIGINT.
    #[arg(long)]
    service: bool,
    /// One-shot client enrollment using an enrollment config (see enroll.rs).
    #[arg(long)]
    enroll: bool,
}
/// `spud-agent enroll-request`: write the gateway enrollment request file. Offline, read-only for the sensor.
#[derive(Parser)]
#[command(name = "spud-agent enroll-request")]
struct RequestArgs {
    /// Absolute path of the sensor configuration.
    #[arg(long)]
    config: std::path::PathBuf,
    /// Absolute path of the request file to create; an existing file is refused.
    #[arg(long)]
    out: std::path::PathBuf,
    #[arg(long)]
    asset: String,
    /// 32 lowercase hex characters.
    #[arg(long)]
    detector_device: String,
    /// 32 lowercase hex characters.
    #[arg(long)]
    enrollment: String,
    /// 32 lowercase hex characters.
    #[arg(long)]
    boot: String,
    /// 32 lowercase hex characters.
    #[arg(long)]
    target: String,
    /// 32 lowercase hex characters.
    #[arg(long)]
    vantage: String,
    /// Retained source and severity floor, `NAME=LEVEL`; repeat for each source.
    #[arg(long = "source", required = true)]
    sources: Vec<String>,
}

fn enroll_request() -> std::process::ExitCode {
    let args = RequestArgs::parse_from(std::env::args_os().skip(1));
    let options = spud_agent::enroll_request::Options {
        config: args.config,
        out: args.out,
        asset: args.asset,
        detector_device: args.detector_device,
        enrollment: args.enrollment,
        boot: args.boot,
        target: args.target,
        vantage: args.vantage,
        sources: args.sources,
    };
    match spud_agent::enroll_request::write_request(&options) {
        Ok(line) => {
            println!("{line}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("enroll_request_failed code={}", e.code());
            std::process::ExitCode::from(2)
        }
    }
}

fn main() -> std::process::ExitCode {
    if std::env::args_os().nth(1).is_some_and(|a| a == "enroll-request") {
        return enroll_request();
    }
    let _ = tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(
            spud_agent::service::log_filter(tracing_subscriber::EnvFilter::from_default_env())
                .add_directive("spud_agent::blackbox::proof_close=info".parse().expect("static log directive")),
        )
        .try_init();
    let args = Args::parse();
    let result = (|| {
        if args.enroll {
            if args.supervise || args.once || args.upload_once || args.check || args.service || args.ticks.is_some() {
                return Err(spud_agent::error::reject("conflicting_modes"));
            }
            let config = spud_agent::enroll::Config::load(&args.config)?;
            let record = spud_agent::enroll::enroll(&config, millis()?)?;
            tracing::info!(device = %record.device, asset = %record.asset_id, epoch = record.epoch, "enrolled");
            return Ok(());
        }
        if args.service && !args.supervise {
            return Err(spud_agent::error::reject("explicit_mode_required"));
        }
        if args.supervise {
            if args.once || args.upload_once || (args.service && args.ticks.is_some()) {
                return Err(spud_agent::error::reject("conflicting_modes"));
            }
            // Agent-wide checks only; each source is checked by `collectors::check` (here)
            // or by start, which runs the sources that pass and reports the others.
            let spud_agent::supervisor::ConfigFile {
                config,
                canary,
                arp_watch,
                posture_export,
                proc_watch,
                persistence_watch,
            } = spud_agent::supervisor::ConfigFile::parse(&args.config)?;
            if args.state && !args.check {
                return Err(spud_agent::error::reject("explicit_mode_required"));
            }
            if args.check && args.state {
                return spud_agent::collectors::check_state(&config).map(|_| ());
            }
            if args.check {
                return spud_agent::collectors::check(&config);
            }
            if args.service {
                return run_service(config, canary, arp_watch, posture_export, proc_watch, persistence_watch);
            }
            let ticks = args
                .ticks
                .filter(|n| (1..=86400).contains(n))
                .ok_or_else(|| spud_agent::error::reject("finite_ticks_required"))?;
            let now = millis()?;
            // Opt-in collectors exist only for configured `native_journal` / `fim_extended` sources.
            let mut supervisor = spud_agent::collectors::open_supervisor(config, now)?
                .with_canary(canary, now)?
                .with_arp_watch(arp_watch)?
                .with_posture_export(posture_export)?
                .with_proc_watch(proc_watch)?
                .with_persistence_watch(persistence_watch)?;
            let worker = supervisor.start_upload_worker()?;
            return run_supervisor(&mut supervisor, worker, ticks, now);
        }
        if args.state {
            return Err(spud_agent::error::reject("explicit_mode_required"));
        }
        if args.ticks.is_some() || [args.check, args.once, args.upload_once].into_iter().filter(|v| *v).count() != 1 {
            return Err(spud_agent::error::reject("explicit_mode_required"));
        }
        let config = spud_agent::runtime::Config::load(&args.config)?;
        if args.check {
            return Ok(());
        }
        if !args.once && !args.upload_once {
            return Err(spud_agent::error::reject("explicit_once_required"));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| spud_agent::error::reject("clock_reversed"))?;
        let ms = i64::try_from(now.as_millis()).map_err(|_| spud_agent::error::reject("clock_range"))?;
        if args.once {
            spud_agent::runtime::collect_once(&config, ms)?;
        }
        if args.upload_once {
            std::thread::spawn(move || spud_agent::runtime::upload_once(&config, ms))
                .join()
                .map_err(|_| spud_agent::error::reject("uplink_worker_failed"))??;
        }
        Ok(())
    })();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            if args.upload_once && spud_agent::runtime::is_upload_deferred(&e) {
                tracing::warn!(target: "spud_agent::upload_once", code = e.code(), "upload_deferred");
            } else {
                tracing::error!(code = e.code(), "agent_failed");
            }
            std::process::ExitCode::from(2)
        }
    }
}

/// Continuous mode. Collectors are built exactly as in finite supervisor mode.
fn run_service(
    config: spud_agent::supervisor::Config,
    canary: Option<spud_agent::canary::CanaryConfig>,
    arp_watch: Option<spud_agent::arp_watch::ArpWatchSectionConfig>,
    posture_export: Option<spud_agent::supervisor::PostureExportConfig>,
    proc_watch: Option<spud_agent::proc_watch::ProcWatchSectionConfig>,
    persistence_watch: Option<spud_agent::persistence_watch::PersistenceWatchSectionConfig>,
) -> Result<(), spud_agent::AgentError> {
    spud_agent::service::check_enrollment(&config.state_dir, &config.device, config.epoch)?;
    let now = millis()?;
    let mut supervisor = spud_agent::collectors::open_supervisor(config, now)?
        .with_canary(canary, now)?
        .with_arp_watch(arp_watch)?
        .with_posture_export(posture_export)?
        .with_proc_watch(proc_watch)?
        .with_persistence_watch(persistence_watch)?;
    let worker = supervisor.start_upload_worker()?;
    let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(2).enable_all().build()?;
    let report = rt.block_on(async {
        // Install handlers before the first turn so an early SIGTERM is clean.
        let stop = spud_agent::service::termination_handlers()?;
        spud_agent::service::run(&mut supervisor, worker, stop, None).await
    })?;
    tracing::info!(turns = report.turns, "service_stopped");
    Ok(())
}

fn millis() -> Result<i64, spud_agent::AgentError> {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| spud_agent::error::reject("clock_reversed"))?;
    i64::try_from(n.as_millis()).map_err(|_| spud_agent::error::reject("clock_range"))
}
fn run_supervisor(
    s: &mut spud_agent::supervisor::Supervisor,
    mut worker: Option<spud_agent::worker::Worker>,
    ticks: u32,
    start: i64,
) -> Result<(), spud_agent::AgentError> {
    let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(2).enable_all().build()?;
    let result = rt.block_on(async {
        let cancel = spud_agent::supervisor::Cancellation::default();
        let clock = spud_agent::worker::WorkerClock::new(start, std::time::Instant::now());
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(s.tick_ms() as u64));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let signal = tokio::signal::ctrl_c();
        tokio::pin!(signal);
        for _ in 0..ticks {
            tokio::select! {biased;
                _=&mut signal=>{cancel.cancel();break;},
                _=interval.tick()=>{},
            }
            let now = clock.now();
            s.tick(now, &cancel)?;
            if let Some(w) = worker.as_mut() {
                w.tick_with_clock(now, &clock)?;
            }
        }
        Ok(())
    });
    // Repeated audit commands counted so far are summarized before the stop.
    if let Ok(now) = millis()
        && let Err(e) = s.flush_coalesced(now)
    {
        tracing::warn!(code = e.code(), "audit_coalesce_stop_deferred");
    }
    if let Some(w) = worker {
        w.stop()?;
    }
    result
}
