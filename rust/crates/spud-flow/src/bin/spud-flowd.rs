//! `spud-flowd`: run the flow collector continuously from one configuration file.
//!
//! Nothing is installed, enabled or started by this program on its own; it binds only the address
//! named in `flow.bind` and writes only the files named in the configuration.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

use spud_flow::import;
use spud_flow::service::{self, CONFIG_OK, ServiceConfig};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug)]
struct Args {
    config: PathBuf,
    check: bool,
    import_state: Option<PathBuf>,
    import_known_macs: Option<PathBuf>,
}

fn absolute_value(args: &mut impl Iterator<Item = OsString>) -> Result<PathBuf, &'static str> {
    let path = PathBuf::from(args.next().ok_or("flowd_argument_missing")?);
    if path.is_absolute() { Ok(path) } else { Err("flowd_path_not_absolute") }
}

/// `--config ABSOLUTE_FILE` once, and optionally `--check` once, or the one-shot import
/// `--import-state ABSOLUTE_FILE [--import-known-macs ABSOLUTE_FILE]`. The import cannot be
/// combined with `--check`, and the known-devices file needs `--import-state`. Anything else is
/// refused.
fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<Args, &'static str> {
    let mut config = None;
    let mut check = false;
    let mut import_state = None;
    let mut import_known_macs = None;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--config") if config.is_none() => {
                let value = args.next().ok_or("flowd_argument_missing")?;
                let path = PathBuf::from(value);
                if !path.is_absolute() {
                    return Err("flowd_path_not_absolute");
                }
                config = Some(path);
            }
            Some("--check") if !check => check = true,
            Some("--import-state") if import_state.is_none() => import_state = Some(absolute_value(&mut args)?),
            Some("--import-known-macs") if import_known_macs.is_none() => {
                import_known_macs = Some(absolute_value(&mut args)?)
            }
            _ => return Err("flowd_argument_invalid"),
        }
    }
    let config = config.ok_or("flowd_argument_missing")?;
    if (import_state.is_some() && check) || (import_known_macs.is_some() && import_state.is_none()) {
        return Err("flowd_argument_invalid");
    }
    Ok(Args { config, check, import_state, import_known_macs })
}

/// Relay SIGTERM and SIGINT into the cooperative stop flag. The loop polls its socket every
/// [`service::SOCKET_POLL`], so this is the whole shutdown path; there is no async code in the loop.
fn install_signal_handlers(stop: Arc<AtomicBool>) -> std::io::Result<()> {
    std::thread::Builder::new().name("flowd-signals".to_owned()).spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime,
            Err(_) => {
                stop.store(true, Ordering::Relaxed);
                return;
            }
        };
        runtime.block_on(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let (Ok(mut terminate), Ok(mut interrupt)) =
                (signal(SignalKind::terminate()), signal(SignalKind::interrupt()))
            else {
                stop.store(true, Ordering::Relaxed);
                return;
            };
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
            stop.store(true, Ordering::Relaxed);
        });
    })?;
    Ok(())
}

fn run() -> Result<(), &'static str> {
    let args = parse_args(std::env::args_os().skip(1))?;
    let cfg = ServiceConfig::load(&args.config).map_err(|e| e.code())?;
    if args.check {
        // Without `shared_output_dir` this opens nothing; with it, it only inspects (lstat) the
        // directory and an existing alert file.
        if let Some(dir) = cfg.check_shared_output().map_err(|e| e.code())? {
            println!("{}", service::shared_output_report(&dir));
        }
        if let Some(found) = cfg.check_intel().map_err(|e| e.code())? {
            println!("{}", found.line());
        }
        // Read-only: an optional output whose file names another input or output is refused here
        // (the service would run with that output switched off).
        cfg.check_optional_paths().map_err(|e| e.code())?;
        if cfg.conversation_summary.is_some() || cfg.doors.is_some() {
            println!(
                "optional_disk_bound_bytes={} optional_disk_ceiling_bytes={} optional_memory_estimate_bytes={} estimate_is_not_measurement",
                cfg.optional_disk_bound_bytes(),
                cfg.optional_disk_ceiling_bytes,
                cfg.optional_memory_estimate_bytes(),
            );
        }
        println!("{CONFIG_OK}");
        return Ok(());
    }
    if let Some(old) = &args.import_state {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "import_clock_unavailable")?
            .as_secs();
        println!("{}", import::import_state(&cfg, old, args.import_known_macs.as_deref(), now)?.line());
        return Ok(());
    }
    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(Arc::clone(&stop)).map_err(|_| "flowd_signal_setup_failed")?;
    let outcome = service::run_udp(&cfg, &stop).map_err(|e| e.code())?;
    if outcome.ok() {
        println!(
            "flowd_stopped received={} records={} alerts={} record_lines={}",
            outcome.received, outcome.records, outcome.alerts_written, outcome.record_lines_written,
        );
        Ok(())
    } else {
        Err(outcome.last_error.unwrap_or("flowd_failed"))
    }
}

fn main() {
    if std::env::args_os().skip(1).eq([OsString::from("--help")]) {
        println!("Usage: spud-flowd --config ABSOLUTE_FILE [--check]");
        println!("       spud-flowd --config ABSOLUTE_FILE --import-state OLD_STATE [--import-known-macs KNOWN_FILE]");
        println!("Runs the IPFIX / NetFlow v9 collector and detector from one JSON configuration file.");
        println!("--check validates the file (and a shared_output_dir, and a threat-list file if there is one), prints config_ok, binds nothing and exits 0.");
        println!("--import-state writes the configured state file from an older detector's state (service stopped; refuses to overwrite) and exits.");
        println!("SIGTERM and SIGINT stop the loop cleanly and write a final health record.");
        return;
    }
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn config_is_required_once_and_must_be_absolute() {
        assert!(parse_args(args(&["--config", "/etc/spud-flow/flowd.json"]).into_iter()).is_ok());
        assert!(parse_args(args(&["--config", "/etc/spud-flow/flowd.json", "--check"]).into_iter()).is_ok());
        assert_eq!(parse_args(args(&[]).into_iter()).unwrap_err(), "flowd_argument_missing");
        assert_eq!(parse_args(args(&["--config"]).into_iter()).unwrap_err(), "flowd_argument_missing");
        assert_eq!(
            parse_args(args(&["--config", "flowd.json"]).into_iter()).unwrap_err(),
            "flowd_path_not_absolute"
        );
        assert_eq!(
            parse_args(args(&["--config", "/a.json", "--config", "/b.json"]).into_iter()).unwrap_err(),
            "flowd_argument_invalid"
        );
        assert_eq!(
            parse_args(args(&["--config", "/a.json", "--check", "--check"]).into_iter()).unwrap_err(),
            "flowd_argument_invalid"
        );
        assert_eq!(
            parse_args(args(&["--config", "/a.json", "--import-state", "/o.json", "--check"]).into_iter()).unwrap_err(),
            "flowd_argument_invalid"
        );
        assert_eq!(
            parse_args(args(&["--config", "/a.json", "--import-known-macs", "/k.json"]).into_iter()).unwrap_err(),
            "flowd_argument_invalid"
        );
        assert_eq!(
            parse_args(args(&["--config", "/a.json", "--import-state", "o.json"]).into_iter()).unwrap_err(),
            "flowd_path_not_absolute"
        );
        let both = parse_args(args(&["--config", "/a.json", "--import-state", "/o.json", "--import-known-macs", "/k.json"]).into_iter());
        assert!(both.is_ok());
        assert_eq!(
            parse_args(args(&["--config", "/a.json", "--bogus"]).into_iter()).unwrap_err(),
            "flowd_argument_invalid"
        );
    }
}
