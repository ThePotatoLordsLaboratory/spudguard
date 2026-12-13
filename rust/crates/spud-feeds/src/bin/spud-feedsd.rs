//! `spud-feedsd`: run the gateway, storage-server and DNS-server receivers from one configuration file.
//!
//! Nothing is installed, enabled or started by this program on its own; it binds only the address
//! named in `unifi.udp.bind` (if any), connects only to the storage servers named in
//! `truenas.collect` (if any), reads only the files named in the configuration and writes only the
//! state, health and output files it names.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

use spud_feeds::service::{CONFIG_OK, Config, Service};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug)]
struct Args {
    config: PathBuf,
    check: bool,
}

/// `--config ABSOLUTE_FILE` once, and optionally `--check` once. Anything else is refused.
fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<Args, &'static str> {
    let mut config = None;
    let mut check = false;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--config") if config.is_none() => {
                let path = PathBuf::from(args.next().ok_or("feedsd_argument_missing")?);
                if !path.is_absolute() {
                    return Err("feedsd_path_not_absolute");
                }
                config = Some(path);
            }
            Some("--check") if !check => check = true,
            _ => return Err("feedsd_argument_invalid"),
        }
    }
    Ok(Args { config: config.ok_or("feedsd_argument_missing")?, check })
}

/// Relay SIGTERM and SIGINT into the stop flag. The loop checks it at least once per poll interval.
fn install_signal_handlers(stop: Arc<AtomicBool>) -> std::io::Result<()> {
    std::thread::Builder::new().name("feedsd-signals".to_owned()).spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
            stop.store(true, Ordering::Relaxed);
            return;
        };
        runtime.block_on(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let (Ok(mut terminate), Ok(mut interrupt)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt()))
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
    let cfg = Config::load_for_start(&args.config)?;
    if args.check {
        if let Some(bytes) = cfg.raw_archive_max_retained_bytes() {
            println!("raw_archive_max_retained_bytes={bytes}");
        }
        cfg.validate()?;
        // Credential and certificate files are checked too; nothing from them is printed.
        if let Err((server, code)) = cfg.check_files() {
            eprintln!("server={server}");
            return Err(code);
        }
        println!("{CONFIG_OK}");
        return Ok(());
    }
    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handlers(Arc::clone(&stop)).map_err(|_| "feedsd_signal_setup_failed")?;
    let mut service = Service::open(cfg)?;
    service.run(&stop)?;
    println!("feedsd_stopped");
    Ok(())
}

fn main() {
    if std::env::args_os().skip(1).eq([OsString::from("--help")]) {
        println!("Usage: spud-feedsd --config ABSOLUTE_FILE [--check]");
        println!("Receives gateway, storage-server and DNS-server input and writes the manager's extra-input files.");
        println!("--check validates the file and the collector's credential and certificate files, prints config_ok,");
        println!("        connects to nothing, binds nothing and exits 0.");
        println!("SIGTERM and SIGINT stop the loop, flush, save the state and write a final health record.");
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

    fn args(items: &[&str]) -> std::vec::IntoIter<OsString> {
        items.iter().map(OsString::from).collect::<Vec<_>>().into_iter()
    }

    #[test]
    fn config_is_required_once_and_must_be_absolute() {
        assert!(parse_args(args(&["--config", "/etc/spud-feeds/feedsd.json"])).is_ok());
        assert!(parse_args(args(&["--config", "/a.json", "--check"])).is_ok());
        assert_eq!(parse_args(args(&[])).unwrap_err(), "feedsd_argument_missing");
        assert_eq!(parse_args(args(&["--config", "a.json"])).unwrap_err(), "feedsd_path_not_absolute");
        assert_eq!(parse_args(args(&["--config", "/a", "--config", "/b"])).unwrap_err(), "feedsd_argument_invalid");
        assert_eq!(parse_args(args(&["--config", "/a", "--bogus"])).unwrap_err(), "feedsd_argument_invalid");
    }
}
