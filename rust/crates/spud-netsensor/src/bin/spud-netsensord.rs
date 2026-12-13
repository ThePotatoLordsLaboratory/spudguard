//! `spud-netsensord`: capture the host's own traffic on one interface and write privacy-typed
//! records continuously from one configuration file.
//!
//! Nothing is installed, enabled or started by this program on its own; it opens only the capture
//! interface named in the configuration and writes only the two files named there. It needs
//! `CAP_NET_RAW` to open the capture and no other privilege.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

use spud_netsensor::service::{self, CONFIG_OK, ServiceConfig};
use std::ffi::OsString;
use std::path::PathBuf;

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
                let value = args.next().ok_or("netsensord_argument_missing")?;
                let path = PathBuf::from(value);
                if !path.is_absolute() {
                    return Err("netsensord_path_not_absolute");
                }
                config = Some(path);
            }
            Some("--check") if !check => check = true,
            _ => return Err("netsensord_argument_invalid"),
        }
    }
    let config = config.ok_or("netsensord_argument_missing")?;
    Ok(Args { config, check })
}

fn run() -> Result<(), &'static str> {
    let args = parse_args(std::env::args_os().skip(1))?;
    let cfg = ServiceConfig::load(&args.config).map_err(|e| e.code())?;
    if args.check {
        // Without `shared_output_dir` this opens nothing; with it, it only inspects (lstat) the
        // directory and the record files already in it.
        if let Some(dir) = cfg.check_shared_output().map_err(|e| e.code())? {
            println!("{}", service::shared_output_report(&dir));
        }
        println!("{CONFIG_OK}");
        return Ok(());
    }
    let outcome = service::run_live(&cfg).map_err(|e| e.code())?;
    if outcome.ok() {
        println!(
            "netsensord_stopped frames={} records={} record_lines={} rotations={}",
            outcome.frames, outcome.records, outcome.record_lines_written, outcome.rotations,
        );
        Ok(())
    } else {
        Err(outcome.last_error.unwrap_or("netsensord_failed"))
    }
}

fn main() {
    if std::env::args_os().skip(1).eq([OsString::from("--help")]) {
        println!("Usage: spud-netsensord --config ABSOLUTE_FILE [--check]");
        println!("Captures the host's own traffic on one interface and writes privacy-typed records.");
        println!("--check validates the file (and a shared_output_dir), prints config_ok, opens no capture and exits 0.");
        println!("SIGTERM and SIGINT stop the capture cleanly and write a final health record.");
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
        assert!(parse_args(args(&["--config", "/etc/spud-netsensor/netsensord.json"]).into_iter()).is_ok());
        assert!(parse_args(args(&["--config", "/etc/spud-netsensor/netsensord.json", "--check"]).into_iter()).is_ok());
        assert_eq!(parse_args(args(&[]).into_iter()).unwrap_err(), "netsensord_argument_missing");
        assert_eq!(parse_args(args(&["--config"]).into_iter()).unwrap_err(), "netsensord_argument_missing");
        assert_eq!(
            parse_args(args(&["--config", "netsensord.json"]).into_iter()).unwrap_err(),
            "netsensord_path_not_absolute"
        );
        assert_eq!(
            parse_args(args(&["--config", "/a.json", "--config", "/b.json"]).into_iter()).unwrap_err(),
            "netsensord_argument_invalid"
        );
        assert_eq!(
            parse_args(args(&["--config", "/a.json", "--check", "--check"]).into_iter()).unwrap_err(),
            "netsensord_argument_invalid"
        );
        assert_eq!(
            parse_args(args(&["--config", "/a.json", "--bogus"]).into_iter()).unwrap_err(),
            "netsensord_argument_invalid"
        );
    }
}
