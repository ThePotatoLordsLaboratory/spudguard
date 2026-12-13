//! `spud-dns-fetch`: one run of the DNS fetcher ([`spud_feeds::dns_fetch`]), from a timer.
//!
//! With a `controller` block it first reads the network controller's client list over pinned TLS
//! (for device claims). It runs the configured `ssh` to the configured DNS server's restricted
//! export, keeps its bounded store in the private state directory, and appends one recorded
//! document to the configured output file for `spud-feedsd`'s DNS input. It prints one JSON status line, also
//! written to `status.json`. Exit 0 when the run was `ok`; 1 when it was `degraded` (a document
//! saying so was still written when possible) or could not start (a fixed code on standard error).
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use spud_feeds::dns_fetch::{FetchConfig, run_configured};
use std::ffi::OsString;
use std::path::PathBuf;

/// `--config ABSOLUTE_FILE` once, and optionally `--check` once. Anything else is refused.
fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<(PathBuf, bool), &'static str> {
    let mut config = None;
    let mut check = false;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--config") if config.is_none() => {
                let path = PathBuf::from(args.next().ok_or("dns_fetch_argument_missing")?);
                if !path.is_absolute() {
                    return Err("dns_fetch_path_not_absolute");
                }
                config = Some(path);
            }
            Some("--check") if !check => check = true,
            _ => return Err("dns_fetch_argument_invalid"),
        }
    }
    Ok((config.ok_or("dns_fetch_argument_missing")?, check))
}

fn run() -> Result<bool, &'static str> {
    let (path, check) = parse_args(std::env::args_os().skip(1))?;
    if check {
        FetchConfig::load(&path)?;
        println!("config_ok");
        return Ok(true);
    }
    let cfg = FetchConfig::load_for_start(&path)?;
    let status = run_configured(&cfg)?;
    println!("{}", serde_json::to_string(&status).map_err(|_| "status_write_failed")?);
    Ok(status.status == "ok")
}

fn main() {
    if std::env::args_os().skip(1).eq([OsString::from("--help")]) {
        println!("Usage: spud-dns-fetch --config ABSOLUTE_FILE [--check]");
        println!("Fetches the DNS server's query metadata over pinned SSH and appends one summary document");
        println!("for spud-feedsd's DNS input; with a controller block, first reads the controller's client list");
        println!("for device claims. --check validates the file, connects to nothing and exits 0.");
        return;
    }
    match run() {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(code) => {
            eprintln!("{code}");
            std::process::exit(1);
        }
    }
}
