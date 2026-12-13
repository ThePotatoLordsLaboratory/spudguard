//! `spud-dns-hours`: hourly per-device DNS rows (`spudguard.dns_device_hour/v1`) from a DNS
//! server's query log, for `spud-network-summary --dns-hours`
//! ([`spud_flow::device_profile::dns_ingest`]).
//!
//! One run per call (from a timer after each hour, or attended over an export). Reads the query
//! log from a file or standard input, writes the row file and its own state, and prints one JSON
//! status line of counts and fixed codes. Exit 0: `ok`; 3: `partial` (rows and state written, but
//! records were over the cap or lines were refused); 1: refused or failed, nothing written, one
//! fixed code on standard error. No network, no process, no name in any output but the rows'
//! registrable domains.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

use spud_flow::device_profile::dns_ingest::{
    DEFAULT_KEEP_HOURS, DEFAULT_MAX_INPUT_BYTES, InputFormat, InputSource, ProducerConfig, RunOptions, run,
};
use std::ffi::OsString;
use std::hash::BuildHasher;
use std::path::PathBuf;

const USAGE: &str = "Usage: spud-dns-hours --input ABSOLUTE_FILE|- --state ABSOLUTE_FILE --output ABSOLUTE_FILE\n\
    \x20 [--format jsonl|csv] [--until-unix N] [--settle-secs N] [--lookback-hours N] [--keep-hours N]\n\
    \x20 [--max-input-bytes N] [--counts-only]\n\
Writes spudguard.dns_device_hour/v1 rows of finished UTC hours from a DNS query log (JSON lines\n\
of the query-log table or API, or CSV timestamp,client_ip,qname,qtype,rcode), in time order.\n\
Only counts and at most three registrable domains per row are written (none with --counts-only);\n\
nothing is sent anywhere.";

fn set<T>(slot: &mut Option<T>, v: T) -> Result<(), &'static str> {
    if slot.is_some() {
        return Err("dns_hours_argument_repeated");
    }
    *slot = Some(v);
    Ok(())
}

fn number<T: std::str::FromStr>(v: &OsString) -> Result<T, &'static str> {
    v.to_str().filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).and_then(|s| s.parse().ok()).ok_or("dns_hours_argument_invalid")
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn parse_args(mut args: impl Iterator<Item = OsString>, now: u64) -> Result<RunOptions, &'static str> {
    let (mut input, mut state, mut output, mut format) = (None, None, None, None);
    let (mut until, mut settle, mut lookback, mut keep, mut max_bytes) = (None, None, None, None, None);
    let mut counts_only = false;
    while let Some(flag) = args.next() {
        if flag == "--counts-only" {
            if counts_only {
                return Err("dns_hours_argument_repeated");
            }
            counts_only = true;
            continue;
        }
        let value = args.next().ok_or("dns_hours_argument_missing")?;
        match flag.to_str() {
            Some("--input") => {
                let v = if value == "-" { InputSource::Stdin } else { InputSource::File(PathBuf::from(value)) };
                set(&mut input, v)?;
            }
            Some("--state") => set(&mut state, PathBuf::from(value))?,
            Some("--output") => set(&mut output, PathBuf::from(value))?,
            Some("--format") => set(&mut format, value.to_str().and_then(InputFormat::parse).ok_or("dns_hours_argument_invalid")?)?,
            Some("--until-unix") => set(&mut until, number(&value)?)?,
            Some("--settle-secs") => set(&mut settle, number(&value)?)?,
            Some("--lookback-hours") => set(&mut lookback, number(&value)?)?,
            Some("--keep-hours") => set(&mut keep, number(&value)?)?,
            Some("--max-input-bytes") => set(&mut max_bytes, number(&value)?)?,
            _ => return Err("dns_hours_argument_invalid"),
        }
    }
    let mut cfg = ProducerConfig::new(until.unwrap_or(now));
    if let Some(s) = settle {
        cfg.settle_secs = s;
    }
    if let Some(l) = lookback {
        cfg.lookback_hours = l;
    }
    cfg.validate()?;
    Ok(RunOptions {
        input: input.ok_or("dns_hours_argument_missing")?,
        format: format.unwrap_or(InputFormat::Jsonl),
        state: state.ok_or("dns_hours_argument_missing")?,
        output: output.ok_or("dns_hours_argument_missing")?,
        cfg,
        keep_hours: keep.unwrap_or(DEFAULT_KEEP_HOURS),
        max_input_bytes: max_bytes.unwrap_or(DEFAULT_MAX_INPUT_BYTES),
        counts_only,
    })
}

fn main() {
    if std::env::args_os().skip(1).eq([OsString::from("--help")]) {
        println!("{USAGE}");
        return;
    }
    let result = parse_args(std::env::args_os().skip(1), now_unix()).and_then(|opts| {
        // A fresh state's filter is keyed by a per-process random value (std's own seed).
        let seed = std::collections::hash_map::RandomState::new().hash_one(now_unix());
        run(&opts, &mut std::io::stdin().lock(), seed)
    });
    match result {
        Ok(status) => match serde_json::to_string(&status) {
            Ok(line) => {
                println!("{line}");
                if status.status != "ok" {
                    std::process::exit(3);
                }
            }
            Err(_) => {
                eprintln!("dns_hours_status_write_failed");
                std::process::exit(1);
            }
        },
        Err(code) => {
            eprintln!("{code}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Result<RunOptions, &'static str> {
        parse_args(v.iter().map(OsString::from), 1_800_000_000)
    }

    #[test]
    fn arguments_are_strict() {
        let ok = args(&["--input", "-", "--state", "/s/st", "--output", "/o/rows.jsonl"]).unwrap();
        assert_eq!((ok.input, ok.format, ok.keep_hours, ok.cfg.until_unix), (InputSource::Stdin, InputFormat::Jsonl, 48, 1_800_000_000));
        let full = args(&[
            "--input", "/i/log.csv", "--format", "csv", "--state", "/s/st", "--output", "/o/r", "--until-unix", "1800003600",
            "--settle-secs", "0", "--lookback-hours", "744", "--keep-hours", "168", "--max-input-bytes", "1000",
        ])
        .unwrap();
        assert_eq!((full.cfg.lookback_hours, full.cfg.settle_secs, full.max_input_bytes, full.counts_only), (744, 0, 1000, false));
        let counts = args(&["--counts-only", "--input", "-", "--state", "/s", "--output", "/o"]).unwrap();
        assert!(counts.counts_only);
        assert_eq!(args(&["--counts-only", "--counts-only"]).unwrap_err(), "dns_hours_argument_repeated");
        assert_eq!(args(&["--input", "-", "--input", "-"]).unwrap_err(), "dns_hours_argument_repeated");
        assert_eq!(args(&["--input", "-", "--state", "/s"]).unwrap_err(), "dns_hours_argument_missing");
        assert_eq!(args(&["--format", "xml"]).unwrap_err(), "dns_hours_argument_invalid");
        assert_eq!(args(&["--until-unix", "-5"]).unwrap_err(), "dns_hours_argument_invalid");
        assert_eq!(args(&["--lookback-hours", "745", "--input", "-", "--state", "/s", "--output", "/o"]).unwrap_err(), "dns_hours_argument_invalid");
        assert_eq!(args(&["--verbose", "1"]).unwrap_err(), "dns_hours_argument_invalid");
        assert_eq!(args(&["--input"]).unwrap_err(), "dns_hours_argument_missing");
    }
}
