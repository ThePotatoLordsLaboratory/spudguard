//! Explicit, file-only counted-line import. Never opens a listener or invokes response actions.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

use spud_flow::model::Version;
use spud_flow::traffic::{CountedScope, MAX_IMPORT_RECORDS, encode_snapshot, summarize_counted};
use std::ffi::OsString;
use std::io::BufReader;
use std::path::PathBuf;

struct Args {
    input: PathBuf,
    output: PathBuf,
    scope: CountedScope,
    max_records: u64,
}

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<Args, &'static str> {
    let mut input = None;
    let mut output = None;
    let mut exporter = None;
    let mut listener = None;
    let mut version = None;
    let mut max_records = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("traffic_argument_missing")?;
        match flag.to_str() {
            Some("--input") if input.is_none() => input = Some(PathBuf::from(value)),
            Some("--output") if output.is_none() => output = Some(PathBuf::from(value)),
            Some("--exporter") if exporter.is_none() => {
                exporter = Some(
                    value
                        .to_str()
                        .ok_or("traffic_argument_invalid")?
                        .parse()
                        .map_err(|_| "traffic_argument_invalid")?,
                );
            }
            Some("--listener") if listener.is_none() => {
                listener = Some(
                    value
                        .to_str()
                        .ok_or("traffic_argument_invalid")?
                        .parse()
                        .map_err(|_| "traffic_argument_invalid")?,
                );
            }
            Some("--version") if version.is_none() => {
                version = Some(match value.to_str() {
                    Some("9") => Version::NetflowV9,
                    Some("10") => Version::Ipfix,
                    _ => return Err("traffic_argument_invalid"),
                });
            }
            Some("--max-records") if max_records.is_none() => {
                let count: u64 = value
                    .to_str()
                    .ok_or("traffic_argument_invalid")?
                    .parse()
                    .map_err(|_| "traffic_argument_invalid")?;
                if count == 0 || count > MAX_IMPORT_RECORDS {
                    return Err("traffic_record_limit_invalid");
                }
                max_records = Some(count);
            }
            _ => return Err("traffic_argument_invalid"),
        }
    }
    let input = input.ok_or("traffic_argument_missing")?;
    let output = output.ok_or("traffic_argument_missing")?;
    if !input.is_absolute() || !output.is_absolute() || input == output {
        return Err("traffic_path_invalid");
    }
    Ok(Args {
        input,
        output,
        scope: CountedScope {
            exporter: exporter.ok_or("traffic_argument_missing")?,
            listener: listener.ok_or("traffic_argument_missing")?,
            version: version.ok_or("traffic_argument_missing")?,
        },
        max_records: max_records.unwrap_or(MAX_IMPORT_RECORDS),
    })
}

fn run() -> Result<(), &'static str> {
    let args = parse_args(std::env::args_os().skip(1))?;
    let input = spud_store::fs::open_regular_reader(&args.input).map_err(|_| "traffic_input_open_failed")?;
    let snapshot = summarize_counted(&mut BufReader::with_capacity(8192, input), args.scope, args.max_records)?;
    let bytes = encode_snapshot(&snapshot)?;
    spud_store::fs::write_private_file_atomic(&args.output, &bytes).map_err(|_| "traffic_output_write_failed")?;
    println!(
        "traffic_snapshot_written records={} rows={} omitted={}",
        snapshot.records_seen,
        snapshot.rows.len(),
        snapshot.omitted_records,
    );
    Ok(())
}

fn main() {
    if std::env::args_os().skip(1).eq([OsString::from("--help")]) {
        println!(concat!(
            "Usage: spud-traffic-report --input ABSOLUTE_FILE --output ABSOLUTE_SNAPSHOT ",
            "--exporter SOCKET --listener N --version 9|10 [--max-records N]",
        ));
        println!("Imports counted JSONL only; maximum 8192 bytes per line and 100000 records.");
        println!("Output parent must already be a private owner-only directory.");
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

    fn arguments() -> Vec<OsString> {
        [
            "--input",
            "/private/flows.jsonl",
            "--output",
            "/private/traffic.json",
            "--exporter",
            "192.0.2.1:2055",
            "--listener",
            "0",
            "--version",
            "10",
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    }

    #[test]
    fn traffic_cli_requires_explicit_scope_and_refuses_caps_and_duplicates() {
        assert!(parse_args(arguments().into_iter()).is_ok());
        for flag in ["--exporter", "--listener", "--version"] {
            let mut args = arguments();
            let position = args.iter().position(|arg| arg.to_str() == Some(flag)).unwrap();
            args.drain(position..position + 2);
            assert!(parse_args(args.into_iter()).is_err());
        }
        for cap in ["0", "100001"] {
            let mut args = arguments();
            args.extend([OsString::from("--max-records"), OsString::from(cap)]);
            assert!(matches!(parse_args(args.into_iter()), Err("traffic_record_limit_invalid")));
        }
        let mut args = arguments();
        args.extend([OsString::from("--listener"), OsString::from("1")]);
        assert!(parse_args(args.into_iter()).is_err());
    }
}
