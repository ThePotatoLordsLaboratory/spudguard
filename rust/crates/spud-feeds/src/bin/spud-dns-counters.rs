//! `spud-dns-counters`: one hour's DNS counters, made on the DNS machine ([`spud_feeds::dns_counters`]).
//!
//! Reads the hour's query-log rows on standard input (one JSON object per line, or the lines of
//! `sqlite3 -json`) and prints one counters document. No query name is ever printed.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use spud_feeds::dns_counters::{CountersConfig, Counter, Lists};
use std::ffi::OsString;
use std::path::PathBuf;

/// `--config ABSOLUTE_FILE` and `--hour-start UNIX_SECONDS`, each once. Anything else is refused.
fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<(PathBuf, i64), &'static str> {
    let (mut config, mut hour) = (None, None);
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--config") if config.is_none() => {
                let path = PathBuf::from(args.next().ok_or("counters_argument_missing")?);
                if !path.is_absolute() {
                    return Err("counters_path_not_absolute");
                }
                config = Some(path);
            }
            Some("--hour-start") if hour.is_none() => {
                let v = args.next().ok_or("counters_argument_missing")?;
                let v = v.to_str().filter(|s| !s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit()));
                hour = Some(v.and_then(|s| s.parse().ok()).ok_or("hour_start_invalid")?);
            }
            _ => return Err("counters_argument_invalid"),
        }
    }
    Ok((config.ok_or("counters_argument_missing")?, hour.ok_or("counters_argument_missing")?))
}

fn run() -> Result<(), &'static str> {
    let (path, hour) = parse_args(std::env::args_os().skip(1))?;
    let cfg = CountersConfig::load(&path)?;
    let lists = Lists::load(&cfg)?;
    let mut counter = Counter::new(hour, &cfg, lists)?;
    counter.read_lines(std::io::stdin().lock())?;
    let doc = counter.document();
    spud_feeds::dns_counters::check_document(&doc)?;
    println!("{}", String::from_utf8(spud_proto::canonical::to_vec(&doc)).map_err(|_| "output_failed")?);
    Ok(())
}

fn main() {
    if std::env::args_os().skip(1).eq([OsString::from("--help")]) {
        println!("Usage: spud-dns-counters --config ABSOLUTE_FILE --hour-start UNIX_SECONDS < rows");
        println!("Counts one hour's DNS rows per client address (long names, parent zones, text lookups,");
        println!("list matches by id) and prints one document. No query name is ever printed.");
        return;
    }
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(1);
    }
}
