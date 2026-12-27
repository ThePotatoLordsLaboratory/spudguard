//! `spud-rootwatch`: reads the root-only places the sensor cannot open and writes its state
//! file for it, and its own side file of when each kept hash was last read in full
//! (`docs/ROOT-READER.md`). Run by systemd as a short one-shot (`units/spud-rootwatch.service`);
//! takes no arguments; keeps between runs only those two files.
//!
//! It is built from two files of this crate only ([`rootwatch`] and
//! [`rootwatch_format`]); it does not use the sensor's library, so the sensor's network,
//! storage and configuration code is not part of this program.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

#[allow(dead_code)]
#[path = "rootwatch.rs"]
mod rootwatch;
#[allow(dead_code)]
#[path = "rootwatch_format.rs"]
mod rootwatch_format;
#[allow(dead_code)]
#[path = "rootwatch_proc.rs"]
mod rootwatch_proc;

use std::process::ExitCode;

fn main() -> ExitCode {
    // Nothing from outside steers what is read: no argument, no environment.
    if std::env::args_os().len() > 1 {
        eprintln!("spud-rootwatch: refused arguments (it takes none)");
        return ExitCode::from(2);
    }
    let cfg = rootwatch::RunConfig { owner: nix::unistd::geteuid().as_raw(), ..rootwatch::RunConfig::production() };
    if cfg.owner != 0 {
        eprintln!("spud-rootwatch: refused not_root");
        return ExitCode::from(2);
    }
    let wait = rootwatch::spacing_wait(&cfg.out_dir, std::time::SystemTime::now());
    if !wait.is_zero() {
        std::thread::sleep(wait);
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    match rootwatch::run(&cfg, now_ms) {
        Ok((state, report)) => {
            // One line, counts and codes only; `side=not_saved` when the side file could not be
            // written (the state was still published).
            eprintln!("{}", rootwatch::summary_with(&state, &report));
            // Best-effort bounded `/proc/<pid>/exe` pass into sibling `proc.v1`; never breaks FIM.
            match rootwatch_proc::scan_and_write(&cfg.out_dir, std::path::Path::new("/proc"), now_ms, cfg.owner) {
                Ok(ps) => eprintln!("{}", rootwatch_proc::summary(&ps)),
                Err(code) => eprintln!("spud-rootwatch-proc: skipped {code}"),
            }
            ExitCode::SUCCESS
        }
        Err(code) => {
            eprintln!("spud-rootwatch: failed {code}");
            ExitCode::FAILURE
        }
    }
}
