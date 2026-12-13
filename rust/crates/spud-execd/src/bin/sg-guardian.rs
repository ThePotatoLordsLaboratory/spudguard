//! Check/preflight CLI; activation remains unavailable.
#![forbid(unsafe_code)]
use std::io::Read;
fn main() -> std::process::ExitCode {
    if spud_sys::make_non_dumpable().is_err() {
        eprintln!("non_dumpable_failed");
        return std::process::ExitCode::from(2);
    }
    if let Some(mode) = std::env::args().nth(1)
        && matches!(mode.as_str(), "--time-sync" | "--lan-time" | "--guardian-health") {
        return match if std::env::args().count() == 2 { spud_execd::supervision::run(&mode) }
            else { Err(spud_proto::Rejected::new("invalid_arguments")) } {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => { eprintln!("{}", e.code()); std::process::ExitCode::from(2) },
        };
    }
    if let Some(code) = spud_execd::dispatch::run("sg-guardian") { return code; }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args.first().is_some_and(|s| s == "--preflight") {
        return match spud_execd::local::preflight(std::path::Path::new(spud_execd::config::DEFAULT_CONFIG)) {
            Ok(()) => { eprintln!("preflight_validated_execution_unqualified"); std::process::ExitCode::SUCCESS },
            Err(e) => { eprintln!("{}", e.code()); std::process::ExitCode::from(2) },
        };
    }
    if args.len() != 1 || args.first().is_none_or(|s| s != "--check-intent") {
        eprintln!("explicit_check_input_required");
        return std::process::ExitCode::from(2);
    }
    let mut raw = Vec::new();
    if std::io::stdin().take(131073).read_to_end(&mut raw).is_err() || raw.len() > 131072 {
        eprintln!("input_capacity");
        return std::process::ExitCode::from(2);
    }
    if spud_response::intent::Intent::decode(&raw).map(|_| ()).map_err(|_| ()).is_err() {
        eprintln!("invalid_input");
        return std::process::ExitCode::from(2);
    }
    eprintln!("input_validated_execution_unqualified");
    std::process::ExitCode::SUCCESS
}
