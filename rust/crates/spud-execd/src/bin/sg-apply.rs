//! Check/preflight and root kernel-console bridge cleanup CLI; activation remains unavailable.
#![forbid(unsafe_code)]
use std::io::Read;
fn main() -> std::process::ExitCode {
    if spud_sys::make_non_dumpable().is_err() {
        eprintln!("non_dumpable_failed");
        return std::process::ExitCode::from(2);
    }
    if let Some(code) = spud_execd::dispatch::run("sg-apply") { return code; }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if (args.len() == 2 && args.first().is_some_and(|s| s == "--console-release"))
        || (args.len() == 1 && args.first().is_some_and(|s| s == "--console-breakglass-release-all")) {
        let selector = if args.len() == 2 { args.get(1).and_then(|s| s.to_str()) } else { None };
        if args.len() == 2 && selector.is_none() {
            eprintln!("cleanup_selector"); return std::process::ExitCode::from(2);
        }
        return match spud_execd::local::console_cleanup(std::path::Path::new(spud_execd::config::DEFAULT_CONFIG), selector) {
            Ok(()) => { eprintln!("bridge_cleanup_verified"); std::process::ExitCode::SUCCESS },
            Err(e) => { eprintln!("{}", e.code()); std::process::ExitCode::from(2) },
        };
    }
    if args.len() == 2 && args.first().is_some_and(|s| s == "--console-breaker") {
        let verb = args.get(1).and_then(|s| s.to_str()).unwrap_or_default();
        return match spud_execd::local::console_breaker(std::path::Path::new(spud_execd::config::DEFAULT_CONFIG), verb) {
            Ok(line) => { println!("{line}"); std::process::ExitCode::SUCCESS },
            Err(e) => { eprintln!("{}", e.code()); std::process::ExitCode::from(2) },
        };
    }
    if args.len() == 1 && args.first().is_some_and(|s| s == "--preflight") {
        return match spud_execd::local::preflight(std::path::Path::new(spud_execd::config::DEFAULT_CONFIG)) {
            Ok(()) => { eprintln!("preflight_validated_execution_unqualified"); std::process::ExitCode::SUCCESS },
            Err(e) => { eprintln!("{}", e.code()); std::process::ExitCode::from(2) },
        };
    }
    if args.len() != 1 || args.first().is_none_or(|s| s != "--check-record") {
        eprintln!("explicit_check_input_required");
        return std::process::ExitCode::from(2);
    }
    let mut raw = Vec::new();
    if std::io::stdin().take(131073).read_to_end(&mut raw).is_err() || raw.len() > 131072 {
        eprintln!("input_capacity");
        return std::process::ExitCode::from(2);
    }
    if spud_execd::record::AdmittedRecord::parse(&raw).map(|_| ()).map_err(|_| ()).is_err() {
        eprintln!("invalid_input");
        return std::process::ExitCode::from(2);
    }
    eprintln!("input_validated_execution_unqualified");
    std::process::ExitCode::SUCCESS
}
