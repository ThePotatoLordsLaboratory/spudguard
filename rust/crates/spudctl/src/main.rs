//! Local, explicit-input operator CLI.
#![forbid(unsafe_code)]
fn main() -> std::process::ExitCode {
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1) {
        let limit = match args.first().map(String::as_str) {
            Some("resources") => 3 + spudctl::ops_cli::MAX_ARGS,
            // release rollback --config C --to ID --skip CHECKS --reason TEXT --apply
            Some("release") => 13,
            Some("capability-review") => 9,
            Some("remediate") => 8,
            Some(verb) if spudctl::operator_check::VERBS.contains(&verb) => spudctl::operator_check::max_args(verb),
            Some("pki" | "site" | "fleet") => 3 + spudctl::ops_cli::MAX_ARGS,
            _ => 2,
        };
        match arg.into_string() {
            Ok(s) if s.len() <= 4096 && args.len() < limit => {
                args.push(s)
            }
            _ => {
                eprintln!("invalid_arguments");
                return std::process::ExitCode::from(2);
            }
        }
    }
    let (code, out) = spudctl::cli::main_result(&args);
    println!("{out}");
    std::process::ExitCode::from(code)
}
