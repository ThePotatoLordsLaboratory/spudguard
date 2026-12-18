//! Local, explicit-input operator CLI.
#![forbid(unsafe_code)]
fn main() -> std::process::ExitCode {
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1) {
        let limit = spudctl::cli::arg_limit(args.first().map(String::as_str));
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
