//! `sg-verdict-eval`: the verdict contract version 2 evaluation (see
//! `spud_ai::verdict_eval::cli`). `check` contacts nothing; `run` and `report` need
//! `--approved-window`, and `--permit` for a model that can reach the shared host.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match spud_ai::verdict_eval::cli::main(&args) {
        Ok(line) => {
            println!("{line}");
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("sg-verdict-eval: {}", error.code());
            std::process::ExitCode::from(2)
        }
    }
}
