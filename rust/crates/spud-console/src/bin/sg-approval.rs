//! Separate authority-free frontend. Not linked into the read-only console router.
#![forbid(unsafe_code)]
mod approval;
fn main() -> std::process::ExitCode {
    match approval::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => { eprintln!("approval_frontend_unavailable"); std::process::ExitCode::from(2) }
    }
}
