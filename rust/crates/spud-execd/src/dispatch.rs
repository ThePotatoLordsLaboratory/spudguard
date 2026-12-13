//! Shared bridge lease (Q1, Q2) dispatch. Only fixtures and custody overrides are debug-only.
use std::process::ExitCode;
pub fn test_namespace() -> bool {
    #[cfg(debug_assertions)]
    {
        std::env::var("SPUDGUARD_NETNS_TEST").as_deref() == Ok("1")
            && std::fs::read_to_string("/proc/self/uid_map").is_ok_and(|s| !s.contains("4294967295"))
            && std::fs::read_link("/proc/self/ns/net").ok() != std::fs::read_link("/proc/1/ns/net").ok()
            && nix::unistd::geteuid().as_raw() == 0
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}
pub fn run(role: &str) -> Option<ExitCode> {
    let mode = std::env::args().nth(1)?;
    if mode != "--netns-test" && mode != "--lease" {
        return None;
    }
    let result = flow::run(role, &mode);
    Some(match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if role == "sg-verify" && mode == "--lease" && std::env::args().nth(2).is_some_and(|v| v.starts_with("request-") || v == "lease-status") {
                if e.code() != "request_refused" { eprintln!("{}: {}", e.code(), flow::request::explanation(e.code())); }
            } else { eprintln!("{}", e.code()); }
            ExitCode::from(2)
        }
    })
}
pub(crate) mod flow;

/// Shared host approval adapter for local release commands.
pub use flow::release_approval;
