//! Namespace-only SIGKILL injection. This entire module is absent in release.
use std::sync::atomic::{AtomicUsize, Ordering};
static NEXT: AtomicUsize = AtomicUsize::new(0);
pub fn point(label: &str) {
    if !crate::dispatch::test_namespace() || std::env::var_os("SPUDGUARD_CRASH_TRACE").is_none() {
        return;
    }
    let n = NEXT.fetch_add(1, Ordering::SeqCst) + 1;
    eprintln!("CRASH_POINT {n} {label}");
    if std::env::var("SPUDGUARD_CRASH_AT").ok().and_then(|s| s.parse::<usize>().ok()) == Some(n) {
        let _ = nix::sys::signal::kill(nix::unistd::getpid(), nix::sys::signal::Signal::SIGKILL);
        std::process::abort(); // never continue if signal delivery unexpectedly fails
    }
}
pub fn file(path: &std::path::Path, phase: &str) {
    let parent = path.parent().and_then(|p| p.file_name()).and_then(|s| s.to_str()).unwrap_or("root");
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("unknown");
    // Labels are private test evidence, never file contents.
    point(&format!("{parent}/{name}:{phase}"));
}
