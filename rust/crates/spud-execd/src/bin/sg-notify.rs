//! Dedicated bounded notification consumer; never called by a release path.
#![forbid(unsafe_code)]
use std::path::Path;
fn run() -> Result<(), spud_proto::Rejected> {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--cycle"] { return Err(spud_proto::Rejected::new("explicit_cycle_required")); }
    if !Path::new("/etc/spudguard/notify.hmac").try_exists().map_err(|_| spud_proto::Rejected::new("notify_credentials_custody"))? {
        eprintln!("notify_not_configured: credentials absent; delivery refused; outbox retained");
        return Ok(());
    }
    // The token is optional. Free public ntfy publishes to an unguessable topic.
    let token = Path::new("/etc/spudguard/notify.token");
    let token = if token.try_exists().map_err(|_| spud_proto::Rejected::new("notify_credentials_custody"))? { Some(token) } else { None };
    let root = spud_execd::config::LocalConfig::load(Path::new(spud_execd::config::DEFAULT_CONFIG))?.state_root;
    // Stage A4: this internet-facing process may write only notifications/; both
    // the verifier's and the applier's domains must be read-only here.
    spud_execd::state_custody::enforce(&root, "sg-notify", "cycle")?;
    let (raw, _) = spud_execd::privfile::read_trusted_config(Path::new("/etc/spudguard/notify.json"), 4096).map_err(|_| spud_proto::Rejected::new("notify_config"))?;
    let v = spud_proto::strict::parse(&raw, &spud_proto::strict::Limits::MANIFEST).map_err(|_| spud_proto::Rejected::new("notify_config"))?;
    let text = |k| v.get(k).and_then(spud_proto::Value::as_str).ok_or(spud_proto::Rejected::new("notify_config"));
    use spud_execd::clock::Clock;
    let signing_key = Path::new("/etc/spudguard/receipt.seed");
    let signing_key = if signing_key.try_exists().map_err(|_| spud_proto::Rejected::new("receipt_key_custody"))? { Some(signing_key) } else { None };
    spud_execd::notify::cycle(&root, text("base_url")?, text("topic")?, token, Path::new("/etc/spudguard/notify.hmac"), signing_key, spud_execd::clock::SystemClock.wall_ms() / 1000, &mut spud_execd::notify::Curl)?;
    Ok(())
}
fn main() -> std::process::ExitCode {
    if spud_sys::make_non_dumpable().is_err() {
        eprintln!("non_dumpable_failed");
        return std::process::ExitCode::from(2);
    }
    match run() { Ok(()) => std::process::ExitCode::SUCCESS, Err(e) => { eprintln!("{}", e.code()); std::process::ExitCode::from(2) } }
}
