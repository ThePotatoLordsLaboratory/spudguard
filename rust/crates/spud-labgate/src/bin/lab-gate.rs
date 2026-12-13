#![forbid(unsafe_code)]
use spud_labgate::{Broker, Config, Error, FileNotifier, Result};
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
};
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    tracing_subscriber::fmt().json().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    if let Err(e) = run().await {
        tracing::error!(code = e.code());
        std::process::exit(1);
    }
}
async fn run() -> Result<()> {
    spud_sys::make_non_dumpable().map_err(|_| Error("hardening_fault"))?;
    let path = std::env::args().nth(1).unwrap_or_else(|| "/etc/spudguard/labgate.toml".into());
    let (config, digest) = Config::load(Path::new(&path))?;
    tracing::info!(config_digest = digest, code = "config_loaded");
    let notifier = FileNotifier(config.state_dir.join("phone-outbox.jsonl"));
    let socket = config.socket.clone();
    let broker = Arc::new(Mutex::new(Broker::open(config, Box::new(notifier))?));
    // Never unlink an existing socket automatically: a stale path requires operator review.
    let parent = socket.parent().ok_or(Error("socket_parent"))?;
    let metadata = std::fs::symlink_metadata(parent).map_err(|_| Error("socket_parent"))?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || ![0, spud_store::fs::current_uid()].contains(&metadata.uid())
        || metadata.mode() & 0o022 != 0
    {
        return Err(Error("socket_parent"));
    }
    let listener = tokio::net::UnixListener::bind(&socket).map_err(|_| Error("socket_bind"))?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).map_err(|_| Error("socket_mode"))?;
    let sweep = broker.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(100));
        loop {
            interval.tick().await;
            let result =
                spud_labgate::now().and_then(|at| sweep.lock().map_err(|_| Error("custody_fault"))?.expire(at));
            if let Err(e) = result {
                tracing::error!(code = e.code());
            }
        }
    });
    spud_labgate::serve(listener, broker).await
}
