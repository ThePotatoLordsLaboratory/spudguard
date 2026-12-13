//! lab-ssh SOCKET: read one bounded JSON request on stdin, half-close, print JSON reply.
//! Codes are never command-line arguments. No direct-SSH fallback.
#![forbid(unsafe_code)]
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    time::Duration,
};
fn main() {
    if run().is_err() {
        eprintln!("labgate_client_fault");
        std::process::exit(1);
    }
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let socket = std::env::args().nth(1).ok_or("socket_required")?;
    let mut raw = vec![];
    std::io::stdin().take(65537).read_to_end(&mut raw)?;
    let _: spud_labgate::Request = spud_labgate::decode(&raw)?;
    let mut stream = UnixStream::connect(socket)?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.set_read_timeout(Some(Duration::from_secs(3620)))?;
    stream.write_all(&raw)?;
    stream.shutdown(Shutdown::Write)?;
    let mut reply = vec![];
    stream.take(10_000_001).read_to_end(&mut reply)?;
    if reply.len() > 10_000_000 {
        return Err("reply_limit".into());
    }
    let response: spud_labgate::Reply = serde_json::from_slice(&reply)?;
    std::io::stdout().write_all(&reply)?;
    if response.code != "window_open" && (response.code != "session_end" || response.status != Some(0)) {
        std::process::exit(1);
    }
    Ok(())
}
