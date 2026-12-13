//! A report filesystem may stall inside the store's leased open. An exec'd reader has its
//! own SQLite lock registry and returns only the escaped Network fragment over a bounded pipe.

use crate::{network, views};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    process::{ExitCode, Stdio},
    time::Instant,
};
use time::Date;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, process::Command, sync::oneshot};

const HELPER: &str = "--internal-network-report-fragment";
const MAX_REQUEST_BYTES: usize = 32 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    directory: Vec<u8>,
    day: Option<String>,
    now_bits: u64,
}

/// Dispatch before the console or manager CLI opens any settings, database, or listener.
#[doc(hidden)]
pub fn network_reader_entry() -> Option<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(OsStr::new(HELPER)) {
        return None;
    }
    let ok = args.next().is_none() && run(io::stdin().lock(), io::stdout().lock()).is_ok();
    Some(if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn run(input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut bytes = Vec::new();
    input.take(MAX_REQUEST_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let request: Request = serde_json::from_slice(&bytes)?;
    let day = request.day.as_deref().map(|s| network::date(s).ok_or(io::ErrorKind::InvalidData)).transpose()?;
    let directory = PathBuf::from(OsString::from_vec(request.directory));
    let deadline = Instant::now() + network::DEADLINE;
    let reading = network::read(&directory, day, f64::from_bits(request.now_bits), deadline);
    let mut fragment = views::network::render(&reading).into_string();
    if fragment.len() > network::MAX_HTML_BYTES {
        let unavailable = network::reading(Err("The network report is too large to display."));
        fragment = views::network::render(&unavailable).into_string();
    }
    output.write_all(fragment.as_bytes())
}

pub(crate) async fn fragment(
    directory: &Path,
    day: Option<Date>,
    now: f64,
    cancel: oneshot::Receiver<()>,
) -> Option<String> {
    let request = Request {
        directory: directory.as_os_str().as_bytes().into(),
        day: day.map(|d| d.to_string()),
        now_bits: now.to_bits(),
    };
    let bytes = serde_json::to_vec(&request).ok()?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return None;
    }
    // Re-exec the running inode, including across an atomic release replacement.
    let mut command = Command::new("/proc/self/exe");
    command.env_clear().kill_on_drop(true).stdin(Stdio::piped());
    #[cfg(not(test))]
    command.arg(HELPER).stdout(Stdio::piped()).stderr(Stdio::null());
    // Library unit tests run in libtest's executable. Use its exact child entry and
    // send the fragment on stderr so libtest's status text cannot reach the page.
    #[cfg(test)]
    command.args(["--ignored", "--exact", "network_process::fixture_reader_entry", "--nocapture"])
        .env("SPUD_REPORT_FIXTURE_CHILD", "1").stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = command.spawn().ok()?;
    #[cfg(not(test))]
    let output = child.stdout.take();
    #[cfg(test)]
    let output = child.stderr.take();
    let received = async {
        let mut stdin = child.stdin.take()?;
        stdin.write_all(&bytes).await.ok()?;
        drop(stdin);
        let mut html = Vec::new();
        output?.take(network::MAX_HTML_BYTES as u64 + 1).read_to_end(&mut html).await.ok()?;
        if html.len() > network::MAX_HTML_BYTES || html.is_empty() {
            return None;
        }
        if !child.wait().await.ok()?.success() {
            return None;
        }
        String::from_utf8(html).ok()
    };
    let html = tokio::select! { biased; _ = cancel => None, body = received => body };
    if html.is_none() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
    html
}

#[cfg(test)]
#[test]
#[ignore = "child entry for the Network route in the library test executable"]
fn fixture_reader_entry() {
    if std::env::var_os("SPUD_REPORT_FIXTURE_CHILD").is_some() {
        run(io::stdin().lock(), io::stderr().lock()).unwrap();
    }
}
