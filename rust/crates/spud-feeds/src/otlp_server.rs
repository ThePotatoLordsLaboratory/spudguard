//! Pure-`std` bounded loopback-only HTTP/1.1 OTLP JSON receiver (`POST /v1/logs`).
//!
//! Accepts local OpenTelemetry `ExportLogsServiceRequest` JSON batches over `127.0.0.1` or
//! `::1` only, parses and scrubs secrets through [`crate::otlp::parse_otlp_logs_json`], and
//! queues normalized [`OtlpAgentEvent`] records under both an event count cap and an aggregate
//! queued-bytes budget for `spud-feedsd` to flush into a rotating JSONL output file.
//!
//! No external HTTP/gRPC/protobuf crates are used. Connections enforce a single monotonic
//! request deadline, active-read cancellation on `stop()`, strict HTTP/1.1 header count/line/byte
//! limits, optional constant-time bearer token authentication from an owner-only `0600` file,
//! and a token-bucket rate limiter.

use crate::otlp::{MAX_OTLP_BYTES, parse_otlp_logs_json, validate_loopback_bind};
use serde::{Deserialize, Serialize};
use spud_proto::Value;
use spud_store::StoreError;
use spud_store::fs::{ModeRule, check_private_file, check_private_meta};
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Default rotating output file name inside `output_dir`.
pub const DEFAULT_OTLP_OUTPUT: &str = "otlp.jsonl";
/// Default sustained request rate per second.
pub const DEFAULT_RATE_PER_SECOND: u32 = 60;
/// Default burst token capacity.
pub const DEFAULT_BURST: u32 = 120;
/// Default bounded channel depth for parsed events awaiting flush.
pub const DEFAULT_MAX_QUEUED_EVENTS: usize = 1024;
/// Default aggregate heap byte budget across all queued OTLP events (2 MiB).
pub const DEFAULT_MAX_QUEUED_BYTES: usize = 2 * 1024 * 1024;
/// Hard ceiling for aggregate queued OTLP bytes (4 MiB, keeping feedsd well inside its 24 MiB bound).
pub const MAX_QUEUED_BYTES_LIMIT: usize = 4 * 1024 * 1024;

const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_LINE_BYTES: usize = 2048;
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);
const IO_SLICE: Duration = Duration::from_millis(200);
const ACCEPT_POLL: Duration = Duration::from_millis(25);
const MIN_BEARER_TOKEN_BYTES: usize = 16;
const MAX_BEARER_TOKEN_BYTES: usize = 256;
const MAX_TOKEN_FILE_BYTES: u64 = 1024;

fn default_otlp_output() -> String {
    DEFAULT_OTLP_OUTPUT.to_owned()
}
fn default_rate() -> u32 {
    DEFAULT_RATE_PER_SECOND
}
fn default_burst() -> u32 {
    DEFAULT_BURST
}
fn default_max_queued() -> usize {
    DEFAULT_MAX_QUEUED_EVENTS
}
fn default_max_queued_bytes() -> usize {
    DEFAULT_MAX_QUEUED_BYTES
}

/// Redacted, zeroize-on-drop bearer secret loaded from a private `0600` file.
///
/// Stored in a fixed-size array so [`Self::ct_eq`] always performs fixed-width constant-time work
/// independent of both the stored token length and the candidate length.
#[derive(Clone)]
struct SecretToken {
    bytes: Zeroizing<[u8; MAX_BEARER_TOKEN_BYTES]>,
    len: usize,
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretToken([REDACTED])")
    }
}

impl SecretToken {
    fn from_slice(raw: &[u8]) -> Result<Self, &'static str> {
        if !(MIN_BEARER_TOKEN_BYTES..=MAX_BEARER_TOKEN_BYTES).contains(&raw.len()) {
            return Err("otlp_token_invalid");
        }
        let mut bytes = Zeroizing::new([0u8; MAX_BEARER_TOKEN_BYTES]);
        if let Some(dst) = bytes.get_mut(..raw.len()) {
            dst.copy_from_slice(raw);
        }
        Ok(Self { bytes, len: raw.len() })
    }

    fn ct_eq(&self, candidate: &[u8]) -> bool {
        let mut cand_buf = Zeroizing::new([0u8; MAX_BEARER_TOKEN_BYTES]);
        let copy_len = candidate.len().min(MAX_BEARER_TOKEN_BYTES);
        if let (Some(dst), Some(src)) = (cand_buf.get_mut(..copy_len), candidate.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        let mut diff = self.len ^ candidate.len();
        diff |= usize::from(candidate.len() > MAX_BEARER_TOKEN_BYTES);
        for i in 0..MAX_BEARER_TOKEN_BYTES {
            let a = self.bytes.get(i).copied().unwrap_or(0);
            let b = cand_buf.get(i).copied().unwrap_or(0);
            diff |= usize::from(a ^ b);
        }
        diff == 0
    }
}

/// Configuration for the optional loopback OTLP/HTTP JSON receiver (`otlp` section).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtlpConfig {
    /// Loopback-only listen address (`127.0.0.1:<port>` or `[::1]:<port>`).
    pub bind: SocketAddr,
    /// Rotating JSONL output filename inside `output_dir` (default `"otlp.jsonl"`).
    #[serde(default = "default_otlp_output")]
    pub output: String,
    /// Sustained requests per second (`1..=1000`, default 60).
    #[serde(default = "default_rate")]
    pub rate_per_second: u32,
    /// Burst request capacity (`1..=2000`, default 120).
    #[serde(default = "default_burst")]
    pub burst: u32,
    /// Bounded queue capacity for parsed events (`16..=4096`, default 1024).
    #[serde(default = "default_max_queued")]
    pub max_queued_events: usize,
    /// Aggregate queued byte budget (`65536..=4194304`, default 2 MiB).
    #[serde(default = "default_max_queued_bytes")]
    pub max_queued_bytes: usize,
    /// Optional absolute path to a private `0600` bearer token file (`Authorization: Bearer <token>`).
    #[serde(default)]
    pub bearer_token_file: Option<PathBuf>,
}

impl OtlpConfig {
    /// Validate loopback bind, rate limits, queue bounds, and optional token path shape.
    pub fn validate(&self) -> Result<(), &'static str> {
        validate_loopback_bind(self.bind).map_err(|_| "config_otlp_bind_invalid")?;
        if !(1..=1_000).contains(&self.rate_per_second) || !(1..=2_000).contains(&self.burst) {
            return Err("config_otlp_rate_out_of_range");
        }
        if !(16..=4_096).contains(&self.max_queued_events) {
            return Err("config_otlp_queue_out_of_range");
        }
        if !(64 * 1024..=MAX_QUEUED_BYTES_LIMIT).contains(&self.max_queued_bytes) {
            return Err("config_otlp_queue_bytes_out_of_range");
        }
        if let Some(path) = &self.bearer_token_file
            && (!path.is_absolute() || path.as_os_str().len() > 4096)
        {
            return Err("config_otlp_token_path_invalid");
        }
        Ok(())
    }

    /// Verify optional bearer token file ownership, `0600` mode, and content without revealing it.
    pub fn check_token_file(&self) -> Result<(), &'static str> {
        if let Some(path) = &self.bearer_token_file {
            let _ = load_bearer_token(path)?;
        }
        Ok(())
    }
}

fn map_store_token_err(err: StoreError) -> &'static str {
    match err {
        StoreError::BadMode => "otlp_token_permissions_too_open",
        StoreError::WrongOwner => "otlp_token_wrong_owner",
        StoreError::Missing => "otlp_token_unreadable",
        _ => "otlp_token_unsafe",
    }
}

fn load_bearer_token(path: &Path) -> Result<SecretToken, &'static str> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if !path.is_absolute() {
        return Err("otlp_token_path_invalid");
    }
    let lmeta = check_private_file(path, ModeRule::ExactlyOwnerRw).map_err(map_store_token_err)?;
    if lmeta.len() == 0 || lmeta.len() > MAX_TOKEN_FILE_BYTES {
        return Err("otlp_token_invalid_size");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "otlp_token_unreadable")?;
    let fmeta = file.metadata().map_err(|_| "otlp_token_unreadable")?;
    check_private_meta(&fmeta, ModeRule::ExactlyOwnerRw).map_err(map_store_token_err)?;
    if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        return Err("otlp_token_unsafe");
    }
    // Preallocated zeroizing buffer avoids Vec reallocation copies of secret token bytes.
    let mut raw = Zeroizing::new(vec![0u8; MAX_TOKEN_FILE_BYTES as usize + 1]);
    let mut len = 0usize;
    let mut limited = file.take(MAX_TOKEN_FILE_BYTES + 1);
    while let Some(dst) = raw.get_mut(len..) {
        if dst.is_empty() {
            break;
        }
        match limited.read(dst) {
            Ok(0) => break,
            Ok(n) => len = len.saturating_add(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err("otlp_token_unreadable"),
        }
    }
    if len as u64 > MAX_TOKEN_FILE_BYTES {
        return Err("otlp_token_invalid_size");
    }
    let raw_slice = raw.get(..len).ok_or("otlp_token_invalid")?;
    let text = std::str::from_utf8(raw_slice).map_err(|_| "otlp_token_invalid")?;
    let trimmed = text.trim();
    if !(MIN_BEARER_TOKEN_BYTES..=MAX_BEARER_TOKEN_BYTES).contains(&trimmed.len())
        || !trimmed.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("otlp_token_invalid");
    }
    SecretToken::from_slice(trimmed.as_bytes())
}

/// Health counters for the opt-in OTLP/HTTP JSON receiver.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct OtlpHealth {
    pub bind: String,
    pub output: String,
    pub requests_ok: u64,
    pub requests_rejected: u64,
    pub rate_limited: u64,
    pub events_accepted: u64,
    pub events_dropped_full: u64,
    pub redacted_fields: u64,
    pub serialize_errors: u64,
}

#[derive(Default)]
struct Counters {
    requests_ok: AtomicU64,
    requests_rejected: AtomicU64,
    rate_limited: AtomicU64,
    events_accepted: AtomicU64,
    events_dropped_full: AtomicU64,
    redacted_fields: AtomicU64,
    serialize_errors: AtomicU64,
}

impl Counters {
    fn snapshot(&self, bind: SocketAddr, output: &str) -> OtlpHealth {
        OtlpHealth {
            bind: bind.to_string(),
            output: output.to_owned(),
            requests_ok: self.requests_ok.load(Ordering::Relaxed),
            requests_rejected: self.requests_rejected.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            events_accepted: self.events_accepted.load(Ordering::Relaxed),
            events_dropped_full: self.events_dropped_full.load(Ordering::Relaxed),
            redacted_fields: self.redacted_fields.load(Ordering::Relaxed),
            serialize_errors: self.serialize_errors.load(Ordering::Relaxed),
        }
    }
}

struct QueuedBudget {
    used: AtomicUsize,
    limit: usize,
}

impl QueuedBudget {
    fn new(limit: usize) -> Self {
        Self { used: AtomicUsize::new(0), limit }
    }

    fn try_reserve(&self, bytes: usize) -> bool {
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else { return false };
            if next > self.limit {
                return false;
            }
            match self.used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&self, bytes: usize) {
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(bytes);
            match self.used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Queued canonical JSONL line with exact heap allocation (`Box<[u8]>` has zero spare capacity
/// and zero hidden container node overhead).
struct QueuedItem {
    line: Box<[u8]>,
    bytes: usize,
}

struct TokenBucket {
    rate_per_second: u64,
    cap_milli: u64,
    tokens_milli: u64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate_per_second: u32, burst: u32) -> Self {
        let cap_milli = u64::from(burst).saturating_mul(1_000);
        Self { rate_per_second: u64::from(rate_per_second), cap_milli, tokens_milli: cap_milli, last: Instant::now() }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        let elapsed_ms = u64::try_from(now.saturating_duration_since(self.last).as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms > 0 {
            let add = elapsed_ms.saturating_mul(self.rate_per_second);
            self.tokens_milli = self.tokens_milli.saturating_add(add).min(self.cap_milli);
            self.last = now;
        }
        if self.tokens_milli >= 1_000 {
            self.tokens_milli -= 1_000;
            true
        } else {
            false
        }
    }
}

/// Running loopback OTLP/HTTP JSON server feeding a bounded channel of scrubbed events.
pub struct OtlpServer {
    bind: SocketAddr,
    output: String,
    stop: Arc<AtomicBool>,
    counters: Arc<Counters>,
    budget: Arc<QueuedBudget>,
    rx: Receiver<QueuedItem>,
    handle: Option<JoinHandle<()>>,
}

impl OtlpServer {
    /// Validate `cfg`, verify optional bearer token file, bind loopback TCP, and spawn the worker.
    pub fn start(cfg: &OtlpConfig) -> Result<Self, &'static str> {
        cfg.validate()?;
        let bearer_token = match &cfg.bearer_token_file {
            Some(path) => Some(load_bearer_token(path)?),
            None => None,
        };
        let listener = TcpListener::bind(cfg.bind).map_err(|_| "otlp_bind_failed")?;
        let bind = listener.local_addr().map_err(|_| "otlp_bind_failed")?;
        if !bind.ip().is_loopback() {
            return Err("config_otlp_bind_invalid");
        }
        listener.set_nonblocking(true).map_err(|_| "otlp_bind_failed")?;

        let (tx, rx) = mpsc::sync_channel(cfg.max_queued_events);
        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(Counters::default());
        let budget = Arc::new(QueuedBudget::new(cfg.max_queued_bytes));
        let rate = cfg.rate_per_second;
        let burst = cfg.burst;

        let stop_bg = Arc::clone(&stop);
        let counters_bg = Arc::clone(&counters);
        let budget_bg = Arc::clone(&budget);
        let handle = std::thread::Builder::new()
            .name("feedsd-otlp".to_owned())
            .spawn(move || accept_loop(listener, stop_bg, counters_bg, budget_bg, tx, rate, burst, bearer_token))
            .map_err(|_| "otlp_start_failed")?;

        Ok(Self { bind, output: cfg.output.clone(), stop, counters, budget, rx, handle: Some(handle) })
    }

    /// The bound loopback address.
    pub fn local_addr(&self) -> SocketAddr {
        self.bind
    }

    /// Drain up to `max` canonical JSONL lines currently queued without blocking, releasing their exact byte budget.
    pub fn drain(&self, max: usize) -> Vec<Box<[u8]>> {
        let mut out = Vec::new();
        for _ in 0..max {
            match self.rx.try_recv() {
                Ok(item) => {
                    self.budget.release(item.bytes);
                    out.push(item.line);
                }
                Err(_) => break,
            }
        }
        out
    }

    /// Bytes currently reserved in the bounded OTLP queue.
    pub fn queued_bytes(&self) -> usize {
        self.budget.used.load(Ordering::Acquire)
    }

    /// Record one downstream serialization failure while flushing drained OTLP events.
    pub fn record_serialize_error(&self) {
        self.counters.serialize_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot of current counters for `health.json`.
    pub fn health(&self) -> OtlpHealth {
        self.counters.snapshot(self.bind, &self.output)
    }

    /// Stop accepting new requests, interrupt any active connection read, and join the worker.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for OtlpServer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[allow(clippy::too_many_arguments)]
fn accept_loop(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    counters: Arc<Counters>,
    budget: Arc<QueuedBudget>,
    tx: SyncSender<QueuedItem>,
    rate_per_second: u32,
    burst: u32,
    bearer_token: Option<SecretToken>,
) {
    let mut bucket = TokenBucket::new(rate_per_second, burst);
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                handle_connection(stream, &stop, &counters, &budget, &tx, &mut bucket, bearer_token.as_ref());
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_POLL);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                std::thread::sleep(ACCEPT_POLL);
            }
        }
    }
}

fn write_response(stream: &mut TcpStream, deadline: Instant, status: &str, extra_header: Option<&str>, body: &str) {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return;
    }
    let _ = stream.set_write_timeout(Some(rem.min(Duration::from_secs(2))));
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(h) = extra_header {
        resp.push_str(h);
        resp.push_str("\r\n");
    }
    resp.push_str("\r\n");
    resp.push_str(body);
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

enum ReadOutcome {
    Bytes(usize),
    Eof,
    TimedOutOrCancelled,
    IoError,
}

fn read_bounded_slice(stream: &mut TcpStream, dest: &mut [u8], deadline: Instant, stop: &AtomicBool) -> ReadOutcome {
    loop {
        if stop.load(Ordering::Acquire) {
            return ReadOutcome::TimedOutOrCancelled;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return ReadOutcome::TimedOutOrCancelled;
        }
        let slice = rem.min(IO_SLICE);
        if stream.set_read_timeout(Some(slice)).is_err() {
            return ReadOutcome::IoError;
        }
        match stream.read(dest) {
            Ok(0) => return ReadOutcome::Eof,
            Ok(n) => return ReadOutcome::Bytes(n),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                continue;
            }
            Err(_) => return ReadOutcome::IoError,
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

fn is_http_field_value(raw: &str) -> bool {
    raw.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

fn is_valid_host_header(val: &str) -> bool {
    if val.is_empty() || val.len() > 255 || val.bytes().any(|b| !b.is_ascii_graphic()) {
        return false;
    }
    if let Some(rest) = val.strip_prefix('[') {
        let Some((addr_str, after)) = rest.split_once(']') else {
            return false;
        };
        if addr_str.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        if after.is_empty() {
            return true;
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return false;
        };
        return !port_str.is_empty()
            && port_str.bytes().all(|b| b.is_ascii_digit())
            && port_str.parse::<u16>().is_ok_and(|p| p > 0);
    }
    let (host, port_opt) = match val.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (val, None),
    };
    if host.is_empty()
        || !host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        || host.starts_with('.')
        || host.starts_with('-')
    {
        return false;
    }
    match port_opt {
        None => true,
        Some(p) => !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0),
    }
}

/// Append `src` into a zeroizing `Vec<u8>` without leaving unzeroized earlier heap allocations on growth.
fn append_zeroizing(buf: &mut Zeroizing<Vec<u8>>, src: &[u8], cap_limit: usize) {
    if src.is_empty() {
        return;
    }
    let needed = buf.len().saturating_add(src.len());
    if needed > buf.capacity() {
        let new_cap = needed.max(buf.capacity().saturating_mul(2)).min(cap_limit.max(needed));
        let mut next = Zeroizing::new(Vec::with_capacity(new_cap));
        next.extend_from_slice(buf);
        *buf = next;
    }
    buf.extend_from_slice(src);
}

fn handle_connection(
    mut stream: TcpStream,
    stop: &AtomicBool,
    counters: &Counters,
    budget: &QueuedBudget,
    tx: &SyncSender<QueuedItem>,
    bucket: &mut TokenBucket,
    bearer_token: Option<&SecretToken>,
) {
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let deadline = Instant::now() + REQUEST_DEADLINE;

    // 1. Read bounded HTTP/1.1 headers into a fixed preallocated zeroizing buffer (no Vec reallocation).
    let max_head_buf = MAX_HEADER_BYTES + 4;
    let mut buf = Zeroizing::new(vec![0u8; max_head_buf]);
    let mut head_len = 0usize;
    let header_end = loop {
        if let Some(pos) = find_header_end(buf.get(..head_len).unwrap_or(&[])) {
            if pos > MAX_HEADER_BYTES {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                write_response(
                    &mut stream,
                    deadline,
                    "431 Request Header Fields Too Large",
                    None,
                    r#"{"code":3,"message":"headers_too_large"}"#,
                );
                return;
            }
            break pos;
        }
        let remaining_cap = max_head_buf.saturating_sub(head_len);
        if remaining_cap == 0 {
            counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
            write_response(
                &mut stream,
                deadline,
                "431 Request Header Fields Too Large",
                None,
                r#"{"code":3,"message":"headers_too_large"}"#,
            );
            return;
        }
        let want = remaining_cap.min(1024);
        let Some(dest) = buf.get_mut(head_len..head_len.saturating_add(want)) else { return };
        match read_bounded_slice(&mut stream, dest, deadline, stop) {
            ReadOutcome::Bytes(n) => {
                head_len = head_len.saturating_add(n);
            }
            ReadOutcome::Eof => {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                write_response(
                    &mut stream,
                    deadline,
                    "400 Bad Request",
                    None,
                    r#"{"code":3,"message":"empty_request"}"#,
                );
                return;
            }
            ReadOutcome::TimedOutOrCancelled => {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                if !stop.load(Ordering::Acquire) {
                    write_response(
                        &mut stream,
                        Instant::now() + Duration::from_millis(200),
                        "408 Request Timeout",
                        None,
                        r#"{"code":4,"message":"request_timeout"}"#,
                    );
                }
                return;
            }
            ReadOutcome::IoError => {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    };

    let Some(header_bytes) = buf.get(..header_end) else {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(&mut stream, deadline, "400 Bad Request", None, r#"{"code":3,"message":"invalid_headers"}"#);
        return;
    };
    let Ok(header_str) = std::str::from_utf8(header_bytes) else {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(&mut stream, deadline, "400 Bad Request", None, r#"{"code":3,"message":"invalid_headers"}"#);
        return;
    };

    let mut lines = header_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(
            &mut stream,
            deadline,
            "400 Bad Request",
            None,
            r#"{"code":3,"message":"invalid_request_line"}"#,
        );
        return;
    };
    if req_line.len() > MAX_LINE_BYTES {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(
            &mut stream,
            deadline,
            "431 Request Header Fields Too Large",
            None,
            r#"{"code":3,"message":"header_line_too_long"}"#,
        );
        return;
    }
    let mut parts = req_line.split(' ');
    let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(
            &mut stream,
            deadline,
            "400 Bad Request",
            None,
            r#"{"code":3,"message":"invalid_request_line"}"#,
        );
        return;
    };
    if version != "HTTP/1.1" {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(
            &mut stream,
            deadline,
            "400 Bad Request",
            None,
            r#"{"code":3,"message":"unsupported_http_version"}"#,
        );
        return;
    }
    if target != "/v1/logs" {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(&mut stream, deadline, "404 Not Found", None, r#"{"code":5,"message":"not_found"}"#);
        return;
    }
    if method != "POST" {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(
            &mut stream,
            deadline,
            "405 Method Not Allowed",
            Some("Allow: POST"),
            r#"{"code":12,"message":"method_not_allowed"}"#,
        );
        return;
    }

    // 2. Parse HTTP/1.1 headers strictly (RFC 9110 tchar names, no CTLs/obs-fold, exactly one Host).
    let mut header_count = 0usize;
    let mut host_count = 0usize;
    let mut content_length: Option<usize> = None;
    let mut content_type: Option<&str> = None;
    let mut authorization: Option<&str> = None;
    for line in lines {
        if line.is_empty() || line.starts_with([' ', '\t']) {
            counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
            write_response(
                &mut stream,
                deadline,
                "400 Bad Request",
                None,
                r#"{"code":3,"message":"malformed_header"}"#,
            );
            return;
        }
        header_count += 1;
        if header_count > MAX_HEADERS || line.len() > MAX_LINE_BYTES {
            counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
            write_response(
                &mut stream,
                deadline,
                "431 Request Header Fields Too Large",
                None,
                r#"{"code":3,"message":"headers_too_large"}"#,
            );
            return;
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
            write_response(
                &mut stream,
                deadline,
                "400 Bad Request",
                None,
                r#"{"code":3,"message":"malformed_header"}"#,
            );
            return;
        };
        if name.is_empty() || !name.bytes().all(is_http_tchar) || !is_http_field_value(raw_val) {
            counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
            write_response(
                &mut stream,
                deadline,
                "400 Bad Request",
                None,
                r#"{"code":3,"message":"malformed_header"}"#,
            );
            return;
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 || !is_valid_host_header(val) {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                write_response(
                    &mut stream,
                    deadline,
                    "400 Bad Request",
                    None,
                    r#"{"code":3,"message":"invalid_host"}"#,
                );
                return;
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
            write_response(
                &mut stream,
                deadline,
                "400 Bad Request",
                None,
                r#"{"code":3,"message":"chunked_unsupported"}"#,
            );
            return;
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed = if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) {
                val.parse::<usize>().ok()
            } else {
                None
            };
            let Some(parsed) = parsed else {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                write_response(
                    &mut stream,
                    deadline,
                    "400 Bad Request",
                    None,
                    r#"{"code":3,"message":"invalid_content_length"}"#,
                );
                return;
            };
            if let Some(prev) = content_length
                && prev != parsed
            {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                write_response(
                    &mut stream,
                    deadline,
                    "400 Bad Request",
                    None,
                    r#"{"code":3,"message":"conflicting_content_length"}"#,
                );
                return;
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("content-type") {
            content_type = Some(val);
        } else if name.eq_ignore_ascii_case("authorization") {
            if authorization.is_some() {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                write_response(
                    &mut stream,
                    deadline,
                    "400 Bad Request",
                    None,
                    r#"{"code":3,"message":"duplicate_authorization"}"#,
                );
                return;
            }
            authorization = Some(val);
        }
    }
    if host_count != 1 {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(&mut stream, deadline, "400 Bad Request", None, r#"{"code":3,"message":"missing_host"}"#);
        return;
    }

    // 2b. Optional fixed-width constant-time bearer token check before allocating/reading the request body.
    if let Some(expected_token) = bearer_token {
        let provided = authorization
            .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
            .map(str::as_bytes);
        let ok = provided.is_some_and(|cand| expected_token.ct_eq(cand));
        if !ok {
            counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
            write_response(
                &mut stream,
                deadline,
                "401 Unauthorized",
                Some("WWW-Authenticate: Bearer"),
                r#"{"code":16,"message":"unauthorized"}"#,
            );
            return;
        }
    }

    if let Some(ct) = content_type {
        let media = ct.split(';').next().unwrap_or("").trim();
        if !media.eq_ignore_ascii_case("application/json") {
            counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
            write_response(
                &mut stream,
                deadline,
                "415 Unsupported Media Type",
                None,
                r#"{"code":3,"message":"json_required"}"#,
            );
            return;
        }
    }

    let Some(expected_len) = content_length else {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(&mut stream, deadline, "411 Length Required", None, r#"{"code":3,"message":"length_required"}"#);
        return;
    };
    if expected_len == 0 {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(&mut stream, deadline, "400 Bad Request", None, r#"{"code":3,"message":"empty_payload"}"#);
        return;
    }
    if expected_len > MAX_OTLP_BYTES {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(
            &mut stream,
            deadline,
            "413 Payload Too Large",
            None,
            r#"{"code":3,"message":"otlp_payload_too_large"}"#,
        );
        return;
    }

    // 3. Rate limit before allocating/reading the full request body.
    if !bucket.take() {
        counters.rate_limited.fetch_add(1, Ordering::Relaxed);
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(
            &mut stream,
            deadline,
            "429 Too Many Requests",
            Some("Retry-After: 1"),
            r#"{"code":8,"message":"rate_limited"}"#,
        );
        return;
    }

    // 4. Read exact Content-Length bytes under the same monotonic deadline and stop signal,
    //    growing via zeroizing-owner replacement so no earlier buffer lingers unzeroized.
    let body_start = header_end.saturating_add(4);
    let already = buf.get(body_start..head_len).unwrap_or(&[]);
    if already.len() > expected_len {
        counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
        write_response(&mut stream, deadline, "400 Bad Request", None, r#"{"code":3,"message":"trailing_bytes"}"#);
        return;
    }
    let mut body = Zeroizing::new(Vec::with_capacity(expected_len.min(64 * 1024)));
    append_zeroizing(&mut body, already, expected_len);
    let mut chunk = Zeroizing::new([0u8; 4096]);
    while body.len() < expected_len {
        let remaining = expected_len - body.len();
        let cap = remaining.min(chunk.len());
        let Some(dest) = chunk.get_mut(..cap) else { break };
        match read_bounded_slice(&mut stream, dest, deadline, stop) {
            ReadOutcome::Bytes(n) => {
                if let Some(slice) = chunk.get(..n) {
                    append_zeroizing(&mut body, slice, expected_len);
                }
            }
            ReadOutcome::Eof => {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                write_response(
                    &mut stream,
                    deadline,
                    "400 Bad Request",
                    None,
                    r#"{"code":3,"message":"truncated_body"}"#,
                );
                return;
            }
            ReadOutcome::TimedOutOrCancelled => {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                if !stop.load(Ordering::Acquire) {
                    write_response(
                        &mut stream,
                        Instant::now() + Duration::from_millis(200),
                        "408 Request Timeout",
                        None,
                        r#"{"code":4,"message":"request_timeout"}"#,
                    );
                }
                return;
            }
            ReadOutcome::IoError => {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }

    // 5. Parse and scrub secrets via otlp::parse_otlp_logs_json, serialize to exact Box<[u8]>
    //    canonical JSONL lines, and enqueue under count + exact byte caps.
    match parse_otlp_logs_json(&body) {
        Err(rejected) => {
            counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
            let resp = format!(r#"{{"code":3,"message":"{}"}}"#, rejected.code());
            write_response(&mut stream, deadline, "400 Bad Request", None, &resp);
        }
        Ok(batch) => {
            counters.redacted_fields.fetch_add(u64::from(batch.redacted_fields_total), Ordering::Relaxed);
            let mut accepted = 0u64;
            let mut dropped_full = 0u64;
            let mut dropped_serialize = 0u64;
            for ev in batch.events {
                let line = match ev.to_value() {
                    Value::Object(map) => match crate::service::event_line(&map) {
                        Ok(raw_line) => raw_line.into_boxed_slice(),
                        Err(_) => {
                            counters.serialize_errors.fetch_add(1, Ordering::Relaxed);
                            dropped_serialize += 1;
                            continue;
                        }
                    },
                    _ => {
                        counters.serialize_errors.fetch_add(1, Ordering::Relaxed);
                        dropped_serialize += 1;
                        continue;
                    }
                };
                let bytes = line.len().saturating_add(std::mem::size_of::<QueuedItem>());
                if !budget.try_reserve(bytes) {
                    dropped_full += 1;
                    counters.events_dropped_full.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                match tx.try_send(QueuedItem { line, bytes }) {
                    Ok(()) => {
                        accepted += 1;
                        counters.events_accepted.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Full(item)) => {
                        budget.release(item.bytes);
                        dropped_full += 1;
                        counters.events_dropped_full.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Disconnected(item)) => {
                        budget.release(item.bytes);
                        dropped_full += 1;
                        break;
                    }
                }
            }
            if accepted == 0 && dropped_full > 0 {
                counters.requests_rejected.fetch_add(1, Ordering::Relaxed);
                write_response(
                    &mut stream,
                    deadline,
                    "503 Service Unavailable",
                    Some("Retry-After: 1"),
                    r#"{"code":8,"message":"queue_full"}"#,
                );
                return;
            }
            let total_rejected = dropped_full.saturating_add(dropped_serialize).saturating_add(batch.truncated_records);
            counters.requests_ok.fetch_add(1, Ordering::Relaxed);
            if total_rejected > 0 {
                let msg = match (dropped_full > 0, batch.truncated_records > 0, dropped_serialize > 0) {
                    (true, true, _) => "queue_full_and_batch_truncated",
                    (true, false, _) => "queue_full",
                    (false, true, _) => "batch_truncated",
                    (false, false, true) => "serialize_failed",
                    (false, false, false) => "partial_failure",
                };
                let resp = format!(
                    r#"{{"partialSuccess":{{"rejectedLogRecords":"{total_rejected}","errorMessage":"{msg}"}}}}"#
                );
                write_response(&mut stream, deadline, "200 OK", None, &resp);
            } else {
                write_response(&mut stream, deadline, "200 OK", None, "{}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn free_loopback_addr() -> SocketAddr {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap()
    }

    fn base_cfg(bind: SocketAddr) -> OtlpConfig {
        OtlpConfig {
            bind,
            output: "otlp.jsonl".into(),
            rate_per_second: 50,
            burst: 50,
            max_queued_events: 32,
            max_queued_bytes: DEFAULT_MAX_QUEUED_BYTES,
            bearer_token_file: None,
        }
    }

    fn send_raw(addr: SocketAddr, request: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(request).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn config_rejects_non_loopback_zero_port_and_bad_limits() {
        let mut c = base_cfg("0.0.0.0:4318".parse().unwrap());
        assert_eq!(c.validate(), Err("config_otlp_bind_invalid"));

        c.bind = "127.0.0.1:0".parse().unwrap();
        assert_eq!(c.validate(), Err("config_otlp_bind_invalid"));

        c.bind = "127.0.0.1:4318".parse().unwrap();
        c.rate_per_second = 0;
        assert_eq!(c.validate(), Err("config_otlp_rate_out_of_range"));

        c.rate_per_second = 60;
        c.max_queued_events = 4;
        assert_eq!(c.validate(), Err("config_otlp_queue_out_of_range"));

        c.max_queued_events = 32;
        c.max_queued_bytes = 1024;
        assert_eq!(c.validate(), Err("config_otlp_queue_bytes_out_of_range"));
    }

    #[test]
    fn loopback_server_accepts_scrubbed_logs_and_enforces_strict_http_limits() {
        let cfg = base_cfg(free_loopback_addr());
        let mut srv = OtlpServer::start(&cfg).unwrap();
        let addr = srv.local_addr();

        // Wrong path -> 404.
        let r404 = send_raw(addr, b"POST /v1/traces HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}");
        assert!(r404.starts_with("HTTP/1.1 404 "), "{r404}");

        // Wrong method -> 405.
        let r405 = send_raw(addr, b"GET /v1/logs HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r405.starts_with("HTTP/1.1 405 "), "{r405}");

        // HTTP/1.0, missing Host, duplicate Host, invalid header token, and signed Content-Length
        // must each be rejected with the exact header-layer error code even with a valid OTLP body.
        let valid_min_body = r#"{"resourceLogs":[]}"#;
        let vlen = valid_min_body.len();
        for (bad_req, expected_reason) in [
            (
                format!(
                    "POST /v1/logs HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {vlen}\r\n\r\n{valid_min_body}"
                ),
                "unsupported_http_version",
            ),
            (
                format!(
                    "POST /v1/logs HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {vlen}\r\n\r\n{valid_min_body}"
                ),
                "missing_host",
            ),
            (
                format!(
                    "POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {vlen}\r\n\r\n{valid_min_body}"
                ),
                "invalid_host",
            ),
            (
                format!(
                    "POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nBad(Name): v\r\nContent-Type: application/json\r\nContent-Length: {vlen}\r\n\r\n{valid_min_body}"
                ),
                "malformed_header",
            ),
            (
                format!(
                    "POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: +{vlen}\r\n\r\n{valid_min_body}"
                ),
                "invalid_content_length",
            ),
        ] {
            let r400 = send_raw(addr, bad_req.as_bytes());
            assert!(r400.starts_with("HTTP/1.1 400 "), "{expected_reason}: {r400}");
            assert!(r400.contains(&format!(r#""message":"{expected_reason}""#)), "{expected_reason}: {r400}");
        }

        // Too many headers -> 431.
        let mut many_hdrs = String::from("POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n");
        for i in 0..70 {
            many_hdrs.push_str(&format!("X-H-{i}: v\r\n"));
        }
        many_hdrs.push_str("\r\n{}");
        let r431 = send_raw(addr, many_hdrs.as_bytes());
        assert!(r431.starts_with("HTTP/1.1 431 "), "{r431}");

        // Unsupported Content-Type -> 415.
        let r415 = send_raw(
            addr,
            b"POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-protobuf\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(r415.starts_with("HTTP/1.1 415 "), "{r415}");

        // Oversized Content-Length -> 413.
        let big = format!(
            "POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            MAX_OTLP_BYTES + 1
        );
        let r413 = send_raw(addr, big.as_bytes());
        assert!(r413.starts_with("HTTP/1.1 413 "), "{r413}");

        // Valid OTLP JSON with sensitive authorization -> 200 OK ({}) & scrubbed event queued.
        let tok = format!("{}{}", "sk-", "synthetic-9999");
        let body = format!(
            r#"{{"resourceLogs":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"codex-cli"}}}}]}},"scopeLogs":[{{"scope":{{"name":"agent.tools"}},"logRecords":[{{"observedTimeUnixNano":"1734400000000000000","severityText":"INFO","attributes":[{{"key":"event.name","value":{{"stringValue":"tool.exec"}}}},{{"key":"tool.name","value":{{"stringValue":"bash"}}}},{{"key":"authorization","value":{{"stringValue":"Bearer {tok}"}}}}]}}]}}]}}]}}"#
        );
        let req = format!(
            "POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let r200 = send_raw(addr, req.as_bytes());
        assert!(r200.starts_with("HTTP/1.1 200 OK"), "{r200}");
        assert!(r200.ends_with("\r\n\r\n{}"), "{r200}");

        let drained = srv.drain(16);
        assert_eq!(drained.len(), 1);
        assert_eq!(srv.queued_bytes(), 0, "draining must release exact queued byte reservation");
        let parsed = spud_proto::strict::parse(
            drained[0].strip_suffix(b"\n").unwrap_or(&drained[0]),
            &spud_proto::strict::Limits::EVENT,
        )
        .unwrap();
        assert_eq!(parsed.get("service_name").and_then(Value::as_str), Some("codex-cli"));
        assert_eq!(parsed.get("tool_name").and_then(Value::as_str), Some("bash"));
        assert_eq!(
            parsed.get("attributes").and_then(|a| a.get("authorization")).and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(parsed.get("redacted_fields").and_then(Value::as_i64), Some(1));

        // Batch exceeding 128 records reports exact truncated count in partialSuccess.rejectedLogRecords.
        let mut recs = String::from("[");
        for i in 0..130 {
            if i > 0 {
                recs.push(',');
            }
            recs.push_str(&format!(
                r#"{{"severityText":"INFO","attributes":[{{"key":"n","value":{{"intValue":"{i}"}}}}]}}"#
            ));
        }
        recs.push(']');
        let trunc_body = format!(
            r#"{{"resourceLogs":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"t"}}}}]}},"scopeLogs":[{{"logRecords":{recs}}}]}}]}}"#
        );
        let trunc_req = format!(
            "POST /v1/logs HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{trunc_body}",
            trunc_body.len()
        );
        let r_trunc = send_raw(addr, trunc_req.as_bytes());
        assert!(r_trunc.starts_with("HTTP/1.1 200 OK"), "{r_trunc}");
        // Queue holds 32 of 128 parsed + 2 truncated -> 96 queue_full + 2 truncated = 98 rejected.
        assert!(r_trunc.contains(r#""rejectedLogRecords":"98""#), "{r_trunc}");
        assert!(r_trunc.contains(r#""errorMessage":"queue_full_and_batch_truncated""#), "{r_trunc}");
        assert!(srv.queued_bytes() > 0);
        let _ = srv.drain(64);
        assert_eq!(srv.queued_bytes(), 0);

        let health = srv.health();
        assert_eq!(health.requests_ok, 2);
        assert_eq!(health.requests_rejected, 10);
        assert_eq!(health.events_accepted, 33);
        assert_eq!(health.redacted_fields, 1);
        srv.stop();
    }

    #[test]
    fn bearer_auth_congestion_503_and_active_read_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        let tok_path = dir.path().join("otlp.token");
        let secret = "0123456789abcdef0123456789abcdef";
        std::fs::write(&tok_path, format!("{secret}\n")).unwrap();
        // World/group-readable AND non-0600 (e.g. 0400) token files must both be refused.
        for bad_mode in [0o644, 0o400] {
            std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            let mut cfg = base_cfg(free_loopback_addr());
            cfg.max_queued_events = 16;
            cfg.bearer_token_file = Some(tok_path.clone());
            assert_eq!(OtlpServer::start(&cfg).err(), Some("otlp_token_permissions_too_open"), "{bad_mode:o}");
        }

        // Lock down to exact 0600 -> starts cleanly.
        let mut cfg = base_cfg(free_loopback_addr());
        cfg.max_queued_events = 16;
        cfg.bearer_token_file = Some(tok_path.clone());
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut srv = OtlpServer::start(&cfg).unwrap();
        let addr = srv.local_addr();

        let body = r#"{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"s"}}]},"scopeLogs":[{"logRecords":[{"severityText":"INFO"}]}]}]}"#;
        // Missing auth -> 401.
        let r401 = send_raw(
            addr,
            format!("POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes(),
        );
        assert!(r401.starts_with("HTTP/1.1 401 "), "{r401}");

        // Fill all 16 queue slots with valid bearer auth -> 200 OK; 17th returns 503 OTLP Status (no partialSuccess).
        let authed = format!(
            "POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        for _ in 0..16 {
            let r = send_raw(addr, authed.as_bytes());
            assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
        }
        let r503 = send_raw(addr, authed.as_bytes());
        assert!(r503.starts_with("HTTP/1.1 503 "), "{r503}");
        assert!(r503.contains(r#""code":8"#) && r503.contains(r#""message":"queue_full""#), "{r503}");
        assert!(!r503.contains("partialSuccess"), "503 error response must be OTLP Status only: {r503}");

        // Byte-budget exhaustion & release test (64 KiB budget with large count cap).
        let mut bcfg = base_cfg(free_loopback_addr());
        bcfg.max_queued_events = 4096;
        bcfg.max_queued_bytes = 64 * 1024;
        bcfg.rate_per_second = 500;
        bcfg.burst = 500;
        let mut bsrv = OtlpServer::start(&bcfg).unwrap();
        let baddr = bsrv.local_addr();
        let mut big_recs = String::from("[");
        for i in 0..128 {
            if i > 0 {
                big_recs.push(',');
            }
            big_recs.push_str(&format!(
                r#"{{"severityText":"INFO","attributes":[{{"key":"k","value":{{"stringValue":"{:0>120}"}}}}]}}"#,
                i
            ));
        }
        big_recs.push(']');
        let big_body = format!(
            r#"{{"resourceLogs":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"mem"}}}}]}},"scopeLogs":[{{"logRecords":{big_recs}}}]}}]}}"#
        );
        let big_req = format!(
            "POST /v1/logs HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{big_body}",
            big_body.len()
        );
        let mut saw_budget_drop = false;
        for _ in 0..8 {
            let r = send_raw(baddr, big_req.as_bytes());
            assert!(bsrv.queued_bytes() <= 64 * 1024, "queued bytes exceeded cap: {}", bsrv.queued_bytes());
            if r.starts_with("HTTP/1.1 503 ") || r.contains("queue_full") {
                saw_budget_drop = true;
                break;
            }
        }
        assert!(saw_budget_drop, "byte budget must reject once 64 KiB queued");
        while !bsrv.drain(256).is_empty() {}
        assert_eq!(bsrv.queued_bytes(), 0, "drain must release full byte budget");
        bsrv.stop();

        // Open a stalled partial-header client and confirm stop() cancels within < 1.5s.
        let mut slow = TcpStream::connect(addr).unwrap();
        slow.write_all(b"POST /v1/logs HTTP/1.1\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let t0 = Instant::now();
        srv.stop();
        assert!(t0.elapsed() < Duration::from_millis(1500), "stop took {:?}", t0.elapsed());
        drop(slow);
    }
}
