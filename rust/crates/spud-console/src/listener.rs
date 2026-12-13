//! The console's listener: a bound on open connections, and time and size limits on each one,
//! below HTTP (review F1). Sized for one owner with a couple of devices behind one proxy.
//!
//! - **Connections**: at most [`Limits::max_connections`] open at once. Past that, a new one
//!   waits in the kernel's queue until one closes; nothing is refused or dropped by the console.
//! - **Idle**: a connection with no request under way is closed after [`Limits::idle`] without a
//!   byte (a keep-alive connection between pages, or one that never sends anything).
//! - **Request**: from the first byte of a request, the client has [`Limits::request`] to send it
//!   whole and have it answered; a request head and body that come slowly are cut off there.
//! - **Size**: at most [`Limits::max_request_bytes`] read between two answers (head and body
//!   together; the body alone is limited further by the router).
//! - **Stuck reader**: an answer the client has not taken [`Limits::write_stall`] after its first
//!   byte closes the connection.
//!
//! Once the console has been asked to stop ([`Limited::stopping`]), a connection whose first request
//! head is only partly sent is closed at once, not held for the rest of its [`Limits::request`]. The
//! engine itself closes one that has had an answer and is not at work on another.
//!
//! The HTTP engine answers a request it cannot read by itself, below the router and its security
//! headers. The listener adds the headers it was given ([`Limited::new`]) to that answer.
//!
//! The limits work on bytes and the time of the console's own clock, never on what a header
//! says. The router adds a time limit on each request's work (`server::REQUEST_SECONDS`) and on
//! reading a form body.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

/// The listener's limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Connections open at once.
    pub max_connections: usize,
    /// No request under way: close after this long without a byte.
    pub idle: Duration,
    /// From a request's first byte to the start of its answer.
    pub request: Duration,
    /// An answer the client has not taken this long after its first byte closes the connection.
    pub write_stall: Duration,
    /// Bytes read between two answers.
    pub max_request_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_connections: 32,
            idle: Duration::from_secs(30),
            // 20 seconds, as before Wave 33 pass 2 (Astra R1 of Wave 33, P3 #3): a connection
            // whose request headers do not arrive holds its place no longer than that. Longer
            // than the router's longest time for one request
            // ([`crate::server::LINE3_REQUEST_SECONDS`], asking Line 3 about a case), so that
            // answer is not cut off below HTTP; every other request is answered (or refused)
            // within the router's [`crate::server::REQUEST_SECONDS`], and its form body within
            // [`crate::server::BODY_SECONDS`].
            request: Duration::from_secs(DEFAULT_REQUEST_SECONDS),
            write_stall: Duration::from_secs(20),
            max_request_bytes: 64 * 1024,
        }
    }
}

/// [`Limits::request`] of [`Limits::default`], in seconds.
pub const DEFAULT_REQUEST_SECONDS: u64 = 20;
const _: () = assert!(crate::server::LINE3_REQUEST_SECONDS < DEFAULT_REQUEST_SECONDS && crate::server::REQUEST_SECONDS < DEFAULT_REQUEST_SECONDS);

/// Security headers: names and values.
pub type Headers = &'static [(&'static str, &'static str)];

/// A TCP listener that keeps to [`Limits`].
pub struct Limited {
    inner: TcpListener,
    slots: Arc<Semaphore>,
    limits: Limits,
    headers: Headers,
    stopping: CancellationToken,
}

impl Limited {
    /// Wrap a bound listener. `headers` are the ones the router behind it sets on every answer, for
    /// the answers that never reach that router.
    pub fn new(inner: TcpListener, limits: Limits, headers: Headers) -> Self {
        let slots = Arc::new(Semaphore::new(limits.max_connections.max(1)));
        Limited { inner, slots, limits, headers, stopping: CancellationToken::new() }
    }

    /// Cancelling `token` says the console is stopping: from then on no connection waits for the
    /// rest of a request head.
    pub fn stopping(mut self, token: CancellationToken) -> Self {
        self.stopping = token;
        self
    }
}

impl axum::serve::Listener for Limited {
    type Io = Guarded;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // A free slot first: past the bound, new connections wait in the kernel's queue.
            let permit = match self.slots.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            match self.inner.accept().await {
                Ok((stream, addr)) => return (Guarded::new(stream, permit, self.limits, self.headers, &self.stopping), addr),
                Err(e) => {
                    // Out of descriptors and the like: wait a little, never spin.
                    tracing::warn!(code = ?e.kind(), "console_accept_failed");
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// The peer address of a connection, as the listener saw it (never a forwarded header).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer(pub SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, Limited>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, Limited>) -> Self {
        Peer(*stream.remote_addr())
    }
}

/// One connection, with its slot and its clocks.
pub struct Guarded {
    stream: TcpStream,
    _slot: OwnedSemaphorePermit,
    limits: Limits,
    headers: Headers,
    /// When the current request's first byte came, if one is under way.
    request_from: Option<Instant>,
    /// Bytes read since the last answer.
    read_bytes: usize,
    /// The last byte either way.
    last: Instant,
    /// When the current answer began, if one is under way.
    answer_from: Option<Instant>,
    read_timer: Option<Pin<Box<Sleep>>>,
    write_timer: Option<Pin<Box<Sleep>>>,
    /// The head of the first request. Where a later one begins and ends only the engine knows: it
    /// may have read it along with the one before.
    head: Head,
    /// Whether the connection has had an answer.
    answered: bool,
    /// How much is still to go out of an interim answer ([`interim_len`]).
    interim: usize,
    /// Ready once the console is stopping.
    stopping: Pin<Box<WaitForCancellationFutureOwned>>,
    /// The engine's own answer, with the security headers, if one is being written.
    refusal: Option<Refusal>,
}

/// Whether a request's head has come whole: a line with something on it, and after it an empty one.
#[derive(Default)]
struct Head {
    begun: bool,
    line: bool,
    whole: bool,
}

impl Head {
    fn take(&mut self, bytes: &[u8]) {
        for b in bytes {
            match b {
                _ if self.whole => return,
                b'\r' => {}
                b'\n' => {
                    self.whole = self.begun && !self.line;
                    self.line = false;
                }
                _ => (self.begun, self.line) = (true, true),
            }
        }
    }
}

/// An answer the HTTP engine gave by itself to a request it could not read (400, 414 or 431),
/// completed with the security headers.
struct Refusal {
    bytes: Vec<u8>,
    sent: usize,
    /// How much the engine asked to be written: what it is told was.
    asked: usize,
}

impl Refusal {
    /// `data` is such an answer only if it is one whole head of a 4xx that says it has no body, and
    /// no header but the engine's own. Every answer of the router has a content policy, so none of
    /// them is.
    fn of(data: &[u8], headers: Headers) -> Option<Self> {
        let head = std::str::from_utf8(data).ok()?.strip_suffix("\r\n\r\n")?;
        let mut lines = head.split("\r\n");
        let status = lines.next()?.strip_prefix("HTTP/1.1 ")?.as_bytes();
        // Also a carriage return or a line feed that ends no line.
        if !matches!(status, [b'4', b'0'..=b'9', b'0'..=b'9', b' ', ..]) || head.replace("\r\n", "").contains(char::is_control) {
            return None;
        }
        let mut lengths = 0;
        for line in lines {
            match line.split_once(": ")? {
                ("content-length", "0") => lengths += 1,
                ("connection" | "date", _) => {}
                _ => return None,
            }
        }
        if lengths != 1 {
            return None;
        }
        let mut bytes = data.strip_suffix(b"\r\n")?.to_vec();
        for (name, value) in headers {
            bytes.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        bytes.extend_from_slice(b"\r\n");
        Some(Refusal { bytes, sent: 0, asked: data.len() })
    }
}

/// How much of the start of `data` is whole interim answers (1xx, RFC 9110 section 15.2): the
/// engine's `100 Continue`. The answer itself is still to come, and may follow in the same bytes.
fn interim_len(data: &[u8]) -> usize {
    let mut left = data;
    while left.starts_with(b"HTTP/1.1 1")
        && let Some(end) = left.windows(4).position(|w| w == b"\r\n\r\n")
    {
        left = left.get(end + 4..).unwrap_or_default();
    }
    data.len() - left.len()
}

fn timed_out(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, what)
}

/// Wait on `timer` for `deadline` (armed or moved as needed); ready when it has passed.
fn poll_deadline(timer: &mut Option<Pin<Box<Sleep>>>, deadline: Instant, cx: &mut Context<'_>) -> Poll<()> {
    let t = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
    if t.deadline() != deadline {
        t.as_mut().reset(deadline);
    }
    t.as_mut().poll(cx)
}

impl Guarded {
    fn new(stream: TcpStream, slot: OwnedSemaphorePermit, limits: Limits, headers: Headers, stopping: &CancellationToken) -> Self {
        Guarded {
            stream,
            _slot: slot,
            limits,
            headers,
            request_from: None,
            read_bytes: 0,
            last: Instant::now(),
            answer_from: None,
            read_timer: None,
            write_timer: None,
            head: Head::default(),
            answered: false,
            interim: 0,
            stopping: Box::pin(stopping.clone().cancelled_owned()),
            refusal: None,
        }
    }

    /// The first `n` bytes of `data` (and of what was to go with it, after it) went out.
    fn wrote(&mut self, data: &[u8], n: usize) {
        if self.interim == 0 {
            self.interim = interim_len(data);
        }
        let interim = n.min(self.interim);
        self.interim -= interim;
        if n > interim {
            self.answered();
        } else if self.interim == 0 {
            // The answer's own clock starts at its own first byte.
            self.answer_from = None;
        }
    }

    /// Bytes of the answer went out: the next byte read starts a new request.
    fn answered(&mut self) {
        self.answered = true;
        self.request_from = None;
        self.read_bytes = 0;
        self.last = Instant::now();
    }

    /// The answer is being written: its clock starts at its first byte.
    fn answering(&mut self) {
        if self.answer_from.is_none() {
            self.answer_from = Some(Instant::now());
            self.write_timer = None;
        }
    }
}

impl AsyncRead for Guarded {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.stream).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len().saturating_sub(before);
                if n > 0 {
                    let now = Instant::now();
                    if this.request_from.is_none() {
                        this.request_from = Some(now);
                        this.answer_from = None;
                    }
                    this.last = now;
                    this.head.take(buf.filled().get(before..).unwrap_or_default());
                    this.read_bytes = this.read_bytes.saturating_add(n);
                    if this.read_bytes > this.limits.max_request_bytes {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "console_request_too_large")));
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                // Half a first head, and the console is stopping: the rest may never come, and the
                // engine waits for it. A whole one is being answered. After an answer the engine
                // closes the connection itself, unless it is at work on another request.
                if !this.answered && !this.head.whole && this.stopping.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, "console_stopping")));
                }
                let deadline = match this.request_from {
                    Some(from) => from + this.limits.request,
                    None => this.last + this.limits.idle,
                };
                match poll_deadline(&mut this.read_timer, deadline, cx) {
                    Poll::Ready(()) => Poll::Ready(Err(timed_out(if this.request_from.is_some() {
                        "console_request_too_slow"
                    } else {
                        "console_connection_idle"
                    }))),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl Guarded {
    /// Write `data` if it is the engine's own answer, with the security headers; `None` for any
    /// other data. One that is partly written is written whole first, whatever the data is now.
    fn poll_refusal(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Option<Poll<io::Result<usize>>> {
        if self.refusal.is_none() {
            self.refusal = Refusal::of(data, self.headers);
        }
        let refusal = self.refusal.as_mut()?;
        while let Some(left) = refusal.bytes.get(refusal.sent..).filter(|left| !left.is_empty()) {
            match Pin::new(&mut self.stream).poll_write(cx, left) {
                Poll::Ready(Ok(0)) => return Some(Poll::Ready(Err(io::ErrorKind::WriteZero.into()))),
                Poll::Ready(Ok(n)) => refusal.sent += n,
                Poll::Ready(Err(e)) => return Some(Poll::Ready(Err(e))),
                Poll::Pending => return Some(self.poll_write_stall(cx)),
            }
        }
        let asked = refusal.asked;
        self.refusal = None;
        self.answered();
        Some(Poll::Ready(Ok(asked)))
    }

    /// A write that cannot go on: the whole answer has [`Limits::write_stall`] from its first byte.
    fn poll_write_stall(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let deadline = self.answer_from.unwrap_or_else(Instant::now) + self.limits.write_stall;
        match poll_deadline(&mut self.write_timer, deadline, cx) {
            Poll::Ready(()) => Poll::Ready(Err(timed_out("console_reader_stuck"))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Guarded {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.answering();
        if let Some(done) = this.poll_refusal(cx, data) {
            return done.map_ok(|asked| asked.min(data.len()));
        }
        match Pin::new(&mut this.stream).poll_write(cx, data) {
            Poll::Ready(Ok(n)) => {
                this.wrote(data, n);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => this.poll_write_stall(cx),
        }
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.answering();
        // The engine's own answer has no body, so it comes alone. A part of one is never left there,
        // whatever comes after it.
        let first: &[u8] = bufs.iter().find(|b| !b.is_empty()).map_or(&[], |b| b);
        if (bufs.len() == 1 || this.refusal.is_some())
            && let Some(done) = this.poll_refusal(cx, first)
        {
            // Never more than there was to write.
            return done.map_ok(|asked| asked.min(bufs.iter().map(|b| b.len()).sum()));
        }
        match Pin::new(&mut this.stream).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) => {
                this.wrote(first, n);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => this.poll_write_stall(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_head_is_whole_at_its_empty_line_however_it_comes() {
        for (bytes, whole) in [
            ("", false),
            ("\r\n\r\n", false),
            ("GET / HTTP/1.1", false),
            ("GET / HTTP/1.1\r\n", false),
            ("GET / HTTP/1.1\r\nHost: x\r\n\r", false),
            ("GET / HTTP/1.1\r\nHost: x\r\n\r\n", true),
            ("\r\nGET / HTTP/1.1\r\n\r\n", true),
            ("GET / HTTP/1.1\nHost: x\n\n", true),
            ("POST / HTTP/1.1\r\n\r\nbody\r\n", true),
        ] {
            let (mut at_once, mut by_byte) = (Head::default(), Head::default());
            at_once.take(bytes.as_bytes());
            bytes.as_bytes().chunks(1).for_each(|b| by_byte.take(b));
            assert_eq!((at_once.whole, by_byte.whole), (whole, whole), "{bytes:?}");
        }
    }

    #[test]
    fn only_the_engines_own_answer_is_given_headers() {
        let own = "HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\ndate: Tue, 14 Nov 2023 22:13:20 GMT\r\n\r\n";
        let refusal = Refusal::of(own.as_bytes(), &crate::server::SECURITY_HEADERS).unwrap();
        let text = String::from_utf8(refusal.bytes).unwrap();
        assert_eq!((refusal.sent, refusal.asked), (0, own.len()));
        assert!(text.starts_with(own.strip_suffix("\r\n").unwrap()));
        assert_eq!(text.find("\r\n\r\n"), Some(text.len() - 4), "one head and nothing after it");
        for (name, value) in crate::server::SECURITY_HEADERS {
            assert_eq!(text.matches(&format!("\r\n{name}: {value}\r\n")).count(), 1, "{name}");
        }
        for other in [
            // The router's, a body, a part of a head, two heads, and bytes that are no answer.
            own.replace("connection: close", "content-security-policy: default-src 'none'"),
            own.replace("length: 0", "length: 4") + "nope",
            own.replace("length: 0", "length: 4"),
            own.replace("length: 0", "length: 00"),
            own.replace("400 Bad Request", "200 OK"),
            own.trim_end().to_owned(),
            own.repeat(2),
            format!("x{own}"),
            String::new(),
            // No header at all, none that says there is no body, and two that do.
            "HTTP/1.1 4\r\n\r\n".to_owned(),
            "HTTP/1.1 400\r\n\r\n".to_owned(),
            "HTTP/1.1 400 Bad Request\r\n\r\n".to_owned(),
            own.replace("content-length: 0\r\n", ""),
            own.replace("content-length: 0\r\n", "content-length: 0\r\ncontent-length: 0\r\n"),
            // No status of three digits.
            own.replace("400 Bad", "4 Bad"),
            own.replace("400 Bad", "40 Bad"),
            own.replace("400 Bad", "4000 Bad"),
            own.replace("400 Bad", "4x0 Bad"),
            own.replace("400 Bad", "400Bad"),
            own.replace("HTTP/1.1", "HTTP/1.0"),
            // Half an end of a line, in the status line, in a header and around the lines' ends.
            own.replace("Bad Request", "Bad\rRequest"),
            own.replace("Bad Request", "Bad\nset-cookie: x"),
            own.replace("close", "clo\rse"),
            own.replace("close", "close\nset-cookie: x"),
            own.replace("close\r\n", "close\r\r\n"),
            own.replace("close\r\n", "close\r\n\n"),
            own.replace("close\r\n", "close\r\n\r\n"),
        ] {
            assert!(Refusal::of(other.as_bytes(), &crate::server::SECURITY_HEADERS).is_none(), "{other:?}");
        }
    }

    #[test]
    fn an_interim_answer_is_told_from_the_answer() {
        const CONTINUE: &str = "HTTP/1.1 100 Continue\r\n\r\n";
        for (data, len) in [
            (CONTINUE.to_owned(), CONTINUE.len()),
            (CONTINUE.repeat(2), 2 * CONTINUE.len()),
            (format!("{CONTINUE}HTTP/1.1 200 OK\r\n\r\n"), CONTINUE.len()),
            ("HTTP/1.1 100 Continue\r\n".to_owned(), 0),
            ("HTTP/1.1 200 OK\r\n\r\n".to_owned(), 0),
            ("HTTP/1.1 303 See Other\r\nx: HTTP/1.1 100\r\n\r\n".to_owned(), 0),
            (String::new(), 0),
        ] {
            assert_eq!(interim_len(data.as_bytes()), len, "{data:?}");
        }
    }

    /// Astra R1 of Wave 33, P3 #3: the listener's time for a request is 20 seconds again (35 in
    /// Wave 33 pass 2), and Ask Line 3's whole chain fits inside it: the agent's own time, the
    /// bridge's wait, the console's wait and the router's time for that one POST.
    #[test]
    fn the_request_limit_is_twenty_seconds_and_ask_line3_fits_inside_it() {
        let limits = Limits::default();
        assert_eq!(limits.request, Duration::from_secs(20));
        assert_eq!(limits.write_stall, Duration::from_secs(20));
        assert_eq!((crate::bridges::LINE3_DECIDE_SECONDS, crate::server::LINE3_REQUEST_SECONDS), (17, 18));
        assert!(Duration::from_secs(crate::server::LINE3_REQUEST_SECONDS) < limits.request);
        assert!(Duration::from_secs(crate::server::REQUEST_SECONDS) < limits.request);
    }

    /// A connection, and the client at the other end of it.
    async fn guarded(headers: Headers) -> (Guarded, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
        let slot = Arc::new(Semaphore::new(1)).acquire_owned().await.unwrap();
        (Guarded::new(accepted.unwrap().0, slot, Limits::default(), headers, &CancellationToken::new()), client.unwrap())
    }

    async fn write(g: &mut Guarded, bufs: &[&[u8]]) -> usize {
        let bufs: Vec<_> = bufs.iter().map(|b| io::IoSlice::new(b)).collect();
        std::future::poll_fn(|cx| Pin::new(&mut *g).poll_write_vectored(cx, &bufs)).await.unwrap()
    }

    /// However the bytes of an interim answer are cut up, the request goes on until the answer's own.
    #[tokio::test]
    async fn an_interim_answer_ends_no_request() {
        for parts in [
            &[&[&b"HTTP/1.1 100 Continue\r\n\r\n"[..]][..]][..],
            &[&[b"", b"HTTP/1.1 100 Continue\r\n\r\n"]],
            &[&[b"HTTP/1.1 100 Continue\r\n\r\n"], &[b"HTTP/1.1 100 Continue\r\n\r\n", b""]],
        ] {
            let (mut g, _client) = guarded(&[]).await;
            g.request_from = Some(Instant::now());
            g.read_bytes = 7;
            for part in parts {
                write(&mut g, part).await;
                assert_eq!((g.answered, g.request_from.is_some(), g.read_bytes, g.answer_from), (false, true, 7, None));
            }
            // The answer, together with another interim one, and its body.
            write(&mut g, &[b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", b"body"]).await;
            assert_eq!((g.answered, g.request_from, g.read_bytes), (true, None, 0));
            assert!(g.answer_from.is_some());
        }
        // Written in part: only what is left of it is interim.
        let (mut g, _client) = guarded(&[]).await;
        let data = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
        let mut sent = 0;
        for (n, answered) in [(9, false), (15, false), (1, false), (1, true)] {
            g.wrote(&data[sent..], n);
            sent += n;
            assert_eq!(g.answered, answered, "{sent}");
        }
    }

    /// A refusal the client was too slow to take at once is finished before anything else is sent,
    /// in whatever pieces the engine offers it again.
    #[tokio::test]
    async fn a_refusal_begun_is_written_whole_before_anything_else() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const OWN: &[u8] = b"HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\n\r\n";
        let (one, two) = OWN.split_at(30);
        for bufs in [&[OWN][..], &[one, two], &[b"", one, two], &[one]] {
            let (mut g, mut client) = guarded(&[("x-frame-options", "DENY")]).await;
            // The client takes nothing: fill what there is to fill between the two.
            let mut filled = 0;
            while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(100), g.stream.write(&[b'.'; 65536])).await {
                filled += n;
            }
            let whole = [io::IoSlice::new(OWN)];
            let begun = std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut g).poll_write_vectored(cx, &whole))).await;
            assert!(begun.is_pending());
            let refusal = g.refusal.as_mut().unwrap();
            assert_eq!(refusal.sent, 0);
            // As if 10 bytes of it had gone out.
            refusal.sent = 10;
            let all: usize = bufs.iter().map(|b| b.len()).sum();
            let reader = async {
                let mut got = vec![0; filled];
                client.read_exact(&mut got).await.unwrap();
                got.clear();
                client.read_to_end(&mut got).await.unwrap();
                got
            };
            let (got, ()) = tokio::join!(reader, async {
                assert_eq!(write(&mut g, bufs).await, all);
                assert!(g.refusal.is_none() && g.answered);
                write(&mut g, &[b"next"]).await;
                g.shutdown().await.unwrap();
            });
            let rest = "quest\r\nconnection: close\r\ncontent-length: 0\r\nx-frame-options: DENY\r\n\r\nnext";
            assert_eq!(String::from_utf8(got).unwrap(), format!("{}{rest}", "00 Bad Re"));
        }
    }
}
