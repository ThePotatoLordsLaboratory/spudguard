//! HTTP/1.x metadata: method, response status and body lengths only.
//!
//! Each direction is a byte-at-a-time state machine over a fixed 128-byte line scratch.
//! Request lines, status lines and headers are inspected in place and discarded at the
//! newline: **URIs, hosts, header values, cookies and bodies are never retained** (the only
//! header facts kept are three booleans/numbers needed for framing: Content-Length,
//! Transfer-Encoding: chunked, and "an encoding other than identity was announced").
//! Bodies are stream-skipped and counted, never buffered.
//!
//! Framing follows the response rules for method and status (HEAD, 1xx, 204, 304, CONNECT,
//! upgrade, chunked, fixed length, close-delimited). Ambiguous framing (conflicting
//! lengths, length plus chunked, malformed lengths) stops that direction with a counted
//! violation instead of guessing. Pending transactions are bounded (strict `> 100` check
//! before insertion, then the older entries are flushed, not dropped).
//!
//! Known difference: `Content-Encoding` bodies (gzip/deflate) are **not decompressed** in
//! this crate (no inflate dependency is available), so those lengths are the encoded
//! length; each such message bumps `encoded_body_not_decoded` so the discrepancy is visible.

use crate::record::HttpMethod;
use std::collections::VecDeque;

const LINE_CAP: usize = 128;
const MAX_LINE_BYTES: usize = 8_192;
const MAX_HEADER_BYTES: usize = 32_768;
/// Pending transactions before the next insertion flushes the older ones (strict `>`).
pub const MAX_PENDING: usize = 100;
/// Places the pending queue may keep while nearly empty.
const IDLE_CAPACITY: usize = 8;

/// True when `prefix` starts like an HTTP request line with one of the nine recognised
/// methods, or like a response status line. `None` means "need more bytes".
pub fn looks_like_http(prefix: &[u8]) -> Option<bool> {
    const METHODS: [&[u8]; 9] =
        [b"GET ", b"HEAD ", b"POST ", b"PUT ", b"DELETE ", b"CONNECT ", b"OPTIONS ", b"TRACE ", b"PATCH "];
    const RESPONSE: &[u8] = b"HTTP/1.";
    let mut undecided = false;
    for candidate in METHODS.iter().copied().chain(std::iter::once(RESPONSE)) {
        let n = candidate.len().min(prefix.len());
        let (Some(a), Some(b)) = (candidate.get(..n), prefix.get(..n)) else { continue };
        if a == b {
            if prefix.len() >= candidate.len() {
                return Some(true);
            }
            undecided = true;
        }
    }
    if undecided { None } else { Some(false) }
}

/// One HTTP transaction, ready to become an `http` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpDone {
    /// Native time when the pending pair was created (request, or response if request-less).
    pub ts_ns: u64,
    /// Folded method, absent for response-only observations.
    pub method: Option<HttpMethod>,
    /// Response status, absent without a response.
    pub status: Option<u16>,
    /// Request body length (assigned at request completion).
    pub request_body_len: u64,
    /// Response body length (assigned at response completion).
    pub response_body_len: u64,
}

/// Counters the caller folds into the health object.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HttpStats {
    /// Parse violations (a direction stopped).
    pub violations: u64,
    /// Violations caused by ambiguous or invalid length framing.
    pub ambiguous_framing: u64,
    /// Messages announced as encoded whose length is the *encoded* length.
    pub encoded_body_not_decoded: u64,
    /// Pending-table pressure flushes.
    pub pressure_flushes: u64,
    /// Directions stopped by a content gap they could not absorb.
    pub gap_stops: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Undecided,
    Request,
    Response,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    StartLine,
    Headers,
    BodyFixed(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkCrlf(u8),
    Trailers,
    UntilClose,
    Dead,
}

struct Dir {
    mode: Mode,
    st: St,
    line: [u8; LINE_CAP],
    line_len: usize,
    line_total: usize,
    overflow: bool,
    header_bytes: usize,
    m_status: Option<u16>,
    m_clen: Option<u64>,
    m_chunked: bool,
    m_encoded: bool,
    m_ambiguous: bool,
    m_body: u64,
}

impl Dir {
    fn new() -> Self {
        Dir {
            mode: Mode::Undecided,
            st: St::StartLine,
            line: [0; LINE_CAP],
            line_len: 0,
            line_total: 0,
            overflow: false,
            header_bytes: 0,
            m_status: None,
            m_clen: None,
            m_chunked: false,
            m_encoded: false,
            m_ambiguous: false,
            m_body: 0,
        }
    }

    fn reset_message(&mut self) {
        self.header_bytes = 0;
        self.m_status = None;
        self.m_clen = None;
        self.m_chunked = false;
        self.m_encoded = false;
        self.m_ambiguous = false;
        self.m_body = 0;
    }
}

#[derive(Clone, Copy, Debug)]
struct Txn {
    idx: u64,
    ts_ns: u64,
    method: Option<HttpMethod>,
    status: Option<u16>,
    req_len: u64,
    resp_len: u64,
}

impl Txn {
    fn done(&self) -> HttpDone {
        HttpDone {
            ts_ns: self.ts_ns,
            method: self.method,
            status: self.status,
            request_body_len: self.req_len,
            response_body_len: self.resp_len,
        }
    }

    fn informational(&self) -> bool {
        self.status.is_some_and(|s| (100..200).contains(&s))
    }
}

/// Per-connection HTTP state.
pub struct HttpFlow {
    d0: Dir,
    d1: Dir,
    txns: VecDeque<Txn>,
    req_idx: u64,
    res_idx: u64,
    confirmed: bool,
    stats: HttpStats,
}

impl std::fmt::Debug for HttpFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpFlow").field("pending", &self.txns.len()).finish_non_exhaustive()
    }
}

impl Default for HttpFlow {
    fn default() -> Self {
        Self::new()
    }
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some((first, rest)) = s.split_first() {
        if *first == b' ' || *first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = s.split_last() {
        if *last == b' ' || *last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn parse_decimal(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 18 || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    s.iter().try_fold(0u64, |acc, d| acc.checked_mul(10)?.checked_add(u64::from(d - b'0')))
}

fn parse_hex(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 15 || !s.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    s.iter().try_fold(0u64, |acc, d| {
        let digit = char::from(*d).to_digit(16)?;
        acc.checked_mul(16)?.checked_add(u64::from(digit))
    })
}

impl HttpFlow {
    /// New state.
    pub fn new() -> Self {
        HttpFlow {
            d0: Dir::new(),
            d1: Dir::new(),
            txns: VecDeque::new(),
            req_idx: 0,
            res_idx: 0,
            confirmed: false,
            stats: HttpStats::default(),
        }
    }

    fn dir_mut(&mut self, dir: usize) -> &mut Dir {
        if dir == 0 { &mut self.d0 } else { &mut self.d1 }
    }

    /// Pending transactions.
    pub fn pending(&self) -> usize {
        self.txns.len()
    }

    /// True once a request line or status line has parsed (protocol confirmation).
    pub fn confirmed(&self) -> bool {
        self.confirmed
    }

    /// Return and reset the counters.
    pub fn take_stats(&mut self) -> HttpStats {
        std::mem::take(&mut self.stats)
    }

    /// Swap the two directions (role flip).
    pub fn flip(&mut self) {
        std::mem::swap(&mut self.d0, &mut self.d1);
    }

    fn violation(&mut self, dir: usize, ambiguous: bool) {
        self.dir_mut(dir).st = St::Dead;
        self.stats.violations = self.stats.violations.saturating_add(1);
        if ambiguous {
            self.stats.ambiguous_framing = self.stats.ambiguous_framing.saturating_add(1);
        }
    }

    /// Feed in-order bytes of direction `dir`.
    pub fn on_stream(&mut self, dir: usize, ts_ns: u64, mut data: &[u8], out: &mut Vec<HttpDone>) {
        while !data.is_empty() {
            let st = self.dir_mut(dir).st;
            match st {
                St::Dead => return,
                St::StartLine | St::Headers | St::ChunkSize | St::Trailers => {
                    let Some((&byte, rest)) = data.split_first() else { return };
                    data = rest;
                    self.line_byte(dir, ts_ns, byte, st, out);
                }
                St::BodyFixed(remaining) | St::ChunkData(remaining) => {
                    let n = usize::try_from(remaining).unwrap_or(usize::MAX).min(data.len());
                    data = data.get(n..).unwrap_or(&[]);
                    let left = remaining.saturating_sub(n as u64);
                    let d = self.dir_mut(dir);
                    d.m_body = d.m_body.saturating_add(n as u64);
                    if matches!(st, St::BodyFixed(_)) {
                        d.st = St::BodyFixed(left);
                        if left == 0 {
                            self.complete(dir, ts_ns, out);
                        }
                    } else {
                        d.st = if left == 0 { St::ChunkCrlf(0) } else { St::ChunkData(left) };
                    }
                }
                St::ChunkCrlf(seen) => {
                    let Some((&byte, rest)) = data.split_first() else { return };
                    data = rest;
                    let next = match (seen, byte) {
                        (0, b'\r') => Some(St::ChunkCrlf(1)),
                        (0, b'\n') | (1, b'\n') => Some(St::ChunkSize),
                        _ => None,
                    };
                    match next {
                        Some(state) => self.dir_mut(dir).st = state,
                        None => self.violation(dir, true),
                    }
                }
                St::UntilClose => {
                    let d = self.dir_mut(dir);
                    d.m_body = d.m_body.saturating_add(data.len() as u64);
                    return;
                }
            }
        }
    }

    fn line_byte(&mut self, dir: usize, ts_ns: u64, byte: u8, st: St, out: &mut Vec<HttpDone>) {
        let counts_header = !matches!(st, St::ChunkSize);
        let d = self.dir_mut(dir);
        if counts_header {
            d.header_bytes = d.header_bytes.saturating_add(1);
        }
        d.line_total = d.line_total.saturating_add(1);
        if d.header_bytes > MAX_HEADER_BYTES || d.line_total > MAX_LINE_BYTES {
            self.violation(dir, false);
            return;
        }
        if byte != b'\n' {
            if let Some(slot) = d.line.get_mut(d.line_len) {
                *slot = byte;
                d.line_len += 1;
            } else {
                d.overflow = true;
            }
            return;
        }
        // End of line: copy out so handlers can borrow `self` freely.
        let mut copy = [0u8; LINE_CAP];
        let mut len = d.line_len;
        copy.copy_from_slice(&d.line);
        let overflow = d.overflow;
        d.line_len = 0;
        d.line_total = 0;
        d.overflow = false;
        if !overflow && len > 0 && copy.get(len - 1) == Some(&b'\r') {
            len -= 1;
        }
        let line = copy.get(..len).unwrap_or(&[]);
        match st {
            St::StartLine => self.start_line(dir, ts_ns, line, overflow, out),
            St::Headers => self.header_line(dir, ts_ns, line, overflow, out),
            St::ChunkSize => self.chunk_size_line(dir, line),
            St::Trailers if line.is_empty() => self.complete(dir, ts_ns, out),
            _ => {}
        }
        copy.fill(0);
    }

    fn push_txn(&mut self, txn: Txn, out: &mut Vec<HttpDone>) {
        if self.txns.len() > MAX_PENDING {
            self.flush_pending(out);
            self.stats.pressure_flushes = self.stats.pressure_flushes.saturating_add(1);
        }
        self.txns.push_back(txn);
    }

    fn start_line(&mut self, dir: usize, ts_ns: u64, line: &[u8], overflow: bool, out: &mut Vec<HttpDone>) {
        if line.is_empty() {
            return; // tolerated blank line between messages
        }
        let mode = {
            let d = self.dir_mut(dir);
            if d.mode == Mode::Undecided {
                d.mode = if line.starts_with(b"HTTP/") { Mode::Response } else { Mode::Request };
            }
            d.mode
        };
        match mode {
            Mode::Request => {
                let mut parts = line.splitn(2, |b| *b == b' ');
                let token = parts.next().unwrap_or(&[]);
                let has_target = parts.next().is_some();
                let version_ok = overflow
                    || line.ends_with(b" HTTP/1.1")
                    || line.ends_with(b" HTTP/1.0");
                if token.is_empty() || token.len() > 32 || !token.iter().all(|b| is_token_byte(*b)) || !has_target || !version_ok {
                    self.violation(dir, false);
                    return;
                }
                self.confirmed = true;
                let idx = self.req_idx.max(self.res_idx).saturating_add(1);
                self.req_idx = idx;
                let txn = Txn {
                    idx,
                    ts_ns,
                    method: Some(HttpMethod::classify(token)),
                    status: None,
                    req_len: 0,
                    resp_len: 0,
                };
                self.push_txn(txn, out);
                self.dir_mut(dir).st = St::Headers;
            }
            Mode::Response => {
                let status = (line.starts_with(b"HTTP/1.")
                    && matches!(line.get(7), Some(b'0' | b'1'))
                    && line.get(8) == Some(&b' '))
                .then(|| line.get(9..12))
                .flatten()
                .and_then(parse_decimal)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| (100..=599).contains(n))
                .filter(|_| matches!(line.get(12), None | Some(b' ')));
                let Some(status) = status else {
                    self.violation(dir, false);
                    return;
                };
                self.confirmed = true;
                // A held 1xx transaction takes the final reply; otherwise advance the index.
                let reuse = self.txns.iter().any(|t| t.idx == self.res_idx && t.informational());
                if !reuse {
                    self.res_idx = self.res_idx.saturating_add(1);
                    if !self.txns.iter().any(|t| t.idx == self.res_idx) {
                        let txn = Txn { idx: self.res_idx, ts_ns, method: None, status: None, req_len: 0, resp_len: 0 };
                        self.push_txn(txn, out);
                    }
                }
                let idx = self.res_idx;
                if let Some(txn) = self.txns.iter_mut().find(|t| t.idx == idx) {
                    txn.status = Some(status);
                }
                let d = self.dir_mut(dir);
                d.m_status = Some(status);
                d.st = St::Headers;
            }
            Mode::Undecided => self.violation(dir, false),
        }
    }

    fn header_line(&mut self, dir: usize, ts_ns: u64, line: &[u8], overflow: bool, out: &mut Vec<HttpDone>) {
        if line.is_empty() {
            self.end_headers(dir, ts_ns, out);
            return;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            return; // obsolete line folding: ignored, never joined or kept
        }
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            self.violation(dir, false);
            return;
        };
        let (name, rest) = line.split_at(colon);
        if name.is_empty() || !name.iter().all(|b| is_token_byte(*b)) {
            self.violation(dir, false);
            return;
        }
        let value = trim_ows(rest.get(1..).unwrap_or(&[]));
        let interesting = name.eq_ignore_ascii_case(b"content-length")
            || name.eq_ignore_ascii_case(b"transfer-encoding")
            || name.eq_ignore_ascii_case(b"content-encoding");
        if !interesting {
            return;
        }
        if overflow {
            // A framing header too long to inspect: refuse rather than guess.
            self.dir_mut(dir).m_ambiguous = true;
            return;
        }
        let d = self.dir_mut(dir);
        if name.eq_ignore_ascii_case(b"content-length") {
            match parse_decimal(value) {
                Some(n) if d.m_clen.is_none_or(|prev| prev == n) => d.m_clen = Some(n),
                _ => d.m_ambiguous = true,
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            let mut tokens: Vec<&[u8]> = value.split(|b| *b == b',').map(trim_ows).collect();
            let last_chunked = tokens.last().is_some_and(|t| t.eq_ignore_ascii_case(b"chunked"));
            tokens.pop();
            if tokens.iter().any(|t| t.eq_ignore_ascii_case(b"chunked")) || (!last_chunked && !value.is_empty()) {
                // chunked must be last and unique; a non-chunked final coding is close-delimited
                // for requests and ambiguous for us: refuse.
                d.m_ambiguous = true;
            }
            if last_chunked {
                d.m_chunked = true;
            }
            if tokens.iter().any(|t| !t.eq_ignore_ascii_case(b"identity") && !t.is_empty()) {
                d.m_encoded = true;
            }
        } else if !value.eq_ignore_ascii_case(b"identity") && !value.is_empty() {
            d.m_encoded = true;
        }
    }

    fn end_headers(&mut self, dir: usize, ts_ns: u64, out: &mut Vec<HttpDone>) {
        let (mode, status, clen, chunked, ambiguous) = {
            let d = self.dir_mut(dir);
            (d.mode, d.m_status, d.m_clen, d.m_chunked, d.m_ambiguous)
        };
        if ambiguous || (chunked && clen.is_some()) {
            self.violation(dir, true);
            return;
        }
        let framing = match mode {
            Mode::Request => {
                if chunked {
                    St::ChunkSize
                } else {
                    match clen {
                        Some(n) if n > 0 => St::BodyFixed(n),
                        _ => St::StartLine,
                    }
                }
            }
            Mode::Response => {
                let method = self.txns.iter().find(|t| t.idx == self.res_idx).and_then(|t| t.method);
                let code = status.unwrap_or(0);
                let tunnel = code == 101 || (method == Some(HttpMethod::Connect) && (200..300).contains(&code));
                if tunnel {
                    // Upgraded or CONNECT tunnel: what follows is not HTTP in either direction.
                    self.complete(dir, ts_ns, out);
                    self.d0.st = St::Dead;
                    self.d1.st = St::Dead;
                    return;
                }
                let bodyless = (100..200).contains(&code) || code == 204 || code == 304 || method == Some(HttpMethod::Head);
                if bodyless {
                    St::StartLine
                } else if chunked {
                    St::ChunkSize
                } else {
                    match clen {
                        Some(n) if n > 0 => St::BodyFixed(n),
                        Some(_) => St::StartLine,
                        None => St::UntilClose,
                    }
                }
            }
            Mode::Undecided => St::Dead,
        };
        if framing == St::StartLine {
            self.complete(dir, ts_ns, out);
        } else {
            self.dir_mut(dir).st = framing;
        }
    }

    fn chunk_size_line(&mut self, dir: usize, line: &[u8]) {
        let digits = line.split(|b| *b == b';').next().map(trim_ows).unwrap_or(&[]);
        match parse_hex(digits) {
            Some(0) => self.dir_mut(dir).st = St::Trailers,
            Some(n) => self.dir_mut(dir).st = St::ChunkData(n),
            None => self.violation(dir, true),
        }
    }

    /// A message finished: assign its length and, for a final reply, emit the transaction.
    fn complete(&mut self, dir: usize, _ts_ns: u64, out: &mut Vec<HttpDone>) {
        let (mode, body, encoded) = {
            let d = self.dir_mut(dir);
            (d.mode, d.m_body, d.m_encoded)
        };
        if encoded && body > 0 {
            self.stats.encoded_body_not_decoded = self.stats.encoded_body_not_decoded.saturating_add(1);
        }
        match mode {
            Mode::Request => {
                let idx = self.req_idx;
                if let Some(txn) = self.txns.iter_mut().find(|t| t.idx == idx) {
                    txn.req_len = body;
                }
            }
            Mode::Response => {
                let idx = self.res_idx;
                let mut emit = false;
                if let Some(txn) = self.txns.iter_mut().find(|t| t.idx == idx) {
                    txn.resp_len = body;
                    emit = !txn.informational();
                }
                if emit
                    && let Some(pos) = self.txns.iter().position(|t| t.idx == idx)
                    && let Some(txn) = self.txns.remove(pos)
                {
                    out.push(txn.done());
                    self.shrink_pending();
                }
            }
            Mode::Undecided => {}
        }
        let d = self.dir_mut(dir);
        d.reset_message();
        d.st = St::StartLine;
    }

    /// A content gap of `n` bytes in direction `dir`. Length-delimited bodies absorb it
    /// (counted inside the body length, as the message statistics do); anything else stops
    /// that direction.
    pub fn on_gap(&mut self, dir: usize, ts_ns: u64, n: u64, out: &mut Vec<HttpDone>) {
        let st = self.dir_mut(dir).st;
        match st {
            St::BodyFixed(remaining) | St::ChunkData(remaining) => {
                let absorbed = n.min(remaining);
                let left = remaining - absorbed;
                self.dir_mut(dir).m_body = self.dir_mut(dir).m_body.saturating_add(absorbed);
                if n > absorbed {
                    self.stats.gap_stops = self.stats.gap_stops.saturating_add(1);
                    self.dir_mut(dir).st = St::Dead;
                } else if matches!(st, St::BodyFixed(_)) {
                    self.dir_mut(dir).st = St::BodyFixed(left);
                    if left == 0 {
                        self.complete(dir, ts_ns, out);
                    }
                } else {
                    self.dir_mut(dir).st = if left == 0 { St::ChunkCrlf(0) } else { St::ChunkData(left) };
                }
            }
            St::UntilClose => {
                let d = self.dir_mut(dir);
                d.m_body = d.m_body.saturating_add(n);
            }
            St::Dead => {}
            _ => {
                self.stats.gap_stops = self.stats.gap_stops.saturating_add(1);
                self.dir_mut(dir).st = St::Dead;
            }
        }
    }

    /// Emit every pending transaction now (memory pressure); the flow continues.
    pub fn flush_pending(&mut self, out: &mut Vec<HttpDone>) {
        // The queue's memory goes too: draining it in place kept room for 128 transactions (about
        // 6 KiB) for the life of the flow, which no bound counts.
        out.extend(std::mem::take(&mut self.txns).iter().map(Txn::done));
    }

    /// Give back the room a pipelined burst left behind, once it has been answered.
    fn shrink_pending(&mut self) {
        if self.txns.capacity() > IDLE_CAPACITY.max(self.txns.len().saturating_mul(4)) {
            // Moved, not shrunk in place: that leaves a hole too small for the next queue to grow
            // into, and the process stays as large as before.
            let mut small = VecDeque::with_capacity(self.txns.len());
            small.append(&mut self.txns);
            self.txns = small;
        }
    }

    /// Flow removal: finish close-delimited bodies, then flush every pending transaction
    /// (a transaction that only ever saw 1xx is emitted with that status, never a made-up 200).
    pub fn finish(&mut self, ts_ns: u64, out: &mut Vec<HttpDone>) {
        for dir in 0..2 {
            if self.dir_mut(dir).st == St::UntilClose {
                self.complete(dir, ts_ns, out);
            }
        }
        self.flush_pending(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const SECRET_URI: &str = "/private/secret-path-sentinel?token=hunter2";

    fn run_with(req: &[u8], resp: &[u8], step: usize) -> (HttpFlow, Vec<HttpDone>) {
        let mut flow = HttpFlow::new();
        let mut out = Vec::new();
        for chunk in req.chunks(step.max(1)) {
            flow.on_stream(0, 10, chunk, &mut out);
        }
        for chunk in resp.chunks(step.max(1)) {
            flow.on_stream(1, 20, chunk, &mut out);
        }
        (flow, out)
    }

    fn done(method: Option<HttpMethod>, status: Option<u16>, rq: u64, rs: u64) -> HttpDone {
        HttpDone { ts_ns: 10, method, status, request_body_len: rq, response_body_len: rs }
    }

    #[test]
    fn simple_get_with_fixed_length_body() {
        let req = format!("GET {SECRET_URI} HTTP/1.1\r\nHost: sentinel.example\r\nCookie: session=SECRETCOOKIE\r\n\r\n");
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nSet-Cookie: id=SECRETSET\r\n\r\nhello";
        for step in [1, 2, 3, 7, 1000] {
            let (flow, out) = run_with(req.as_bytes(), resp, step);
            assert_eq!(out, vec![done(Some(HttpMethod::Get), Some(200), 0, 5)], "step {step}");
            assert_eq!(flow.pending(), 0);
            assert!(flow.confirmed());
        }
    }

    #[test]
    fn nothing_but_allowlisted_fields_survive() {
        let req = format!("PROPFIND {SECRET_URI} HTTP/1.1\r\nAuthorization: Bearer SECRETBEARER\r\nContent-Length: 3\r\n\r\nxyz");
        let (flow, mut out) = run_with(req.as_bytes(), b"HTTP/1.1 207 Multi\r\nContent-Length: 2\r\n\r\nok", 5);
        let mut flow = flow;
        flow.finish(30, &mut out);
        assert_eq!(out, vec![done(Some(HttpMethod::Other), Some(207), 3, 2)]);
        let rendered = format!("{out:?} {flow:?}");
        for needle in ["secret", "SECRET", "hunter2", "sentinel", "PROPFIND", "Bearer", "xyz"] {
            assert!(!rendered.contains(needle), "{needle} leaked");
        }
    }

    #[test]
    fn chunked_bodies_count_decoded_bytes_and_survive_any_split() {
        let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nTrailer: x\r\n\r\n";
        for step in [1, 2, 3, 5, 11, 500] {
            let (_, out) = run_with(b"GET / HTTP/1.1\r\n\r\n", resp, step);
            assert_eq!(out, vec![done(Some(HttpMethod::Get), Some(200), 0, 9)], "step {step}");
        }
    }

    #[test]
    fn head_204_304_and_zero_length_have_no_body() {
        let (_, out) = run_with(b"HEAD / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n", 4);
        assert_eq!(out, vec![done(Some(HttpMethod::Head), Some(200), 0, 0)]);
        for code in ["204 No Content", "304 Not Modified"] {
            let resp = format!("HTTP/1.1 {code}\r\nContent-Length: 77\r\n\r\n");
            let (_, out) = run_with(b"GET / HTTP/1.1\r\n\r\n", resp.as_bytes(), 3);
            assert_eq!(out.first().map(|d| d.response_body_len), Some(0));
        }
        let (_, out) = run_with(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 3);
        assert_eq!(out, vec![done(Some(HttpMethod::Get), Some(200), 0, 0)]);
    }

    #[test]
    fn hundred_continue_keeps_the_pending_pair_for_the_final_reply() {
        let req = b"POST /u HTTP/1.1\r\nContent-Length: 4\r\n\r\ndata";
        let resp = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nid";
        let (flow, out) = run_with(req, resp, 6);
        assert_eq!(out, vec![done(Some(HttpMethod::Post), Some(201), 4, 2)]);
        assert_eq!(flow.pending(), 0);
    }

    #[test]
    fn informational_only_transaction_is_emitted_at_removal_with_that_status() {
        let (mut flow, mut out) = run_with(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 102 Processing\r\n\r\n", 5);
        assert!(out.is_empty());
        flow.finish(99, &mut out);
        assert_eq!(out, vec![done(Some(HttpMethod::Get), Some(102), 0, 0)]);
    }

    #[test]
    fn close_delimited_body_completes_at_removal() {
        let (mut flow, mut out) = run_with(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.0 200 OK\r\n\r\nstream-of-bytes", 4);
        assert!(out.is_empty());
        flow.finish(50, &mut out);
        assert_eq!(out, vec![done(Some(HttpMethod::Get), Some(200), 0, 15)]);
    }

    #[test]
    fn request_only_and_response_only_rows() {
        let (mut flow, mut out) = run_with(b"DELETE /x HTTP/1.1\r\n\r\n", b"", 8);
        flow.finish(5, &mut out);
        assert_eq!(out, vec![done(Some(HttpMethod::Delete), None, 0, 0)]);
        let (mut flow, mut out) = run_with(b"", b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", 8);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].method, out[0].status, out[0].ts_ns), (None, Some(404), 20));
        flow.finish(5, &mut out);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn pipelined_requests_make_one_row_each_with_the_same_flow() {
        let req = b"GET /a HTTP/1.1\r\n\r\nPOST /b HTTP/1.1\r\nContent-Length: 2\r\n\r\nhiGET /c HTTP/1.1\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nAHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nBBHTTP/1.1 404 NF\r\nContent-Length: 0\r\n\r\n";
        let (flow, out) = run_with(req, resp, 9);
        assert_eq!(flow.pending(), 0);
        let rows: Vec<_> = out.iter().map(|d| (d.method.unwrap(), d.status.unwrap(), d.request_body_len, d.response_body_len)).collect();
        assert_eq!(
            rows,
            vec![
                (HttpMethod::Get, 200, 0, 1),
                (HttpMethod::Post, 200, 2, 2),
                (HttpMethod::Get, 404, 0, 0),
            ]
        );
    }

    #[test]
    fn method_folding_is_exact_case() {
        for (token, expect) in [("get", HttpMethod::Other), ("GET", HttpMethod::Get), ("PURGE", HttpMethod::Other), ("PATCH", HttpMethod::Patch)] {
            let req = format!("{token} / HTTP/1.1\r\n\r\n");
            let (mut flow, mut out) = run_with(req.as_bytes(), b"", 100);
            flow.finish(1, &mut out);
            assert_eq!(out[0].method, Some(expect), "{token}");
        }
        let (mut flow, mut out) = run_with(b"GE(T / HTTP/1.1\r\n\r\n", b"", 100);
        flow.finish(1, &mut out);
        assert!(out.is_empty(), "parser-invalid tokens stop the direction");
        assert_eq!(flow.take_stats().violations, 1);
    }

    #[test]
    fn ambiguous_framing_is_refused_not_guessed() {
        for resp in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        ] {
            let (mut flow, mut out) = run_with(b"GET / HTTP/1.1\r\n\r\n", resp, 7);
            assert!(out.is_empty());
            assert_eq!(flow.take_stats().ambiguous_framing, 1, "{}", String::from_utf8_lossy(resp));
            flow.finish(1, &mut out);
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].status, Some(200), "the pair survives as an incomplete row");
            assert_eq!(out[0].response_body_len, 0);
        }
        // Same Content-Length repeated is fine.
        let (_, out) = run_with(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab", 7);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn encoded_bodies_are_flagged_not_silently_exact() {
        let (mut flow, out) =
            run_with(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n\x1f\x8b\x08\x00", 3);
        assert_eq!(out[0].response_body_len, 4);
        assert_eq!(flow.take_stats().encoded_body_not_decoded, 1);
    }

    #[test]
    fn connect_and_upgrade_end_http_parsing() {
        let (mut flow, out) = run_with(b"CONNECT host:443 HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 Connection established\r\n\r\n\x16\x03\x01garbage", 6);
        assert_eq!(out, vec![done(Some(HttpMethod::Connect), Some(200), 0, 0)], "a 2xx CONNECT reply completes and tunnels");
        assert_eq!(flow.pending(), 0);
        assert_eq!(flow.take_stats().violations, 0);
        let (mut flow, mut out) = run_with(b"GET /ws HTTP/1.1\r\nUpgrade: websocket\r\n\r\n", b"HTTP/1.1 101 Switching\r\n\r\n\x81\x05hello", 6);
        flow.finish(1, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, Some(101));
        assert_eq!(flow.take_stats().violations, 0, "tunnel bytes are not parsed as HTTP");
    }

    #[test]
    fn gaps_are_absorbed_into_fixed_bodies_and_stop_other_states() {
        let mut flow = HttpFlow::new();
        let mut out = Vec::new();
        flow.on_stream(0, 1, b"GET / HTTP/1.1\r\n\r\n", &mut out);
        flow.on_stream(1, 2, b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc", &mut out);
        flow.on_gap(1, 3, 97, &mut out);
        assert_eq!(out, vec![HttpDone { ts_ns: 1, method: Some(HttpMethod::Get), status: Some(200), request_body_len: 0, response_body_len: 100 }]);
        // A gap inside headers stops the direction.
        let mut flow = HttpFlow::new();
        let mut out = Vec::new();
        flow.on_stream(0, 1, b"GET / HT", &mut out);
        flow.on_gap(0, 2, 10, &mut out);
        assert_eq!(flow.take_stats().gap_stops, 1);
    }

    #[test]
    fn pending_table_flushes_older_entries_at_the_strict_boundary() {
        let mut flow = HttpFlow::new();
        let mut out = Vec::new();
        for _ in 0..101 {
            flow.on_stream(0, 1, b"GET / HTTP/1.1\r\n\r\n", &mut out);
        }
        assert!(out.is_empty());
        assert_eq!(flow.pending(), 101);
        flow.on_stream(0, 2, b"GET / HTTP/1.1\r\n\r\n", &mut out);
        assert_eq!(out.len(), 101, "the 102nd insertion sees 101 > 100 and flushes first");
        assert_eq!(flow.pending(), 1);
        assert_eq!(flow.take_stats().pressure_flushes, 1);
    }

    /// A pipelined burst must not leave its room behind for the life of the flow: over the whole
    /// flow table that is more memory than the sensor has, and no bound counts it.
    #[test]
    fn a_pipelined_burst_gives_its_memory_back() {
        let requests = |n: usize| b"GET / HTTP/1.1\r\n\r\n".repeat(n);
        // Pushed out by the pending bound, and flushed under memory pressure.
        let (mut flow, out) = run_with(&requests(MAX_PENDING + 2), b"", 10_000);
        assert_eq!((out.len(), flow.pending()), (MAX_PENDING + 1, 1));
        assert!(flow.txns.capacity() <= 8, "{}", flow.txns.capacity());
        flow.flush_pending(&mut Vec::new());
        assert_eq!(flow.txns.capacity(), 0);
        // Answered, all but one.
        let replies = b"HTTP/1.1 204 No Content\r\n\r\n".repeat(MAX_PENDING - 1);
        let (flow, out) = run_with(&requests(MAX_PENDING), &replies, 10_000);
        assert_eq!((out.len(), flow.pending()), (MAX_PENDING - 1, 1));
        assert!(flow.txns.capacity() <= 8, "{}", flow.txns.capacity());
    }

    #[test]
    fn header_budget_stops_runaway_headers() {
        let mut flow = HttpFlow::new();
        let mut out = Vec::new();
        flow.on_stream(0, 1, b"GET / HTTP/1.1\r\n", &mut out);
        for _ in 0..400 {
            flow.on_stream(0, 1, &[b"X-Pad: ".as_slice(), &[b'a'; 100], b"\r\n"].concat(), &mut out);
        }
        assert_eq!(flow.take_stats().violations, 1);
    }

    #[test]
    fn detection_prefix() {
        assert_eq!(looks_like_http(b"GET /x HTTP/1.1"), Some(true));
        assert_eq!(looks_like_http(b"HTTP/1.1 200"), Some(true));
        assert_eq!(looks_like_http(b"GE"), None);
        assert_eq!(looks_like_http(b"HTTP/"), None);
        assert_eq!(looks_like_http(b"get /"), Some(false));
        assert_eq!(looks_like_http(b"\x16\x03\x01"), Some(false));
        assert_eq!(looks_like_http(b"PRI * HTTP/2.0"), Some(false));
        assert_eq!(looks_like_http(b""), None);
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic_and_stay_bounded(
            a in proptest::collection::vec(any::<u8>(), 0..3000),
            b in proptest::collection::vec(any::<u8>(), 0..3000),
            step in 1usize..300,
        ) {
            let mut flow = HttpFlow::new();
            let mut out = Vec::new();
            for chunk in a.chunks(step) { flow.on_stream(0, 1, chunk, &mut out); }
            for chunk in b.chunks(step) { flow.on_stream(1, 2, chunk, &mut out); }
            flow.on_gap(0, 3, 12345, &mut out);
            prop_assert!(flow.pending() <= MAX_PENDING + 2);
            flow.finish(4, &mut out);
            prop_assert_eq!(flow.pending(), 0);
        }

        #[test]
        fn valid_messages_are_segmentation_invariant(step in 1usize..40, body_len in 0usize..60, chunked in any::<bool>()) {
            let body = vec![b'x'; body_len];
            let mut resp = b"HTTP/1.1 200 OK\r\n".to_vec();
            if chunked {
                resp.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
                if body_len > 0 {
                    resp.extend_from_slice(format!("{body_len:x}\r\n").as_bytes());
                    resp.extend_from_slice(&body);
                    resp.extend_from_slice(b"\r\n");
                }
                resp.extend_from_slice(b"0\r\n\r\n");
            } else {
                resp.extend_from_slice(format!("Content-Length: {body_len}\r\n\r\n").as_bytes());
                resp.extend_from_slice(&body);
            }
            let (_, whole) = run_with(b"GET / HTTP/1.1\r\n\r\n", &resp, 10_000);
            let (_, split) = run_with(b"GET / HTTP/1.1\r\n\r\n", &resp, step);
            prop_assert_eq!(&whole, &split);
            prop_assert_eq!(whole.first().map(|d| d.response_body_len), Some(body_len as u64));
        }
    }
}
