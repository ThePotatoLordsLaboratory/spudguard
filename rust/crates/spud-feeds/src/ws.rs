//! The smallest WebSocket client this collector needs (RFC 6455), over any blocking byte stream.
//!
//! **What it guarantees.** The opening request has fixed headers and a fresh random key; the answer
//! must be `101` with `Upgrade: websocket`, a `Connection` naming `upgrade`, the right
//! `Sec-WebSocket-Accept` (SHA-1 of the key and the fixed GUID) and no extension or subprotocol (we
//! offer none). The answer's header is at most [`MAX_HANDSHAKE_BYTES`] and is read byte by byte, so
//! nothing after it is consumed. We send only masked text frames (and the pong and close replies
//! the protocol requires), each mask from the system's random source. From the server we accept
//! only unmasked text frames, continuations up to [`MAX_MESSAGE_BYTES`] in total, ping (answered),
//! pong (ignored) and close (answered, then the connection ends). Anything else ends the
//! connection with a fixed code: a masked frame, a reserved bit, an unknown opcode, a binary frame,
//! a fragmented or over-long control frame, a length over the bound, a stray continuation, invalid
//! UTF-8, or more than [`MAX_CONTROL_FRAMES`] control frames while waiting for one message.
//!
//! **Time.** This module never waits by itself: every read and write goes to the caller's stream,
//! which enforces the deadline (see `nas_api::DeadlineStream`). A stream that stops sending fails
//! that read; nothing here loops without reading.

use base64::Engine as _;
use sha1::{Digest, Sha1};
use std::io::{ErrorKind, Read, Write};

/// Largest opening answer (status line and headers).
pub const MAX_HANDSHAKE_BYTES: usize = 8192;
/// Largest message from the server (the older collector's bound).
pub const MAX_MESSAGE_BYTES: usize = 65536;
/// Most control frames (ping, pong) accepted while waiting for one message.
pub const MAX_CONTROL_FRAMES: usize = 32;
/// Most header lines in the opening answer.
const MAX_HEADER_LINES: usize = 64;
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// Every refusal code this module returns.
pub const CODES: &[&str] = &[
    "ws_io",
    "ws_timeout",
    "ws_connection_closed",
    "ws_handshake_too_large",
    "ws_handshake_status",
    "ws_handshake_header",
    "ws_handshake_upgrade",
    "ws_handshake_accept",
    "ws_handshake_extension",
    "ws_masked_frame",
    "ws_reserved_bit",
    "ws_unknown_opcode",
    "ws_binary_frame",
    "ws_control_fragmented",
    "ws_control_too_long",
    "ws_message_too_large",
    "ws_unexpected_continuation",
    "ws_unfinished_message",
    "ws_invalid_utf8",
    "ws_too_many_control_frames",
    "ws_closed_by_server",
    "ws_random_failed",
    "ws_already_closed",
];

/// Where masks come from. The service uses the system's random source.
pub trait Random {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), &'static str>;
}

fn io_code(e: &std::io::Error) -> &'static str {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "ws_timeout",
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => {
            "ws_connection_closed"
        }
        _ => "ws_io",
    }
}

/// A fresh `Sec-WebSocket-Key`: 16 random bytes, base64.
pub fn new_key(random: &mut dyn Random) -> Result<String, &'static str> {
    let mut nonce = [0u8; 16];
    random.fill(&mut nonce).map_err(|_| "ws_random_failed")?;
    Ok(base64::engine::general_purpose::STANDARD.encode(nonce))
}

/// The `Sec-WebSocket-Accept` value the server must answer for `key`.
pub fn accept_for(key: &str) -> String {
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(GUID);
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

/// The opening request, with fixed headers. `host` is the `Host` header value.
pub fn opening_request(host: &str, path: &str, key: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: spud-feeds\r\n\r\n"
    )
}

/// Check an opening answer's bytes (status line and headers, without the final empty line).
pub fn check_answer(head: &[u8], key: &str) -> Result<(), &'static str> {
    let text = std::str::from_utf8(head).map_err(|_| "ws_handshake_header")?;
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or("");
    let mut parts = status.splitn(3, ' ');
    let (version, code) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if version != "HTTP/1.1" || code != "101" {
        return Err("ws_handshake_status");
    }
    let (mut upgrade, mut connection, mut accept) = (false, false, None);
    for (n, line) in lines.enumerate() {
        if n >= MAX_HEADER_LINES {
            return Err("ws_handshake_header");
        }
        let (name, value) = line.split_once(':').ok_or("ws_handshake_header")?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("ws_handshake_header");
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        let name = name.to_ascii_lowercase();
        match name.as_str() {
            "upgrade" => {
                if upgrade || !value.eq_ignore_ascii_case("websocket") {
                    return Err("ws_handshake_upgrade");
                }
                upgrade = true;
            }
            "connection" => {
                if value.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")) {
                    connection = true;
                }
            }
            "sec-websocket-accept" => {
                if accept.is_some() {
                    return Err("ws_handshake_accept");
                }
                accept = Some(value.to_owned());
            }
            "sec-websocket-extensions" | "sec-websocket-protocol" => return Err("ws_handshake_extension"),
            _ => {}
        }
    }
    if !upgrade || !connection {
        return Err("ws_handshake_upgrade");
    }
    if accept.as_deref() != Some(accept_for(key).as_str()) {
        return Err("ws_handshake_accept");
    }
    Ok(())
}

/// The `Date` header of an opening answer in Unix seconds, when there is exactly one and it is
/// an IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`, RFC 9110 section 5.6.7). Used only to compare
/// the server's clock with ours; never trusted for anything else.
pub fn answer_date(head: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(head).ok()?;
    let mut found = None;
    for line in text.split("\r\n").skip(1).take(MAX_HEADER_LINES) {
        let Some((name, value)) = line.split_once(':') else { continue };
        if name.eq_ignore_ascii_case("date") {
            if found.is_some() {
                return None;
            }
            found = Some(value.trim_matches(|c| c == ' ' || c == '\t'));
        }
    }
    imf_fixdate(found?)
}

fn imf_fixdate(v: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let b = v.as_bytes();
    if b.len() != 29 || v.get(3..5) != Some(", ") || v.get(25..) != Some(" GMT") {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<i64> {
        let s = v.get(from..to)?;
        s.bytes().all(|c| c.is_ascii_digit()).then(|| s.parse().ok()).flatten()
    };
    let sep = |i: usize, c: u8| b.get(i) == Some(&c);
    if !(sep(7, b' ') && sep(11, b' ') && sep(16, b' ') && sep(19, b':') && sep(22, b':')) {
        return None;
    }
    let day = num(5, 7)?;
    let month = MONTHS.iter().position(|m| Some(*m) == v.get(8..11))? as i64 + 1;
    let (year, hour, minute, second) = (num(12, 16)?, num(17, 19)?, num(20, 22)?, num(23, 25)?);
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 || !(1970..=9999).contains(&year) {
        return None;
    }
    // Days from 1970-01-01 to the date (proleptic Gregorian calendar).
    let (y, m) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Send the opening request and check the answer. Reads exactly up to the end of the answer's header.
pub fn handshake<S: Read + Write>(stream: &mut S, host: &str, path: &str, key: &str) -> Result<(), &'static str> {
    handshake_dated(stream, host, path, key).map(|_| ())
}

/// [`handshake`], also returning the answer's `Date` ([`answer_date`]).
pub fn handshake_dated<S: Read + Write>(
    stream: &mut S,
    host: &str,
    path: &str,
    key: &str,
) -> Result<Option<i64>, &'static str> {
    stream.write_all(opening_request(host, path, key).as_bytes()).map_err(|e| io_code(&e))?;
    stream.flush().map_err(|e| io_code(&e))?;
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        if head.len() >= MAX_HANDSHAKE_BYTES {
            return Err("ws_handshake_too_large");
        }
        match stream.read(&mut byte) {
            Ok(0) => return Err("ws_connection_closed"),
            Ok(_) => head.push(byte[0]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_code(&e)),
        }
        if head.ends_with(b"\r\n\r\n") {
            head.truncate(head.len() - 4);
            check_answer(&head, key)?;
            return Ok(answer_date(&head));
        }
    }
}

/// One open WebSocket connection (after [`handshake`]).
pub struct Conn<S> {
    stream: S,
    random: Box<dyn Random + Send>,
    closed: bool,
    /// Pings answered over the connection's life.
    pub pings: u64,
}

impl<S: Read + Write> Conn<S> {
    pub fn new(stream: S, random: Box<dyn Random + Send>) -> Self {
        Conn { stream, random, closed: false, pings: 0 }
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    fn fail(&mut self, code: &'static str) -> &'static str {
        self.closed = true;
        code
    }

    fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), &'static str> {
        let mut mask = [0u8; 4];
        if self.random.fill(&mut mask).is_err() {
            return Err(self.fail("ws_random_failed"));
        }
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | len as u8);
        } else if len <= 0xFFFF {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
        let sent = self.stream.write_all(&frame).and_then(|()| self.stream.flush());
        // The frame may carry a credential (masked, but recoverable): do not leave it in freed memory.
        frame.fill(0);
        std::hint::black_box(&frame);
        sent.map_err(|e| {
            self.closed = true;
            io_code(&e)
        })
    }

    /// Send one text message as a single masked frame.
    pub fn send_text(&mut self, text: &[u8]) -> Result<(), &'static str> {
        if self.closed {
            return Err("ws_already_closed");
        }
        self.write_frame(OP_TEXT, text)
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), &'static str> {
        match self.stream.read_exact(buf) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.fail(io_code(&e))),
        }
    }

    /// Receive the next text message, answering pings on the way. A close from the server is
    /// answered and ends the connection with `ws_closed_by_server`.
    pub fn recv_text(&mut self) -> Result<String, &'static str> {
        if self.closed {
            return Err("ws_already_closed");
        }
        let mut message: Vec<u8> = Vec::new();
        let mut in_message = false;
        let mut controls = 0usize;
        loop {
            let mut head = [0u8; 2];
            self.read_exact(&mut head)?;
            let [b0, b1] = head;
            if b0 & 0x70 != 0 {
                return Err(self.fail("ws_reserved_bit"));
            }
            if b1 & 0x80 != 0 {
                return Err(self.fail("ws_masked_frame"));
            }
            let fin = b0 & 0x80 != 0;
            let opcode = b0 & 0x0F;
            let len = match b1 & 0x7F {
                126 => {
                    let mut ext = [0u8; 2];
                    self.read_exact(&mut ext)?;
                    u64::from(u16::from_be_bytes(ext))
                }
                127 => {
                    let mut ext = [0u8; 8];
                    self.read_exact(&mut ext)?;
                    u64::from_be_bytes(ext)
                }
                n => u64::from(n),
            };
            match opcode {
                OP_CLOSE | OP_PING | OP_PONG => {
                    if !fin {
                        return Err(self.fail("ws_control_fragmented"));
                    }
                    if len > 125 {
                        return Err(self.fail("ws_control_too_long"));
                    }
                    controls += 1;
                    if controls > MAX_CONTROL_FRAMES {
                        return Err(self.fail("ws_too_many_control_frames"));
                    }
                    let mut payload = vec![0u8; len as usize];
                    self.read_exact(&mut payload)?;
                    match opcode {
                        OP_PING => {
                            self.write_frame(OP_PONG, &payload)?;
                            self.pings += 1;
                        }
                        OP_PONG => {}
                        _ => {
                            // Echo the status code (if any), then end: the server has finished.
                            let status = payload.get(..2).unwrap_or(&[]).to_vec();
                            let _ = self.write_frame(OP_CLOSE, &status);
                            return Err(self.fail("ws_closed_by_server"));
                        }
                    }
                }
                OP_TEXT | OP_CONTINUATION => {
                    if opcode == OP_TEXT && in_message {
                        return Err(self.fail("ws_unfinished_message"));
                    }
                    if opcode == OP_CONTINUATION && !in_message {
                        return Err(self.fail("ws_unexpected_continuation"));
                    }
                    let total = (message.len() as u64).saturating_add(len);
                    if total > MAX_MESSAGE_BYTES as u64 {
                        return Err(self.fail("ws_message_too_large"));
                    }
                    let start = message.len();
                    message.resize(start + len as usize, 0);
                    let Some(part) = message.get_mut(start..) else { return Err(self.fail("ws_io")) };
                    if let Err(e) = self.stream.read_exact(part) {
                        return Err(self.fail(io_code(&e)));
                    }
                    in_message = true;
                    if fin {
                        return match String::from_utf8(message) {
                            Ok(s) => Ok(s),
                            Err(_) => Err(self.fail("ws_invalid_utf8")),
                        };
                    }
                }
                OP_BINARY => return Err(self.fail("ws_binary_frame")),
                _ => return Err(self.fail("ws_unknown_opcode")),
            }
        }
    }

    /// Send a normal close (1000) once, without waiting for the answer.
    pub fn close(&mut self) {
        if !self.closed {
            let _ = self.write_frame(OP_CLOSE, &1000u16.to_be_bytes());
            self.closed = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A fixed "random" source for tests only.
    struct Counter(u8);
    impl Random for Counter {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), &'static str> {
            for b in out {
                self.0 = self.0.wrapping_add(37);
                *b = self.0;
            }
            Ok(())
        }
    }

    /// Reads from a fixed input; records what is written.
    struct Pipe {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Pipe {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Pipe {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn conn(input: Vec<u8>) -> Conn<Pipe> {
        Conn::new(Pipe { input: Cursor::new(input), output: Vec::new() }, Box::new(Counter(0)))
    }

    fn frame(b0: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![b0];
        let len = payload.len();
        if len < 126 {
            f.push(len as u8);
        } else if len <= 0xFFFF {
            f.push(126);
            f.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            f.push(127);
            f.extend_from_slice(&(len as u64).to_be_bytes());
        }
        f.extend_from_slice(payload);
        f
    }

    /// Decode one masked client frame: (opcode, payload).
    fn unmask(bytes: &[u8]) -> (u8, Vec<u8>, usize) {
        assert_eq!(bytes[0] & 0x80, 0x80);
        assert_eq!(bytes[1] & 0x80, 0x80, "client frames are masked");
        let (len, mut at) = match bytes[1] & 0x7F {
            126 => (u16::from_be_bytes([bytes[2], bytes[3]]) as usize, 4),
            127 => (u64::from_be_bytes(bytes[2..10].try_into().unwrap()) as usize, 10),
            n => (n as usize, 2),
        };
        let mask = &bytes[at..at + 4];
        at += 4;
        let payload: Vec<u8> = bytes[at..at + len].iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m).collect();
        (bytes[0] & 0x0F, payload, at + len)
    }

    #[test]
    fn accept_value_matches_the_rfc_example() {
        // RFC 6455 section 1.3.
        assert_eq!(accept_for("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn opening_answer_is_checked_strictly() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let good = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        assert_eq!(check_answer(good.as_bytes(), key), Ok(()));
        let lower = "HTTP/1.1 101 x\r\nupgrade: WebSocket\r\nconnection: keep-alive, upgrade\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        assert_eq!(check_answer(lower.as_bytes(), key), Ok(()));
        let cases = [
            (good.replace("101", "200"), "ws_handshake_status"),
            (good.replace("HTTP/1.1", "HTTP/1.0"), "ws_handshake_status"),
            (good.replace("Upgrade: websocket\r\n", ""), "ws_handshake_upgrade"),
            (good.replace("Connection: Upgrade", "Connection: close"), "ws_handshake_upgrade"),
            (good.replace("s3pP", "x3pP"), "ws_handshake_accept"),
            (good.replace("\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", ""), "ws_handshake_accept"),
            (format!("{good}\r\nSec-WebSocket-Extensions: permessage-deflate"), "ws_handshake_extension"),
            (format!("{good}\r\nSec-WebSocket-Protocol: chat"), "ws_handshake_extension"),
            (format!("{good}\r\nno colon"), "ws_handshake_header"),
        ];
        for (text, code) in cases {
            assert_eq!(check_answer(text.as_bytes(), key), Err(code), "{text}");
        }
    }

    #[test]
    fn the_answer_date_is_read_strictly() {
        let head = |date: &str| format!("HTTP/1.1 101 x\r\nUpgrade: websocket\r\n{date}");
        assert_eq!(answer_date(head("Date: Sun, 06 Nov 1994 08:49:37 GMT").as_bytes()), Some(784_111_777));
        assert_eq!(answer_date(head("date: Thu, 01 Jan 1970 00:00:00 GMT").as_bytes()), Some(0));
        assert_eq!(answer_date(head("Date: Sat, 29 Feb 2028 23:59:59 GMT").as_bytes()), Some(1_835_481_599));
        for bad in [
            "",
            "Date: Sun, 06 Nov 1994 08:49:37 UTC",
            "Date: Sunday, 06-Nov-94 08:49:37 GMT",
            "Date: Sun, 06 Xyz 1994 08:49:37 GMT",
            "Date: Sun, 36 Nov 1994 08:49:37 GMT",
            "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\nDate: Sun, 06 Nov 1994 08:49:38 GMT",
        ] {
            assert_eq!(answer_date(head(bad).as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn handshake_reads_only_the_header_and_bounds_it() {
        let mut random = Counter(1);
        let key = new_key(&mut random).unwrap();
        let answer = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            accept_for(&key)
        );
        let mut input = answer.into_bytes();
        input.extend(frame(0x81, b"after"));
        let mut pipe = Pipe { input: Cursor::new(input), output: Vec::new() };
        handshake(&mut pipe, "192.0.2.20", "/api/current", &key).unwrap();
        let sent = String::from_utf8(pipe.output.clone()).unwrap();
        assert!(sent.starts_with("GET /api/current HTTP/1.1\r\nHost: 192.0.2.20\r\n"), "{sent}");
        assert!(sent.contains(&format!("Sec-WebSocket-Key: {key}\r\n")) && sent.ends_with("\r\n\r\n"));
        assert!(!sent.to_ascii_lowercase().contains("extensions") && !sent.to_ascii_lowercase().contains("protocol:"));
        let mut c = Conn::new(pipe, Box::new(Counter(0)));
        assert_eq!(c.recv_text().unwrap(), "after", "nothing after the header was consumed");

        let mut huge = b"HTTP/1.1 101 x\r\n".to_vec();
        huge.extend(std::iter::repeat_n(b'a', MAX_HANDSHAKE_BYTES));
        let mut pipe = Pipe { input: Cursor::new(huge), output: Vec::new() };
        assert_eq!(handshake(&mut pipe, "h", "/api/current", &key), Err("ws_handshake_too_large"));
        let mut pipe = Pipe { input: Cursor::new(b"HTTP/1.1 101".to_vec()), output: Vec::new() };
        assert_eq!(handshake(&mut pipe, "h", "/api/current", &key), Err("ws_connection_closed"));
    }

    #[test]
    fn keys_are_random_and_well_formed() {
        let mut random = Counter(9);
        let a = new_key(&mut random).unwrap();
        let b = new_key(&mut random).unwrap();
        assert_ne!(a, b);
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(&a).unwrap().len(), 16);
    }

    #[test]
    fn sent_frames_are_masked_text() {
        let mut c = conn(Vec::new());
        let long = vec![b'x'; 70_000];
        c.send_text(b"{\"a\":1}").unwrap();
        c.send_text(&vec![b'y'; 300]).unwrap();
        c.send_text(&long).unwrap();
        let out = c.get_mut().output.clone();
        let (op, p, used) = unmask(&out);
        assert_eq!((op, p.as_slice()), (OP_TEXT, &b"{\"a\":1}"[..]));
        let (op, p, used2) = unmask(&out[used..]);
        assert_eq!((op, p.len()), (OP_TEXT, 300));
        let (op, p, _) = unmask(&out[used + used2..]);
        assert_eq!((op, p), (OP_TEXT, long));
    }

    #[test]
    fn fragments_pings_and_pongs_are_handled() {
        let mut input = frame(0x01, b"{\"a\":");
        input.extend(frame(0x89, b"hi"));
        input.extend(frame(0x8A, b""));
        input.extend(frame(0x80, b"1}"));
        let mut c = conn(input);
        assert_eq!(c.recv_text().unwrap(), "{\"a\":1}");
        assert_eq!(c.pings, 1);
        let (op, p, _) = unmask(&c.get_mut().output);
        assert_eq!((op, p.as_slice()), (OP_PONG, &b"hi"[..]));
    }

    #[test]
    fn close_is_answered_and_ends() {
        let mut c = conn(frame(0x88, &1001u16.to_be_bytes()));
        assert_eq!(c.recv_text(), Err("ws_closed_by_server"));
        let (op, p, _) = unmask(&c.get_mut().output);
        assert_eq!((op, p), (OP_CLOSE, 1001u16.to_be_bytes().to_vec()));
        assert!(c.is_closed());
        assert_eq!(c.recv_text(), Err("ws_already_closed"));
        assert_eq!(c.send_text(b"x"), Err("ws_already_closed"));
    }

    #[test]
    fn every_bad_frame_ends_the_connection_with_its_code() {
        let mut masked = vec![0x81, 0x81, 1, 2, 3, 4, b'a' ^ 1];
        masked.truncate(7);
        let mut too_many = Vec::new();
        for _ in 0..=MAX_CONTROL_FRAMES {
            too_many.extend(frame(0x8A, b""));
        }
        let mut over = frame(0x01, &vec![b'a'; MAX_MESSAGE_BYTES]);
        over.extend(frame(0x80, b"b"));
        let mut stray_text = frame(0x01, b"a");
        stray_text.extend(frame(0x81, b"b"));
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (masked, "ws_masked_frame"),
            (frame(0xC1, b"a"), "ws_reserved_bit"),
            (frame(0x91, b"a"), "ws_reserved_bit"),
            (frame(0xA1, b"a"), "ws_reserved_bit"),
            (frame(0x83, b"a"), "ws_unknown_opcode"),
            (frame(0x8B, b"a"), "ws_unknown_opcode"),
            (frame(0x82, b"a"), "ws_binary_frame"),
            (frame(0x09, b"a"), "ws_control_fragmented"),
            (frame(0x89, &[b'a'; 126]), "ws_control_too_long"),
            (frame(0x81, &vec![b'a'; MAX_MESSAGE_BYTES + 1]), "ws_message_too_large"),
            (over, "ws_message_too_large"),
            (vec![0x81, 127, 0xFF, 0, 0, 0, 0, 0, 0, 0], "ws_message_too_large"),
            (frame(0x80, b"a"), "ws_unexpected_continuation"),
            (stray_text, "ws_unfinished_message"),
            (frame(0x81, &[0xC3, 0x28]), "ws_invalid_utf8"),
            (too_many, "ws_too_many_control_frames"),
            (vec![0x81, 5, b'a'], "ws_connection_closed"),
            (Vec::new(), "ws_connection_closed"),
        ];
        for (input, code) in cases {
            let mut c = conn(input);
            assert_eq!(c.recv_text(), Err(code));
            assert!(c.is_closed(), "{code}");
        }
    }

    #[test]
    fn a_message_at_the_bound_is_accepted() {
        let mut c = conn(frame(0x81, &vec![b'a'; MAX_MESSAGE_BYTES]));
        assert_eq!(c.recv_text().unwrap().len(), MAX_MESSAGE_BYTES);
    }
}
