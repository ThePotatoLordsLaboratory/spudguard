//! TLS metadata: negotiated version, selected cipher suite and handshake status only.
//!
//! The record layer and handshake framing are walked as streams (so records and messages
//! may split or coalesce across TCP segments). Only ClientHello and ServerHello bodies are
//! captured, transiently and under a global byte budget, and only to read: the session-ID
//! comparison bytes (at most 32, wiped after use), whether a session ticket / PSK was
//! offered or accepted, and the server's selected version and suite. **SNI, ALPN,
//! certificates and key material are never read or retained**; extension data is skipped
//! by type and length. No certificate or Finished verification is attempted (the sensor is
//! passive), so `established` means "both directions went encrypted", nothing stronger.

use crate::util::{Budget, be16, be24, byte_at, window};

/// Largest ClientHello/ServerHello body captured (larger hellos are skipped and counted).
pub const MAX_HELLO_BYTES: usize = 8_192;
/// The first piece of buffer a hello gets; it then doubles, up to the hello's declared length.
const HELLO_PIECE: usize = 256;
/// Largest record body accepted (RFC 8446 allows 2^14 plus expansion).
const MAX_RECORD_BYTES: usize = 16_384 + 2_048;

const REC_CCS: u8 = 20;
const REC_ALERT: u8 = 21;
const REC_HANDSHAKE: u8 = 22;
const REC_APPDATA: u8 = 23;
const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_CLIENT_KEY_EXCHANGE: u8 = 16;
const EXT_SESSION_TICKET: u16 = 35;
const EXT_PRE_SHARED_KEY: u16 = 41;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
/// The fixed "random" that marks a HelloRetryRequest.
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11,
    0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// True when `prefix` (the first bytes of a direction) looks like the start of a TLS
/// handshake record carrying a hello. `None` means "need more bytes".
pub fn looks_like_tls(prefix: &[u8]) -> Option<bool> {
    type Check = fn(u8) -> bool;
    let checks: [(usize, Check); 4] = [
        (0, |b| b == REC_HANDSHAKE),
        (1, |b| b == 3),
        (2, |b| b <= 4),
        (5, |b| b == HS_CLIENT_HELLO || b == HS_SERVER_HELLO),
    ];
    for (index, check) in checks {
        match prefix.get(index) {
            Some(byte) if !check(*byte) => return Some(false),
            Some(_) => {}
            None => return None,
        }
    }
    Some(true)
}

/// One TLS record, ready to become a `tls` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsDone {
    /// Native time of the first relevant handshake event.
    pub ts_ns: u64,
    /// Server-selected version code.
    pub version: Option<u16>,
    /// Server-selected cipher suite code.
    pub cipher: Option<u16>,
    /// Resumption heuristic.
    pub resumed: bool,
    /// Both directions went encrypted.
    pub established: bool,
}

/// Counters the caller folds into the health object.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlsStats {
    /// Parse violations (a direction stopped).
    pub violations: u64,
    /// Hellos larger than [`MAX_HELLO_BYTES`] that were skipped.
    pub oversize_hello: u64,
    /// Hellos skipped because the shared buffer budget was exhausted.
    pub budget_denied: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Unknown,
    Client,
    Server,
}

struct Dir {
    role: Role,
    rec_hdr: [u8; 5],
    rec_hdr_len: usize,
    rec_type: u8,
    rec_remaining: usize,
    hs_hdr: [u8; 4],
    hs_hdr_len: usize,
    hs_in_body: bool,
    hs_type: u8,
    hs_remaining: usize,
    hs_capture: bool,
    hs_buf: Vec<u8>,
    reserved: usize,
    encrypted: bool,
    cke_seen: bool,
    dead: bool,
}

impl Dir {
    fn new() -> Self {
        Dir {
            role: Role::Unknown,
            rec_hdr: [0; 5],
            rec_hdr_len: 0,
            rec_type: 0,
            rec_remaining: 0,
            hs_hdr: [0; 4],
            hs_hdr_len: 0,
            hs_in_body: false,
            hs_type: 0,
            hs_remaining: 0,
            hs_capture: false,
            hs_buf: Vec::new(),
            reserved: 0,
            encrypted: false,
            cke_seen: false,
            dead: false,
        }
    }

    fn release(&mut self, budget: &mut Budget) {
        budget.release(self.reserved);
        self.reserved = 0;
        self.hs_capture = false;
        // Wipe before dropping: hello bytes include the session ID.
        self.hs_buf.fill(0);
        self.hs_buf = Vec::new();
    }

    /// Keep `chunk` of the hello being captured, reserving room only for bytes that arrive: a
    /// declared length alone must not hold the budget every connection shares. False when the
    /// budget refuses; nothing of the hello is kept then. `rest` is how much of it is still to come.
    fn keep(&mut self, chunk: &[u8], rest: usize, budget: &mut Budget) -> bool {
        let len = self.hs_buf.len();
        let need = len.saturating_add(chunk.len());
        if need > self.reserved {
            let whole = need.saturating_add(rest);
            let want = self.reserved.saturating_mul(2).max(HELLO_PIECE).max(need).min(whole);
            if !budget.try_reserve(want - self.reserved) {
                self.release(budget);
                return false;
            }
            self.reserved = want;
            // Copied by hand, so that the outgrown buffer is wiped rather than just freed.
            let mut grown = Vec::with_capacity(want);
            grown.extend_from_slice(&self.hs_buf);
            self.hs_buf.fill(0);
            self.hs_buf = grown;
        }
        self.hs_buf.extend_from_slice(chunk);
        true
    }
}

#[derive(Clone, Copy)]
struct Sid {
    bytes: [u8; 32],
    len: usize,
}

impl Sid {
    fn empty() -> Self {
        Sid { bytes: [0; 32], len: 0 }
    }

    fn from(slice: &[u8]) -> Option<Self> {
        let mut sid = Sid::empty();
        let dest = sid.bytes.get_mut(..slice.len())?;
        dest.copy_from_slice(slice);
        sid.len = slice.len();
        Some(sid)
    }

    fn usable(&self) -> bool {
        self.len > 0 && self.bytes.iter().take(self.len).any(|b| *b != 0)
    }

    fn same_as(&self, other: &Sid) -> bool {
        self.len == other.len && self.bytes == other.bytes
    }

    fn wipe(&mut self) {
        self.bytes = [0; 32];
        self.len = 0;
    }
}

struct ClientHello {
    sid: Sid,
    ticket_nonempty: bool,
    psk_offered: bool,
}

struct ServerHello {
    legacy_version: u16,
    sid: Sid,
    cipher: u16,
    selected_version: Option<u16>,
    psk_accepted: bool,
    retry_request: bool,
}

/// Walk an extension block `[len:2][ext...]` at `off`, calling `f(type, data)`.
fn walk_extensions<'a>(body: &'a [u8], off: usize, mut f: impl FnMut(u16, &'a [u8])) -> Option<()> {
    if off == body.len() {
        return Some(());
    }
    let total = usize::from(be16(body, off)?);
    // The extension vector, when present, is the last field of either hello.
    let block = body.get(off.checked_add(2)?..)?;
    if block.len() != total {
        return None;
    }
    let mut pos = 0usize;
    while pos < block.len() {
        let typ = be16(block, pos)?;
        let len = usize::from(be16(block, pos.checked_add(2)?)?);
        let data = window(block, pos.checked_add(4)?, len)?;
        f(typ, data);
        pos = pos.checked_add(4)?.checked_add(len)?;
    }
    Some(())
}

fn parse_client_hello(body: &[u8]) -> Option<ClientHello> {
    be16(body, 0)?;
    let sid_len = usize::from(byte_at(body, 34)?);
    let sid = Sid::from(window(body, 35, sid_len.min(33))?).filter(|_| sid_len <= 32)?;
    let mut off = 35usize.checked_add(sid_len)?;
    let cs_len = usize::from(be16(body, off)?);
    if cs_len == 0 || !cs_len.is_multiple_of(2) {
        return None;
    }
    off = off.checked_add(2)?.checked_add(cs_len)?;
    let comp_len = usize::from(byte_at(body, off)?);
    if comp_len == 0 {
        return None;
    }
    off = off.checked_add(1)?.checked_add(comp_len)?;
    let mut info = ClientHello { sid, ticket_nonempty: false, psk_offered: false };
    walk_extensions(body, off, |typ, data| match typ {
        EXT_SESSION_TICKET => info.ticket_nonempty = !data.is_empty(),
        EXT_PRE_SHARED_KEY => info.psk_offered = true,
        _ => {}
    })?;
    Some(info)
}

fn parse_server_hello(body: &[u8]) -> Option<ServerHello> {
    let legacy_version = be16(body, 0)?;
    let random = window(body, 2, 32)?;
    let sid_len = usize::from(byte_at(body, 34)?);
    let sid = Sid::from(window(body, 35, sid_len.min(33))?).filter(|_| sid_len <= 32)?;
    let mut off = 35usize.checked_add(sid_len)?;
    let cipher = be16(body, off)?;
    off = off.checked_add(3)?; // suite (2) + compression (1)
    let mut info = ServerHello {
        legacy_version,
        sid,
        cipher,
        selected_version: None,
        psk_accepted: false,
        retry_request: random == HRR_RANDOM.as_slice(),
    };
    walk_extensions(body, off, |typ, data| match typ {
        EXT_SUPPORTED_VERSIONS if data.len() == 2 => info.selected_version = be16(data, 0),
        EXT_PRE_SHARED_KEY if data.len() == 2 => info.psk_accepted = true,
        _ => {}
    })?;
    Some(info)
}

/// Per-connection TLS state.
pub struct TlsFlow {
    dirs: [Dir; 2],
    first_ts: Option<u64>,
    version: Option<u16>,
    cipher: Option<u16>,
    resumed: bool,
    ticket_pending: bool,
    psk_offered: bool,
    client_sid: Sid,
    tls13: bool,
    /// The server asked for a second hello and has not answered it yet.
    retrying: bool,
    client_hello_seen: bool,
    server_hello_seen: bool,
    emitted: bool,
    stats: TlsStats,
}

impl std::fmt::Debug for TlsFlow {
    // Deliberately opaque: the session-ID comparison bytes must not reach a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsFlow").field("emitted", &self.emitted).finish_non_exhaustive()
    }
}

impl Default for TlsFlow {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsFlow {
    /// New state.
    pub fn new() -> Self {
        TlsFlow {
            dirs: [Dir::new(), Dir::new()],
            first_ts: None,
            version: None,
            cipher: None,
            resumed: false,
            ticket_pending: false,
            psk_offered: false,
            client_sid: Sid::empty(),
            tls13: false,
            retrying: false,
            client_hello_seen: false,
            server_hello_seen: false,
            emitted: false,
            stats: TlsStats::default(),
        }
    }

    /// Return and reset the counters.
    pub fn take_stats(&mut self) -> TlsStats {
        std::mem::take(&mut self.stats)
    }

    /// Swap the two directions (role flip).
    pub fn flip(&mut self) {
        self.dirs.swap(0, 1);
    }

    /// Bytes currently reserved against the shared budget.
    pub fn reserved(&self) -> usize {
        self.dirs.iter().map(|d| d.reserved).sum()
    }

    fn violation(&mut self, dir: usize, budget: &mut Budget) {
        if let Some(d) = self.dirs.get_mut(dir) {
            d.dead = true;
            d.release(budget);
        }
        self.stats.violations = self.stats.violations.saturating_add(1);
    }

    /// A content gap: record framing is lost for that direction.
    pub fn on_gap(&mut self, dir: usize, budget: &mut Budget) {
        if let Some(d) = self.dirs.get_mut(dir)
            && !d.dead
        {
            d.dead = true;
            d.release(budget);
            if !self.emitted {
                self.stats.violations = self.stats.violations.saturating_add(1);
            }
        }
    }

    /// True once a hello message parsed (the handshake is confirmed to be TLS).
    pub fn confirmed(&self) -> bool {
        self.first_ts.is_some()
    }

    /// Whether this flow still wants bytes.
    pub fn active(&self) -> bool {
        !self.emitted && self.dirs.iter().any(|d| !d.dead)
    }

    /// Feed in-order bytes of direction `dir`.
    pub fn on_stream(&mut self, dir: usize, ts_ns: u64, mut data: &[u8], budget: &mut Budget, out: &mut Vec<TlsDone>) {
        while !data.is_empty() && !self.emitted {
            let Some(d) = self.dirs.get_mut(dir) else { return };
            if d.dead {
                return;
            }
            if d.rec_remaining == 0 {
                // Gather the 5-byte record header.
                let Some((&byte, rest)) = data.split_first() else { return };
                data = rest;
                if let Some(slot) = d.rec_hdr.get_mut(d.rec_hdr_len) {
                    *slot = byte;
                }
                d.rec_hdr_len += 1;
                if d.rec_hdr_len < 5 {
                    continue;
                }
                d.rec_hdr_len = 0;
                let [typ, major, minor, len_hi, len_lo] = d.rec_hdr;
                let len = (usize::from(len_hi) << 8) | usize::from(len_lo);
                let valid_type = matches!(typ, REC_CCS | REC_ALERT | REC_HANDSHAKE | REC_APPDATA);
                if !valid_type || major != 3 || minor > 4 || len > MAX_RECORD_BYTES {
                    self.violation(dir, budget);
                    return;
                }
                d.rec_type = typ;
                d.rec_remaining = len;
                self.on_record_start(dir, typ, budget);
                if self.check_established(out) {
                    return;
                }
                continue;
            }
            let take = d.rec_remaining.min(data.len());
            let (chunk, rest) = data.split_at_checked(take).unwrap_or((data, &[]));
            data = rest;
            d.rec_remaining -= take;
            if d.rec_type == REC_HANDSHAKE && !d.encrypted {
                self.feed_handshake(dir, ts_ns, chunk, budget);
            }
        }
    }

    fn on_record_start(&mut self, dir: usize, typ: u8, budget: &mut Budget) {
        let tls13 = self.tls13;
        let ticket_pending = self.ticket_pending;
        let retrying = self.retrying;
        let Some(d) = self.dirs.get_mut(dir) else { return };
        match typ {
            // After a HelloRetryRequest both sides may send this only for old middleboxes (RFC 8446
            // D.4), before the second hello: nothing is encrypted yet.
            REC_CCS if retrying => {}
            REC_CCS => {
                if ticket_pending && d.role == Role::Client && !d.cke_seen {
                    self.resumed = true;
                }
                d.encrypted = true;
            }
            REC_APPDATA if tls13 => d.encrypted = true,
            _ => {}
        }
        if d.encrypted {
            // No more of this direction is read, so a hello cut short here gives its room back.
            d.release(budget);
        }
    }

    fn check_established(&mut self, out: &mut Vec<TlsDone>) -> bool {
        if self.emitted || !self.dirs.iter().all(|d| d.encrypted) {
            return false;
        }
        self.emitted = true;
        // If both hellos were skipped, there is no confirmed handshake to project.
        if let Some(ts_ns) = self.first_ts {
            out.push(TlsDone {
                ts_ns,
                version: self.version,
                cipher: self.cipher,
                resumed: self.resumed,
                established: true,
            });
        }
        self.client_sid.wipe();
        true
    }

    fn feed_handshake(&mut self, dir: usize, ts_ns: u64, mut data: &[u8], budget: &mut Budget) {
        while !data.is_empty() {
            let Some(d) = self.dirs.get_mut(dir) else { return };
            // A preceding message in this same record may have stopped the direction.
            if d.dead {
                return;
            }
            if !d.hs_in_body {
                let Some((&byte, rest)) = data.split_first() else { return };
                data = rest;
                if let Some(slot) = d.hs_hdr.get_mut(d.hs_hdr_len) {
                    *slot = byte;
                }
                d.hs_hdr_len += 1;
                if d.hs_hdr_len < 4 {
                    continue;
                }
                d.hs_hdr_len = 0;
                let typ = d.hs_hdr.first().copied().unwrap_or(0);
                let len = be24(&d.hs_hdr, 1).unwrap_or(0) as usize;
                d.hs_type = typ;
                d.hs_remaining = len;
                d.hs_in_body = true;
                d.hs_capture = false;
                if typ == HS_CLIENT_KEY_EXCHANGE {
                    d.cke_seen = true;
                }
                if typ == HS_CLIENT_HELLO || typ == HS_SERVER_HELLO {
                    if len > MAX_HELLO_BYTES {
                        self.stats.oversize_hello = self.stats.oversize_hello.saturating_add(1);
                    } else {
                        d.hs_capture = true;
                    }
                }
                if len == 0 {
                    self.finish_message(dir, ts_ns, budget);
                }
                continue;
            }
            let take = d.hs_remaining.min(data.len());
            let (chunk, rest) = data.split_at_checked(take).unwrap_or((data, &[]));
            data = rest;
            d.hs_remaining -= take;
            if d.hs_capture && !d.keep(chunk, d.hs_remaining, budget) {
                self.stats.budget_denied = self.stats.budget_denied.saturating_add(1);
            }
            if d.hs_remaining == 0 {
                self.finish_message(dir, ts_ns, budget);
            }
        }
    }

    fn finish_message(&mut self, dir: usize, ts_ns: u64, budget: &mut Budget) {
        let Some(d) = self.dirs.get_mut(dir) else { return };
        d.hs_in_body = false;
        let typ = d.hs_type;
        let captured = d.hs_capture;
        d.hs_capture = false;
        let body = std::mem::take(&mut d.hs_buf);
        budget.release(d.reserved);
        d.reserved = 0;
        if !captured {
            return;
        }
        let mut body = body;
        let ok = match typ {
            HS_CLIENT_HELLO => self.on_client_hello(dir, ts_ns, &body),
            HS_SERVER_HELLO => self.on_server_hello(dir, ts_ns, &body),
            _ => true,
        };
        body.fill(0);
        if !ok {
            self.violation(dir, budget);
        }
    }

    fn on_client_hello(&mut self, dir: usize, ts_ns: u64, body: &[u8]) -> bool {
        let Some(hello) = parse_client_hello(body) else { return false };
        if let Some(d) = self.dirs.get_mut(dir) {
            d.role = Role::Client;
        }
        self.first_ts.get_or_insert(ts_ns);
        self.client_hello_seen = true;
        self.psk_offered = hello.psk_offered;
        self.ticket_pending = hello.ticket_nonempty && hello.sid.len == 0;
        self.client_sid = hello.sid;
        true
    }

    fn on_server_hello(&mut self, dir: usize, ts_ns: u64, body: &[u8]) -> bool {
        let Some(mut hello) = parse_server_hello(body) else { return false };
        if let Some(d) = self.dirs.get_mut(dir) {
            d.role = Role::Server;
        }
        self.first_ts.get_or_insert(ts_ns);
        self.server_hello_seen = true;
        // Only in place of the first answer: one after it would hide the start of encryption.
        self.retrying = hello.retry_request && self.version.is_none();
        if !hello.retry_request {
            let version = hello.selected_version.unwrap_or(hello.legacy_version);
            self.tls13 = version == 0x0304 || (version >> 8) == 0x7f;
            self.version = Some(version);
            self.cipher = Some(hello.cipher);
            if !self.tls13 && self.client_sid.usable() && self.client_sid.same_as(&hello.sid) {
                self.resumed = true;
            }
            if self.psk_offered && hello.psk_accepted {
                self.resumed = true;
            }
        }
        hello.sid.wipe();
        true
    }

    /// Flow removal: emit a partial record when a hello was seen and none was logged, and
    /// return every reserved byte to the budget.
    pub fn finish(&mut self, ts_ns: u64, budget: &mut Budget, out: &mut Vec<TlsDone>) {
        if !self.emitted && (self.client_hello_seen || self.server_hello_seen) {
            self.emitted = true;
            out.push(TlsDone {
                ts_ns: self.first_ts.unwrap_or(ts_ns),
                version: self.version,
                cipher: self.cipher,
                resumed: self.resumed,
                established: false,
            });
        }
        self.emitted = true;
        for d in &mut self.dirs {
            d.release(budget);
        }
        self.client_sid.wipe();
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Hand-built records for tests. Extensions are real wire shapes with sentinel values.

    pub const SENTINEL_SNI: &str = "sni-sentinel-9c1e.example.test";

    fn ext(typ: u16, data: &[u8]) -> Vec<u8> {
        let mut out = typ.to_be_bytes().to_vec();
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    pub fn sni_ext(name: &[u8]) -> Vec<u8> {
        let mut list = vec![0u8];
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(name);
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        ext(0, &data)
    }

    pub fn handshake(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![typ, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    pub fn record(typ: u8, version_minor: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![typ, 3, version_minor];
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    pub struct Hello {
        pub sid: Vec<u8>,
        pub ticket: bool,
        pub psk: bool,
        pub extra_ext: Vec<Vec<u8>>,
    }

    impl Hello {
        pub fn plain() -> Hello {
            Hello { sid: vec![], ticket: false, psk: false, extra_ext: vec![sni_ext(SENTINEL_SNI.as_bytes())] }
        }

        pub fn body(&self) -> Vec<u8> {
            let mut b = vec![3, 3];
            b.extend_from_slice(&[0x11; 32]);
            b.push(self.sid.len() as u8);
            b.extend_from_slice(&self.sid);
            b.extend_from_slice(&4u16.to_be_bytes());
            b.extend_from_slice(&[0x13, 0x01, 0xc0, 0x2f]);
            b.extend_from_slice(&[1, 0]);
            let mut exts = Vec::new();
            for e in &self.extra_ext {
                exts.extend_from_slice(e);
            }
            if self.ticket {
                exts.extend_from_slice(&ext(35, &[0xaa; 16]));
            }
            if self.psk {
                exts.extend_from_slice(&ext(41, &[0, 3, 1, 2, 3, 0, 0, 0, 0]));
            }
            b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            b.extend_from_slice(&exts);
            b
        }

        pub fn record(&self) -> Vec<u8> {
            record(22, 1, &handshake(1, &self.body()))
        }
    }

    pub fn server_hello(legacy: u16, sid: &[u8], cipher: u16, selected: Option<u16>, psk: bool) -> Vec<u8> {
        let mut b = legacy.to_be_bytes().to_vec();
        b.extend_from_slice(&[0x22; 32]);
        b.push(sid.len() as u8);
        b.extend_from_slice(sid);
        b.extend_from_slice(&cipher.to_be_bytes());
        b.push(0);
        let mut exts = Vec::new();
        if let Some(v) = selected {
            exts.extend_from_slice(&ext(43, &v.to_be_bytes()));
        }
        if psk {
            exts.extend_from_slice(&ext(41, &[0, 0]));
        }
        b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        b.extend_from_slice(&exts);
        record(22, 3, &handshake(2, &b))
    }

    pub fn ccs() -> Vec<u8> {
        record(20, 3, &[1])
    }

    pub fn appdata(len: usize) -> Vec<u8> {
        record(23, 3, &vec![0x5a; len])
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use proptest::prelude::*;

    const C: usize = 0;
    const S: usize = 1;

    fn feed(flow: &mut TlsFlow, budget: &mut Budget, out: &mut Vec<TlsDone>, dir: usize, ts: u64, bytes: &[u8], step: usize) {
        for chunk in bytes.chunks(step.max(1)) {
            flow.on_stream(dir, ts, chunk, budget, out);
        }
    }

    fn tls13_flow(step: usize) -> (TlsFlow, Budget, Vec<TlsDone>) {
        let mut flow = TlsFlow::new();
        let mut budget = Budget::new(64 * 1024);
        let mut out = Vec::new();
        feed(&mut flow, &mut budget, &mut out, C, 100, &Hello::plain().record(), step);
        feed(&mut flow, &mut budget, &mut out, S, 110, &server_hello(0x0303, &[], 0x1301, Some(0x0304), false), step);
        feed(&mut flow, &mut budget, &mut out, S, 111, &ccs(), step);
        feed(&mut flow, &mut budget, &mut out, S, 112, &appdata(300), step);
        feed(&mut flow, &mut budget, &mut out, C, 120, &ccs(), step);
        (flow, budget, out)
    }

    #[test]
    fn tls13_label_is_server_selected_not_legacy_field() {
        let (flow, budget, out) = tls13_flow(1_000);
        assert_eq!(budget.used(), 0);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], TlsDone { ts_ns: 100, version: Some(0x0304), cipher: Some(0x1301), resumed: false, established: true });
        assert!(!flow.active());
    }

    #[test]
    fn segmentation_invariance() {
        let (_, _, whole) = tls13_flow(10_000);
        for step in [1, 2, 3, 5, 7, 13, 64] {
            let (_, budget, out) = tls13_flow(step);
            assert_eq!(out, whole, "step {step}");
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn tls12_needs_both_ccs_and_server_hello_alone_is_not_established() {
        let mut flow = TlsFlow::new();
        let mut budget = Budget::new(64 * 1024);
        let mut out = Vec::new();
        feed(&mut flow, &mut budget, &mut out, C, 1, &Hello::plain().record(), 100);
        feed(&mut flow, &mut budget, &mut out, S, 2, &server_hello(0x0303, &[9; 32], 0xc02f, None, false), 100);
        assert!(out.is_empty(), "ServerHello alone is insufficient");
        feed(&mut flow, &mut budget, &mut out, C, 3, &ccs(), 100);
        assert!(out.is_empty());
        feed(&mut flow, &mut budget, &mut out, S, 4, &ccs(), 100);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].version, Some(0x0303));
        assert_eq!(out[0].cipher, Some(0xc02f));
        assert!(out[0].established);
        assert!(!out[0].resumed);
    }

    #[test]
    fn session_id_echo_marks_resumption_but_all_zero_does_not() {
        for (sid, expect) in [(vec![7u8; 32], true), (vec![0u8; 32], false), (vec![], false)] {
            let mut flow = TlsFlow::new();
            let mut budget = Budget::new(64 * 1024);
            let mut out = Vec::new();
            let hello = Hello { sid: sid.clone(), ticket: false, psk: false, extra_ext: vec![] };
            feed(&mut flow, &mut budget, &mut out, C, 1, &hello.record(), 50);
            feed(&mut flow, &mut budget, &mut out, S, 2, &server_hello(0x0303, &sid, 0xc02f, None, false), 50);
            feed(&mut flow, &mut budget, &mut out, S, 3, &ccs(), 50);
            feed(&mut flow, &mut budget, &mut out, C, 4, &ccs(), 50);
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].resumed, expect, "sid {sid:?}");
        }
    }

    #[test]
    fn ticket_resumption_needs_client_ccs_without_key_exchange() {
        let hello = Hello { sid: vec![], ticket: true, psk: false, extra_ext: vec![] };
        let run = |with_cke: bool| {
            let mut flow = TlsFlow::new();
            let mut budget = Budget::new(64 * 1024);
            let mut out = Vec::new();
            feed(&mut flow, &mut budget, &mut out, C, 1, &hello.record(), 50);
            feed(&mut flow, &mut budget, &mut out, S, 2, &server_hello(0x0303, &[1; 8], 0xc02f, None, false), 50);
            if with_cke {
                feed(&mut flow, &mut budget, &mut out, C, 3, &record(22, 3, &handshake(16, &[0; 33])), 50);
            }
            feed(&mut flow, &mut budget, &mut out, C, 4, &ccs(), 50);
            feed(&mut flow, &mut budget, &mut out, S, 5, &ccs(), 50);
            out
        };
        assert!(run(false)[0].resumed);
        assert!(!run(true)[0].resumed);
    }

    #[test]
    fn psk_offer_alone_is_not_resumption_but_acceptance_is() {
        for (accepted, expect) in [(false, false), (true, true)] {
            let mut flow = TlsFlow::new();
            let mut budget = Budget::new(64 * 1024);
            let mut out = Vec::new();
            let hello = Hello { sid: vec![], ticket: false, psk: true, extra_ext: vec![] };
            feed(&mut flow, &mut budget, &mut out, C, 1, &hello.record(), 64);
            feed(&mut flow, &mut budget, &mut out, S, 2, &server_hello(0x0303, &[], 0x1301, Some(0x0304), accepted), 64);
            feed(&mut flow, &mut budget, &mut out, S, 3, &appdata(10), 64);
            feed(&mut flow, &mut budget, &mut out, C, 4, &ccs(), 64);
            assert_eq!(out[0].resumed, expect);
        }
    }

    #[test]
    fn partial_handshake_is_logged_once_at_removal() {
        let mut flow = TlsFlow::new();
        let mut budget = Budget::new(64 * 1024);
        let mut out = Vec::new();
        feed(&mut flow, &mut budget, &mut out, C, 5, &Hello::plain().record(), 40);
        feed(&mut flow, &mut budget, &mut out, S, 6, &server_hello(0x0303, &[], 0xc030, None, false), 40);
        assert!(out.is_empty());
        flow.finish(99, &mut budget, &mut out);
        flow.finish(100, &mut budget, &mut out);
        assert_eq!(out, vec![TlsDone { ts_ns: 5, version: Some(0x0303), cipher: Some(0xc030), resumed: false, established: false }]);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn no_hello_means_no_record_and_unknown_codes_pass_through() {
        let mut flow = TlsFlow::new();
        let mut budget = Budget::new(1024);
        let mut out = Vec::new();
        flow.finish(1, &mut budget, &mut out);
        assert!(out.is_empty());
        let mut flow = TlsFlow::new();
        feed(&mut flow, &mut budget, &mut out, S, 1, &server_hello(0x0303, &[], 0xbeef, Some(0x1234), false), 9);
        flow.finish(2, &mut budget, &mut out);
        assert_eq!(out[0].version, Some(0x1234));
        assert_eq!(out[0].cipher, Some(0xbeef));
    }

    #[test]
    fn hello_retry_request_does_not_set_the_negotiated_fields() {
        let mut body = 0x0303u16.to_be_bytes().to_vec();
        body.extend_from_slice(&HRR_RANDOM);
        body.push(0);
        body.extend_from_slice(&[0x13, 0x02, 0]);
        let sv = ext_for_test(43, &[3, 4]);
        body.extend_from_slice(&(sv.len() as u16).to_be_bytes());
        body.extend_from_slice(&sv);
        let wire = record(22, 3, &handshake(2, &body));
        let mut flow = TlsFlow::new();
        let mut budget = Budget::new(4096);
        let mut out = Vec::new();
        feed(&mut flow, &mut budget, &mut out, S, 1, &wire, 11);
        flow.finish(2, &mut budget, &mut out);
        assert_eq!(out[0].version, None);
        assert_eq!(out[0].cipher, None);
    }

    fn retry_request() -> Vec<u8> {
        let mut body = 0x0303u16.to_be_bytes().to_vec();
        body.extend_from_slice(&HRR_RANDOM);
        body.push(0);
        body.extend_from_slice(&[0x13, 0x02, 0]);
        let sv = ext_for_test(43, &[3, 4]);
        body.extend_from_slice(&(sv.len() as u16).to_be_bytes());
        body.extend_from_slice(&sv);
        record(22, 3, &handshake(2, &body))
    }

    /// The change-cipher-spec records of middlebox compatibility (RFC 8446 D.4) come before the
    /// second hello when the server asks for one. They are not the start of encryption: taken as
    /// that, the record said "established" of a handshake that was not, and the version and cipher
    /// the server then chose were never read.
    #[test]
    fn a_retried_handshake_still_shows_what_the_server_chose() {
        let mut flow = TlsFlow::new();
        let mut budget = Budget::new(64 * 1024);
        let mut out = Vec::new();
        let mut say = |dir, ts, bytes: &[u8]| {
            feed(&mut flow, &mut budget, &mut out, dir, ts, bytes, 7);
            out.clone()
        };
        say(C, 100, &Hello::plain().record());
        say(S, 110, &retry_request());
        say(S, 111, &ccs());
        assert!(say(C, 112, &ccs()).is_empty(), "nothing is encrypted yet");
        say(C, 113, &Hello::plain().record());
        say(S, 120, &server_hello(0x0303, &[], 0x1302, Some(0x0304), false));
        say(S, 121, &appdata(300));
        let out = say(C, 130, &appdata(60));
        let expected =
            TlsDone { ts_ns: 100, version: Some(0x0304), cipher: Some(0x1302), resumed: false, established: true };
        assert_eq!(out, [expected]);
    }

    /// A retry request comes in place of the server's first answer. One sent after that answer must
    /// not make the records that start encryption look like the early ones of a retry.
    #[test]
    fn a_retry_request_after_the_answer_changes_nothing() {
        for (cipher, selected) in [(0xc02f, None), (0x1301, Some(0x0304))] {
            let mut flow = TlsFlow::new();
            let mut budget = Budget::new(64 * 1024);
            let mut out = Vec::new();
            feed(&mut flow, &mut budget, &mut out, C, 100, &Hello::plain().record(), 7);
            feed(&mut flow, &mut budget, &mut out, S, 110, &server_hello(0x0303, &[], cipher, selected, false), 7);
            feed(&mut flow, &mut budget, &mut out, S, 111, &retry_request(), 7);
            feed(&mut flow, &mut budget, &mut out, S, 112, &ccs(), 7);
            feed(&mut flow, &mut budget, &mut out, C, 113, &ccs(), 7);
            let version = selected.or(Some(0x0303));
            let expected = TlsDone { ts_ns: 100, version, cipher: Some(cipher), resumed: false, established: true };
            assert_eq!(out, [expected]);
        }
    }

    /// The budget is shared by every connection, so what a hello claims to hold reserves nothing:
    /// a few bytes on each of many connections must not leave other handshakes unread.
    #[test]
    fn a_declared_length_does_not_use_up_the_shared_budget() {
        let mut budget = Budget::new(256 * 1024);
        let mut out = Vec::new();
        // A record header and the start of a hello of the largest size accepted.
        let start = [22, 3, 1, 0x20, 0x04, 1, 0, 0x20, 0x00, 3, 3];
        let mut half_open: Vec<TlsFlow> = (0..512).map(|_| TlsFlow::new()).collect();
        for flow in &mut half_open {
            feed(flow, &mut budget, &mut out, C, 1, &start, 64);
            assert_eq!(flow.take_stats().budget_denied, 0);
            assert!(flow.reserved() <= HELLO_PIECE);
        }
        let mut flow = TlsFlow::new();
        feed(&mut flow, &mut budget, &mut out, C, 2, &Hello::plain().record(), 1);
        assert_eq!(flow.take_stats(), TlsStats::default());
        assert!(flow.confirmed());
        for flow in &mut half_open {
            flow.finish(3, &mut budget, &mut out);
        }
        assert_eq!(budget.used(), 0);
        // One that does arrive whole is read at any size, and reserves no more than that size.
        let mut big = Hello::plain();
        big.extra_ext = vec![ext_for_test(21, &vec![0u8; 8_000])];
        let wire = big.record();
        let mut exact = Budget::new(MAX_HELLO_BYTES);
        let mut flow = TlsFlow::new();
        feed(&mut flow, &mut exact, &mut out, C, 1, &wire, 700);
        assert!(flow.confirmed());
        assert_eq!((flow.take_stats().budget_denied, exact.used()), (0, 0));
    }

    /// A direction that turns encrypted in the middle of a hello is read no further, so it must not
    /// keep the hello's room until the connection ends.
    #[test]
    fn a_hello_cut_short_by_encryption_frees_the_budget() {
        let mut flow = TlsFlow::new();
        let mut budget = Budget::new(64 * 1024);
        let mut out = Vec::new();
        feed(&mut flow, &mut budget, &mut out, C, 1, &record(22, 1, &[1, 0, 0x20, 0x00, 3, 3]), 64);
        assert!(budget.used() > 0);
        feed(&mut flow, &mut budget, &mut out, C, 2, &ccs(), 64);
        assert_eq!((budget.used(), flow.reserved()), (0, 0));
    }

    fn ext_for_test(typ: u16, data: &[u8]) -> Vec<u8> {
        let mut out = typ.to_be_bytes().to_vec();
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn violations_stop_the_direction_and_free_the_budget() {
        let mut flow = TlsFlow::new();
        let mut budget = Budget::new(64 * 1024);
        let mut out = Vec::new();
        // A hello that starts, then a gap mid-message.
        let wire = Hello::plain().record();
        feed(&mut flow, &mut budget, &mut out, C, 1, wire.get(..30).unwrap(), 30);
        assert!(budget.used() > 0, "capture reserved while the hello is incomplete");
        flow.on_gap(C, &mut budget);
        assert_eq!(budget.used(), 0);
        // Garbage record header.
        let mut flow = TlsFlow::new();
        feed(&mut flow, &mut budget, &mut out, S, 1, &[0x16, 0x09, 0x09, 0, 5, 1, 2, 3], 8);
        assert_eq!(flow.take_stats().violations, 1);
    }

    #[test]
    fn oversize_and_budget_denied_hellos_are_skipped_and_counted() {
        let mut big = Hello::plain();
        big.extra_ext = vec![ext_for_test(21, &vec![0u8; 9000])];
        let wire_hs = handshake(1, &big.body());
        let mut flow = TlsFlow::new();
        let mut budget = Budget::new(1 << 20);
        let mut out = Vec::new();
        for chunk in wire_hs.chunks(16_000) {
            feed(&mut flow, &mut budget, &mut out, C, 1, &record(22, 1, chunk), 4096);
        }
        assert_eq!(flow.take_stats().oversize_hello, 1);

        let mut flow = TlsFlow::new();
        let mut tiny = Budget::new(8);
        feed(&mut flow, &mut tiny, &mut out, C, 1, &Hello::plain().record(), 4096);
        assert_eq!(flow.take_stats().budget_denied, 1);
        assert_eq!(tiny.used(), 0);
    }

    #[test]
    fn client_lists_must_contain_whole_entries() {
        let body = |suites: &[u8], compression: &[u8]| {
            let mut body = vec![3, 3];
            body.extend_from_slice(&[0x11; 32]);
            body.push(0);
            body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
            body.extend_from_slice(suites);
            body.push(compression.len() as u8);
            body.extend_from_slice(compression);
            body
        };
        assert!(parse_client_hello(&body(&[0x13, 1], &[0])).is_some());
        assert!(parse_client_hello(&body(&[], &[0])).is_none());
        assert!(parse_client_hello(&body(&[0x13], &[0])).is_none());
        assert!(parse_client_hello(&body(&[0x13, 1], &[])).is_none());
    }

    #[test]
    fn extension_vector_ends_at_the_handshake_boundary() {
        let mut body = Hello::plain().body();
        assert!(parse_client_hello(&body).is_some());
        body.push(0);
        assert!(parse_client_hello(&body).is_none());
        body.truncate(body.len().saturating_sub(2));
        assert!(parse_client_hello(&body).is_none());

        // Both slices after the length are independently valid extension lists.
        // A partial inner entry must not be the only reason a mismatch is detected.
        let empty = [0, 0];
        let padding = [0, 4, 0, 21, 0, 0];
        assert_eq!(walk_extensions(&empty, 0, |_, _| {}), Some(()));
        assert_eq!(walk_extensions(&padding, 0, |_, _| {}), Some(()));
        for inconsistent in [[0, 4].as_slice(), &[0, 0, 0, 21, 0, 0]] {
            let mut visits = 0;
            assert_eq!(walk_extensions(inconsistent, 0, |_, _| visits += 1), None);
            assert_eq!(visits, 0);
        }
    }

    #[test]
    fn stopped_direction_stays_stopped_across_message_boundaries() {
        let mut short = Hello::plain().body();
        short.pop();
        let mut messages = handshake(HS_CLIENT_HELLO, &short);
        messages.extend_from_slice(&handshake(HS_CLIENT_HELLO, &Hello::plain().body()));
        let wire = record(REC_HANDSHAKE, 3, &messages);
        for step in [1, wire.len()] {
            let mut flow = TlsFlow::new();
            let mut budget = Budget::new(MAX_HELLO_BYTES);
            let mut out = Vec::new();
            feed(&mut flow, &mut budget, &mut out, C, 5, &wire, step);
            assert_eq!(flow.take_stats().violations, 1);
            assert!(!flow.confirmed());
            assert_eq!(budget.used(), 0);
            flow.finish(6, &mut budget, &mut out);
            assert!(out.is_empty());
        }
    }

    #[test]
    fn skipped_hellos_do_not_produce_an_established_record() {
        let mut flow = TlsFlow::new();
        let mut budget = Budget::new(1);
        let mut out = Vec::new();
        feed(&mut flow, &mut budget, &mut out, C, 1, &Hello::plain().record(), 3);
        feed(&mut flow, &mut budget, &mut out, S, 2, &server_hello(0x0303, &[], 0xc02f, None, false), 7);
        assert_eq!(flow.take_stats().budget_denied, 2);
        feed(&mut flow, &mut budget, &mut out, C, 3, &ccs(), 2);
        feed(&mut flow, &mut budget, &mut out, S, 4, &ccs(), 2);
        assert!(!flow.active());
        assert!(!flow.confirmed());
        flow.finish(5, &mut budget, &mut out);
        assert!(out.is_empty());
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn sni_sentinel_never_reaches_output_or_debug() {
        let (flow, _budget, out) = tls13_flow(3);
        let rendered = format!("{out:?} {flow:?}");
        assert!(!rendered.contains("sentinel"));
        assert!(!rendered.contains(SENTINEL_SNI));
        // The record type has no field that could hold it.
        let fields = format!("{:?}", out.first());
        assert!(fields.contains("TlsDone"));
    }

    #[test]
    fn review_unacknowledged_gap_counts_parser_loss_once() {
        let mut flow = TlsFlow::new();
        let mut budget = Budget::new(4096);
        let mut out = Vec::new();
        let wire = Hello::plain().record();
        flow.on_stream(0, 1, &wire[..30], &mut budget, &mut out);
        assert!(budget.used() > 0);
        flow.on_gap(0, &mut budget);
        flow.on_gap(0, &mut budget);
        assert_eq!(budget.used(), 0);
        assert_eq!(flow.take_stats().violations, 1);
    }

    #[test]
    fn detection_prefix() {
        let hello = Hello::plain().record();
        assert_eq!(looks_like_tls(&hello), Some(true));
        assert_eq!(looks_like_tls(hello.get(..3).unwrap()), None);
        assert_eq!(looks_like_tls(b"GET / HTTP/1.1"), Some(false));
        assert_eq!(looks_like_tls(&[0x16, 3, 9]), Some(false));
        assert_eq!(looks_like_tls(&[]), None);
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn opaque_name_and_partial_hello_respect_the_shared_budget(
            name_len in (MAX_HELLO_BYTES - 96)..=MAX_HELLO_BYTES, step in 7usize..513, missing in 1usize..256,
        ) {
            let mut name = SENTINEL_SNI.as_bytes().to_vec();
            name.resize(name_len, b'x');
            let hello = Hello { extra_ext: vec![sni_ext(&name)], ..Hello::plain() };
            let body = hello.body();
            let oversized = body.len() > MAX_HELLO_BYTES;
            let mut wire = record(REC_HANDSHAKE, 1, &handshake(HS_CLIENT_HELLO, &body));
            for trim in [0, missing] {
                wire.truncate(wire.len().saturating_sub(trim));
                let mut flow = TlsFlow::new();
                let mut budget = Budget::new(MAX_HELLO_BYTES + 1);
                prop_assert!(budget.try_reserve(1)); // another flow's reservation
                let mut out = Vec::new();
                for chunk in wire.chunks(step) {
                    flow.on_stream(C, 10, chunk, &mut budget, &mut out);
                    prop_assert_eq!(budget.used(), 1 + flow.reserved());
                    prop_assert!(flow.reserved() <= MAX_HELLO_BYTES);
                }
                let complete = !oversized && trim == 0;
                prop_assert_eq!(flow.confirmed(), complete);
                let stats = flow.take_stats();
                prop_assert_eq!(stats.oversize_hello, u64::from(oversized));
                prop_assert_eq!((stats.violations, stats.budget_denied), (0, 0));
                let diagnostic = format!("{flow:?}");
                prop_assert!(!diagnostic.contains(SENTINEL_SNI));
                flow.finish(11, &mut budget, &mut out);
                flow.finish(12, &mut budget, &mut out);
                prop_assert_eq!(out.len(), usize::from(complete));
                prop_assert_eq!((flow.reserved(), budget.used()), (0, 1));
            }
        }
    }

    proptest! {
        #[test]
        fn arbitrary_streams_never_panic_and_release_budget(
            a in proptest::collection::vec(any::<u8>(), 0..1500),
            b in proptest::collection::vec(any::<u8>(), 0..1500),
            step in 1usize..200,
        ) {
            let mut flow = TlsFlow::new();
            let mut budget = Budget::new(32 * 1024);
            let mut out = Vec::new();
            for chunk in a.chunks(step) { flow.on_stream(0, 1, chunk, &mut budget, &mut out); }
            for chunk in b.chunks(step) { flow.on_stream(1, 2, chunk, &mut budget, &mut out); }
            prop_assert!(budget.used() <= 32 * 1024);
            flow.finish(3, &mut budget, &mut out);
            prop_assert_eq!(budget.used(), 0);
            prop_assert!(out.len() <= 2);
        }

        #[test]
        fn mutated_valid_handshakes_never_panic(flips in proptest::collection::vec((0usize..400, any::<u8>()), 0..6), step in 1usize..90) {
            let mut wire = Hello::plain().record();
            wire.extend_from_slice(&ccs());
            for (i, v) in flips { if let Some(x) = wire.get_mut(i) { *x = v; } }
            let mut flow = TlsFlow::new();
            let mut budget = Budget::new(32 * 1024);
            let mut out = Vec::new();
            for chunk in wire.chunks(step) { flow.on_stream(0, 1, chunk, &mut budget, &mut out); }
            flow.finish(2, &mut budget, &mut out);
            prop_assert_eq!(budget.used(), 0);
        }
    }
}
