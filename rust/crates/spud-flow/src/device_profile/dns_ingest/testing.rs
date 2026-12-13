//! Synthetic DNS query logs for tests: deterministic, documentation addresses and reserved
//! example names only. Not for production use.
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::device_profile::dns;

/// Ordinary names a home device asks for (reserved example names).
pub const NORMAL_NAMES: &[&str] = &[
    "www.example.com",
    "api.example.com",
    "static.example.com",
    "cdn.example.net",
    "img.example.net",
    "video.example.net",
    "mail.example.org",
    "time.example.org",
    "updates.example.org",
    "www.example.co.uk",
    "news.example.co.uk",
    "a1.media.example.com",
    "push.example.net",
    "status.example.org",
];

/// A small deterministic generator (splitmix64).
#[derive(Clone, Debug)]
pub struct Rng(pub u64);

impl Rng {
    /// The next value.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value below `n`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }

    /// `len` characters from `alphabet`.
    pub fn word(&mut self, alphabet: &[u8], len: usize) -> String {
        (0..len).map(|_| char::from(alphabet[self.below(alphabet.len() as u64) as usize])).collect()
    }
}

fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + u64::from(m <= 2), m, d)
}

/// `YYYY-MM-DD HH:MM:SS.fffffff` (the query-log table's form) or ISO with `Z` (the API's).
pub fn time_text(t: u64, iso: bool) -> String {
    let (y, m, d) = civil(t / 86_400);
    let s = t % 86_400;
    let sep = if iso { 'T' } else { ' ' };
    let tail = if iso { "Z" } else { "" };
    format!("{y:04}-{m:02}-{d:02}{sep}{:02}:{:02}:{:02}.1234567{tail}", s / 3_600, s % 3_600 / 60, s % 60)
}

/// One record as the query-log table writes it (`sqlite3 -json` line, without the comma).
pub fn table_line(t: u64, client: &str, qname: Option<&str>, qtype: u16, rcode: u8) -> String {
    serde_json::json!({
        "dlid": t,
        "timestamp": time_text(t, false),
        "client_ip": client,
        "protocol": 0,
        "response_type": 1,
        "response_rtt": 1.5,
        "rcode": rcode,
        "qname": qname,
        "qtype": qtype,
        "qclass": 1,
        "answer": "192.0.2.200",
    })
    .to_string()
}

/// One record as the query-log API gives it (names for the type and code).
pub fn api_line(t: u64, client: &str, qname: &str, qtype: &str, rcode: &str) -> String {
    serde_json::json!({
        "rowNumber": 1,
        "timestamp": time_text(t, true),
        "clientIpAddress": client,
        "protocol": "Udp",
        "responseType": "Recursive",
        "responseRtt": 2.25,
        "rcode": rcode,
        "qname": qname,
        "qtype": qtype,
        "qclass": "IN",
        "answer": "192.0.2.201",
    })
    .to_string()
}

/// A query log being written: records kept with their times, sorted on output.
#[derive(Clone, Debug, Default)]
pub struct Log {
    records: Vec<(u64, String)>,
}

impl Log {
    /// One record.
    pub fn push(&mut self, t: u64, client: &str, qname: Option<&str>, qtype: u16, rcode: u8) {
        self.records.push((t, table_line(t, client, qname, qtype, rcode)));
    }

    /// `n` ordinary queries spread over the hour (one in forty NXDOMAIN, A/AAAA/HTTPS).
    pub fn normal_hour(&mut self, rng: &mut Rng, client: &str, hour: u64, n: u64) {
        for i in 0..n {
            let t = hour + i * 3_600 / n.max(1);
            let name = NORMAL_NAMES[rng.below(NORMAL_NAMES.len() as u64) as usize];
            let qtype = [1u16, 28, 65][rng.below(3) as usize];
            if rng.below(40) == 0 {
                self.push(t, client, Some("printer.home.arpa"), 1, dns::RCODE_NXDOMAIN);
            } else {
                self.push(t, client, Some(name), qtype, 0);
            }
        }
    }

    /// `n` queries for generated names, `nx` of them answered NXDOMAIN.
    pub fn dga_hour(&mut self, rng: &mut Rng, client: &str, hour: u64, n: u64, nx: u64) {
        for i in 0..n {
            let t = hour + i * 3_600 / n.max(1);
            let len = 10 + rng.below(7) as usize;
            let name = format!("{}.test", rng.word(b"abcdefghijklmnopqrstuvwxyz", len));
            self.push(t, client, Some(&name), 1, if i < nx { dns::RCODE_NXDOMAIN } else { 0 });
        }
    }

    /// `n` TXT queries carrying base32 data under one zone.
    pub fn tunnel_hour(&mut self, rng: &mut Rng, client: &str, hour: u64, n: u64) {
        const B32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
        for i in 0..n {
            let t = hour + i * 3_600 / n.max(1);
            let name = format!("{}.{}.t.tunnel.example", rng.word(B32, 56), rng.word(B32, 30));
            self.push(t, client, Some(&name), dns::QTYPE_TXT, 0);
        }
    }

    /// `n` queries for a public DNS-over-HTTPS endpoint.
    pub fn doh(&mut self, client: &str, hour: u64, n: u64) {
        for i in 0..n {
            self.push(hour + 600 + i, client, Some("dns.google"), 1, 0);
        }
    }

    /// The lines, in time order (a stable sort keeps each hour's order).
    pub fn bytes(&self) -> Vec<u8> {
        let mut r = self.records.clone();
        r.sort_by_key(|(t, _)| *t);
        let mut out = Vec::new();
        for (_, line) in r {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        out
    }

    /// Records written so far.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether nothing was written.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}
