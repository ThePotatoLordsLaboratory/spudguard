//! Per-device hourly DNS summaries: the row format the profiles read, and the summariser core that
//! makes such rows from query observations where names are available.
//!
//! A row (`spudguard.dns_device_hour/v1`, one JSON object per line) holds, for one inside address
//! and one UTC hour: queries, unique registrable domains, NXDOMAIN answers, labels longer than
//! [`LONG_LABEL`] characters, high-entropy labels, TXT and NULL queries, queries to known
//! DNS-over-HTTPS endpoints, first-seen registrable domains (against a bounded thirty-day filter)
//! and at most [`MAX_FIRST_SEEN_TOP`] of those domains, registrable part only.
//!
//! **Kept:** counts, at most three first-seen registrable domains. **Never kept:** names below the
//! registrable domain, whole labels, answers. The registrable domain is found with a small
//! built-in list of two-label public suffixes (an approximation of the public suffix list; a name
//! under a suffix not listed keeps its last two labels).
#![forbid(unsafe_code)]

use serde::Deserialize;
use std::collections::HashSet;
use std::net::IpAddr;

/// The row schema.
pub const DNS_HOUR_SCHEMA: &str = "spudguard.dns_device_hour/v1";
/// Longest row line read, bytes.
pub const MAX_DNS_ROW_BYTES: usize = 4_096;
/// A label longer than this counts as long.
pub const LONG_LABEL: usize = 50;
/// Shortest label tested for entropy.
pub const ENTROPY_MIN_LEN: usize = 24;
/// Entropy (bits per character) at or above which a tested label is high-entropy.
pub const ENTROPY_BITS: f64 = 3.8;
/// First-seen domains a row may name.
pub const MAX_FIRST_SEEN_TOP: usize = 3;
/// Largest query count of one row.
pub const MAX_QUERIES_PER_HOUR: u64 = 10_000_000;
/// Longest registrable domain kept, bytes.
pub const MAX_DOMAIN_BYTES: usize = 100;
/// Distinct registrable domains counted exactly per device and hour (then "at least").
pub const MAX_UNIQUE_PER_HOUR: usize = 4_096;
/// Bits in one generation of the first-seen filter (two generations: 256 KiB).
pub const DOMAIN_BLOOM_BITS: usize = 1 << 20;
/// Days one generation of the first-seen filter covers (two generations: thirty days).
pub const DOMAIN_BLOOM_GENERATION_DAYS: i64 = 15;
/// Bytes of [`DomainBloom::to_bytes`]: seed, generation day, two generations of words.
pub const DOMAIN_BLOOM_STATE_BYTES: usize = 16 + 2 * DOMAIN_BLOOM_BITS / 8;

/// Well-known DNS-over-HTTPS endpoint names (exact name, or any name under it).
pub const DOH_ENDPOINTS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "dns.adguard-dns.com",
    "dns.adguard.com",
    "doh.mullvad.net",
    "dns.mullvad.net",
    "dns.controld.com",
    "doh.dns.sb",
    "ordns.he.net",
    "dns0.eu",
    "doh.libredns.gr",
    "dns.twnic.tw",
    "doh.applied-privacy.net",
];

/// Two-label public suffixes (the common country second levels).
const TWO_LABEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk", "sch.uk", "com.au", "net.au", "org.au",
    "edu.au", "gov.au", "co.nz", "org.nz", "net.nz", "govt.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "co.kr",
    "or.kr", "com.br", "net.br", "org.br", "gov.br", "com.cn", "net.cn", "org.cn", "gov.cn", "com.mx", "org.mx",
    "gob.mx", "co.in", "net.in", "org.in", "gov.in", "ac.in", "com.tr", "org.tr", "gov.tr", "com.tw", "org.tw",
    "co.za", "org.za", "gov.za", "com.sg", "edu.sg", "gov.sg", "com.hk", "org.hk", "com.ar", "com.co", "com.pe",
    "com.ve", "com.ua", "com.pl", "com.my", "com.ph", "com.vn", "com.sa", "com.eg", "com.ng", "co.il", "org.il",
    "co.id", "or.id", "co.th", "in.th", "ac.th", "com.pk", "com.bd", "co.ke", "com.np",
];

fn label_ok(l: &str) -> bool {
    !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Lower-case `name`, drop one trailing dot, and check it is a DNS name of letters, digits, `-`
/// and `_` (at most 253 bytes, labels 1–63). `None` otherwise.
pub fn normalise_name(name: &str) -> Option<String> {
    let n = name.strip_suffix('.').unwrap_or(name);
    if n.is_empty() || n.len() > 253 || !n.is_ascii() {
        return None;
    }
    let lower = n.to_ascii_lowercase();
    lower.split('.').all(label_ok).then_some(lower)
}

/// The registrable domain of `name` (its last two labels, or three under a listed two-label
/// suffix), at most [`MAX_DOMAIN_BYTES`]; `None` for a bad name, a single label, a bare suffix,
/// or a registrable label with `_`.
pub fn registrable_domain(name: &str) -> Option<String> {
    let n = normalise_name(name)?;
    let labels: Vec<&str> = n.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let last2 = labels.get(labels.len() - 2..)?.join(".");
    let take = if TWO_LABEL_SUFFIXES.contains(&last2.as_str()) { 3 } else { 2 };
    if labels.len() < take {
        return None;
    }
    let parts = labels.get(labels.len() - take..)?;
    if parts.first().is_some_and(|l| l.contains('_')) {
        return None;
    }
    let d = parts.join(".");
    (d.len() <= MAX_DOMAIN_BYTES).then_some(d)
}

/// Shannon entropy of `s`, bits per byte.
pub fn entropy_bits(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        if let Some(c) = counts.get_mut(usize::from(b)) {
            *c += 1;
        }
    }
    let n = s.len() as f64;
    if n == 0.0 {
        return 0.0;
    }
    counts.iter().filter(|c| **c > 0).map(|c| f64::from(*c) / n).map(|p| -p * p.log2()).sum()
}

/// Whether `name` is, or is under, a well-known DNS-over-HTTPS endpoint.
pub fn is_doh_endpoint(name: &str) -> bool {
    let Some(n) = normalise_name(name) else { return false };
    DOH_ENDPOINTS.iter().any(|e| n == *e || n.strip_suffix(e).is_some_and(|rest| rest.ends_with('.')))
}

/// One device's hour of DNS, as read from a row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsHour {
    /// Inside address.
    pub device: IpAddr,
    /// UTC hour start.
    pub hour_start_unix: u64,
    /// Queries.
    pub queries: u64,
    /// Unique registrable domains.
    pub unique_registrable: u64,
    /// NXDOMAIN answers.
    pub nxdomain: u64,
    /// Labels longer than [`LONG_LABEL`].
    pub long_labels: u64,
    /// High-entropy labels.
    pub high_entropy_labels: u64,
    /// TXT and NULL queries.
    pub txt_null: u64,
    /// Queries to known DNS-over-HTTPS endpoints.
    pub doh_queries: u64,
    /// Registrable domains first seen in thirty days.
    pub first_seen_domains: u64,
    /// At most [`MAX_FIRST_SEEN_TOP`] of them, registrable part only.
    pub first_seen_top: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema: String,
    device: String,
    hour_start_unix: u64,
    queries: u64,
    unique_registrable: u64,
    nxdomain: u64,
    long_labels: u64,
    high_entropy_labels: u64,
    txt_null: u64,
    doh_queries: u64,
    first_seen_domains: u64,
    #[serde(default)]
    first_seen_top: Vec<String>,
}

/// Read one row strictly: the exact keys, a canonical address, an hour start on the hour, every
/// count no larger than the queries (and the queries at most [`MAX_QUERIES_PER_HOUR`]), and
/// first-seen domains that are already registrable domains in canonical form.
pub fn parse_dns_hour(raw: &[u8]) -> Result<DnsHour, &'static str> {
    if raw.len() > MAX_DNS_ROW_BYTES {
        return Err("dns_row_too_long");
    }
    let w: Wire = spud_proto::from_slice(raw, &spud_proto::strict::Limits::with_max_bytes(MAX_DNS_ROW_BYTES))
        .map_err(|_| "dns_row_invalid")?;
    if w.schema != DNS_HOUR_SCHEMA {
        return Err("dns_row_schema");
    }
    let device: IpAddr = w.device.parse().map_err(|_| "dns_row_device")?;
    if device.to_string() != w.device {
        return Err("dns_row_device");
    }
    if !w.hour_start_unix.is_multiple_of(3_600) {
        return Err("dns_row_hour");
    }
    if w.queries > MAX_QUERIES_PER_HOUR {
        return Err("dns_row_counts");
    }
    let parts = [w.unique_registrable, w.nxdomain, w.long_labels, w.high_entropy_labels, w.txt_null, w.doh_queries, w.first_seen_domains];
    if parts.iter().any(|n| *n > w.queries) {
        return Err("dns_row_counts");
    }
    if w.first_seen_top.len() > MAX_FIRST_SEEN_TOP
        || w.first_seen_top.iter().any(|d| registrable_domain(d).as_deref() != Some(d.as_str()))
        || u64::try_from(w.first_seen_top.len()).unwrap_or(u64::MAX) > w.first_seen_domains
    {
        return Err("dns_row_first_seen");
    }
    Ok(DnsHour {
        device,
        hour_start_unix: w.hour_start_unix,
        queries: w.queries,
        unique_registrable: w.unique_registrable,
        nxdomain: w.nxdomain,
        long_labels: w.long_labels,
        high_entropy_labels: w.high_entropy_labels,
        txt_null: w.txt_null,
        doh_queries: w.doh_queries,
        first_seen_domains: w.first_seen_domains,
        first_seen_top: w.first_seen_top,
    })
}

fn fnv1a(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ seed;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The thirty-day first-seen filter for registrable domains: two generations of
/// [`DOMAIN_BLOOM_BITS`] bits (256 KiB together), each covering [`DOMAIN_BLOOM_GENERATION_DAYS`].
/// A false "seen" is possible (a new domain may go unreported); a false "new" is not, within the
/// window.
#[derive(Clone, Debug)]
pub struct DomainBloom {
    seed: u64,
    current: Vec<u64>,
    previous: Vec<u64>,
    generation_day: i64,
}

impl DomainBloom {
    /// An empty filter whose current generation starts on `day`.
    pub fn new(seed: u64, day: i64) -> Self {
        let words = DOMAIN_BLOOM_BITS / 64;
        DomainBloom { seed, current: vec![0; words], previous: vec![0; words], generation_day: day }
    }

    fn rotate_if_due(&mut self, day: i64) {
        if day.saturating_sub(self.generation_day) >= DOMAIN_BLOOM_GENERATION_DAYS {
            self.previous = std::mem::replace(&mut self.current, vec![0; DOMAIN_BLOOM_BITS / 64]);
            if day.saturating_sub(self.generation_day) >= 2 * DOMAIN_BLOOM_GENERATION_DAYS {
                self.previous.iter_mut().for_each(|w| *w = 0);
            }
            self.generation_day = day;
        }
    }

    fn bits(&self, domain: &str) -> [usize; 4] {
        let h1 = fnv1a(self.seed, domain.as_bytes());
        let h2 = mix(h1) | 1;
        let m = DOMAIN_BLOOM_BITS as u64;
        [0u64, 1, 2, 3].map(|i| (h1.wrapping_add(i.wrapping_mul(h2)) % m) as usize)
    }

    fn has(words: &[u64], bit: usize) -> bool {
        words.get(bit / 64).is_some_and(|w| w & (1 << (bit % 64)) != 0)
    }

    /// The filter as bytes (for a producer's private state file): the seed and the current
    /// generation's first day (little-endian), then both generations' words. Exactly
    /// [`DOMAIN_BLOOM_STATE_BYTES`] long.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DOMAIN_BLOOM_STATE_BYTES);
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&self.generation_day.to_le_bytes());
        for w in self.current.iter().chain(self.previous.iter()) {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// The filter from [`Self::to_bytes`]; `None` unless `raw` is exactly
    /// [`DOMAIN_BLOOM_STATE_BYTES`] long.
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() != DOMAIN_BLOOM_STATE_BYTES {
            return None;
        }
        let word = |i: usize| -> Option<u64> { raw.get(i * 8..i * 8 + 8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes) };
        let seed = word(0)?;
        let generation_day = i64::from_le_bytes(word(1)?.to_le_bytes());
        let words = DOMAIN_BLOOM_BITS / 64;
        let current = (2..2 + words).map(word).collect::<Option<Vec<u64>>>()?;
        let previous = (2 + words..2 + 2 * words).map(word).collect::<Option<Vec<u64>>>()?;
        Some(DomainBloom { seed, current, previous, generation_day })
    }

    /// Whether `domain` is new in the window (on `day`); it is then remembered.
    pub fn first_seen(&mut self, domain: &str, day: i64) -> bool {
        self.rotate_if_due(day);
        let bits = self.bits(domain);
        let seen = bits.iter().all(|b| Self::has(&self.current, *b)) || bits.iter().all(|b| Self::has(&self.previous, *b));
        for b in bits {
            if let Some(w) = self.current.get_mut(b / 64) {
                *w |= 1 << (b % 64);
            }
        }
        !seen
    }
}

/// DNS query type numbers used here.
pub const QTYPE_NULL: u16 = 10;
/// TXT.
pub const QTYPE_TXT: u16 = 16;
/// NXDOMAIN response code.
pub const RCODE_NXDOMAIN: u8 = 3;

/// Builds one device's row for one hour from query observations (the name is used and dropped).
#[derive(Clone, Debug)]
pub struct DnsHourBuilder {
    row: DnsHour,
    unique: HashSet<String>,
    unique_cap: usize,
}

impl DnsHourBuilder {
    /// A builder for `device` and the UTC hour holding `hour_start_unix`.
    pub fn new(device: IpAddr, hour_start_unix: u64) -> Self {
        Self::with_unique_cap(device, hour_start_unix, MAX_UNIQUE_PER_HOUR)
    }

    /// [`Self::new`] holding at most `cap` distinct registrable domains (1 to
    /// [`MAX_UNIQUE_PER_HOUR`]) for the exact unique count; past it the count is approximate as
    /// with the default cap. The rules that score rows never read the unique count, and the
    /// first-seen filter never reports a domain twice, so a smaller cap bounds memory only.
    pub fn with_unique_cap(device: IpAddr, hour_start_unix: u64, cap: usize) -> Self {
        DnsHourBuilder {
            unique_cap: cap.clamp(1, MAX_UNIQUE_PER_HOUR),
            row: DnsHour {
                device,
                hour_start_unix: hour_start_unix - hour_start_unix % 3_600,
                queries: 0,
                unique_registrable: 0,
                nxdomain: 0,
                long_labels: 0,
                high_entropy_labels: 0,
                txt_null: 0,
                doh_queries: 0,
                first_seen_domains: 0,
                first_seen_top: Vec::new(),
            },
            unique: HashSet::new(),
        }
    }

    /// Distinct registrable domains held now (at most the cap).
    pub fn held_domains(&self) -> usize {
        self.unique.len()
    }

    /// The UTC hour start.
    pub fn hour_start_unix(&self) -> u64 {
        self.row.hour_start_unix
    }

    /// One query: its name, type and response code; `filter` is the site's first-seen filter.
    pub fn observe(&mut self, qname: &str, qtype: u16, rcode: u8, filter: &mut DomainBloom) {
        let r = &mut self.row;
        if r.queries >= MAX_QUERIES_PER_HOUR {
            return;
        }
        r.queries += 1;
        if rcode == RCODE_NXDOMAIN {
            r.nxdomain += 1;
        }
        if qtype == QTYPE_TXT || qtype == QTYPE_NULL {
            r.txt_null += 1;
        }
        let Some(name) = normalise_name(qname) else { return };
        if is_doh_endpoint(&name) {
            r.doh_queries += 1;
        }
        let registrable = registrable_domain(&name);
        let below = registrable.as_deref().and_then(|d| name.strip_suffix(d)).unwrap_or(&name);
        let longest = below.split('.').max_by_key(|l| l.len()).unwrap_or("");
        if below.split('.').any(|l| l.len() > LONG_LABEL) {
            r.long_labels += 1;
        }
        if longest.len() >= ENTROPY_MIN_LEN && entropy_bits(longest) >= ENTROPY_BITS {
            r.high_entropy_labels += 1;
        }
        let Some(d) = registrable else { return };
        if !self.unique.contains(&d) {
            if self.unique.len() < self.unique_cap {
                self.unique.insert(d.clone());
            }
            r.unique_registrable = r.unique_registrable.saturating_add(1);
        }
        // Every answered query is offered, not only the domain's first one of the hour: that one may
        // have been NXDOMAIN (another name below the same domain). The filter reports a domain once.
        // Days for the filter are UTC days of the hour.
        let day = i64::try_from(r.hour_start_unix / 86_400).unwrap_or(i64::MAX);
        if rcode != RCODE_NXDOMAIN && filter.first_seen(&d, day) {
            r.first_seen_domains += 1;
            if r.first_seen_top.len() < MAX_FIRST_SEEN_TOP {
                r.first_seen_top.push(d);
            }
        }
    }

    /// The row.
    pub fn finish(self) -> DnsHour {
        self.row
    }
}

/// The row as one JSON line (without the newline).
pub fn encode_dns_hour(h: &DnsHour) -> Vec<u8> {
    let v = serde_json::json!({
        "schema": DNS_HOUR_SCHEMA,
        "device": h.device.to_string(),
        "hour_start_unix": h.hour_start_unix,
        "queries": h.queries,
        "unique_registrable": h.unique_registrable,
        "nxdomain": h.nxdomain,
        "long_labels": h.long_labels,
        "high_entropy_labels": h.high_entropy_labels,
        "txt_null": h.txt_null,
        "doh_queries": h.doh_queries,
        "first_seen_domains": h.first_seen_domains,
        "first_seen_top": h.first_seen_top,
    });
    serde_json::to_vec(&v).unwrap_or_default()
}
