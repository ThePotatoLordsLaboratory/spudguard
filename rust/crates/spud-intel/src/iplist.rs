//! Strict bounded parser and matcher index for offline IP/CIDR list snapshots.
//!
//! Line format (UTF-8, `\n` terminated, at most 256 bytes per line):
//!
//! ```text
//! # comment                      (also ';' comment lines; blank lines ignored)
//! 192.0.2.0/24 ...             NET
//! 198.51.100.7 ; REF-123        NET ; entry reference
//! 2001:4860::/32 ; r1 ; 2027-01-01 ; shared_hosting
//!                               NET ; REF ; EXPIRY (RFC 3339 or date) ; FLAGS (comma list)
//! ```
//!
//! Anything malformed rejects the **whole** snapshot (`bad_entry`, `bad_address`, ...):
//! a partial feed is never half-trusted. A final line without a newline means the
//! file was truncated and is refused. Networks with host bits set, and networks that
//! overlap private/special-use/loopback/multicast space (or any IPv6 outside
//! `2000::/3`, and the reserved blocks inside it: 6to4, Teredo, benchmarking, ORCHID and the
//! documentation blocks), are refused: an attacker-controlled feed must not be able to make
//! the home network look hostile. So are networks broader than [`MIN_PREFIX_V4`] /
//! [`MIN_PREFIX_V6`] (`prefix_too_broad`): one such entry would make a large part of the
//! internet look listed (review F10).

use crate::error::{IntelError, Result, codes};
use crate::limits::*;
use crate::text::{is_token, parse_timestamp};
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::OnceLock;

/// The broadest IPv4 network a list may carry (a /8 is 1/256 of the address space).
pub const MIN_PREFIX_V4: u8 = 8;
/// The broadest IPv6 network a list may carry.
pub const MIN_PREFIX_V6: u8 = 16;

/// One listed network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpEntry {
    /// The listed network (host bits clear).
    pub net: IpNet,
    /// Feed entry reference, or the network text when the line carried none.
    pub entry_id: String,
    /// Per-entry expiry (unix seconds); the entry stops matching at this time.
    pub expires_at: Option<i64>,
    /// The line flagged a shared-hosting address: matches are less specific.
    pub shared_hosting: bool,
}

type Buckets = Vec<(u8, HashMap<u128, usize>)>;

/// Indexed IP/CIDR snapshot.
#[derive(Clone, Debug)]
pub struct IpIndex {
    entries: Vec<IpEntry>,
    v4: Buckets,
    v6: Buckets,
    /// Entry lines in the body (duplicates included).
    pub records: u64,
    /// Duplicate networks dropped (the listing that lasts longest is kept, the first of equals).
    pub duplicates: u64,
}

fn special_use_v4() -> &'static [IpNet] {
    static NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
    NETS.get_or_init(|| {
        [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.88.99.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ]
        .iter()
        .filter_map(|s| IpNet::from_str(s).ok())
        .collect()
    })
}

fn v6_global() -> Option<IpNet> {
    IpNet::from_str("2000::/3").ok()
}

/// Blocks inside `2000::/3` that are not ordinary global unicast: Teredo (embeds an IPv4 client
/// address), benchmarking, ORCHID and ORCHIDv2, documentation (both blocks) and 6to4 (embeds any
/// IPv4 address, private ones included).
fn v6_reserved() -> &'static [IpNet] {
    static NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
    NETS.get_or_init(|| {
        ["2001::/32", "2001:2::/48", "2001:10::/28", "2001:20::/28", "2001:db8::/32", "2002::/16", "3fff::/20"]
            .iter()
            .filter_map(|s| IpNet::from_str(s).ok())
            .collect()
    })
}

fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    a.contains(b) || b.contains(a)
}

/// True when the network lies wholly in globally routable unicast space.
fn is_global_net(net: &IpNet) -> bool {
    match net {
        IpNet::V4(_) => !special_use_v4().iter().any(|s| overlaps(net, s)),
        IpNet::V6(_) => {
            let in_global = v6_global().is_some_and(|g| g.contains(net));
            in_global && !v6_reserved().iter().any(|r| overlaps(net, r))
        }
    }
}

fn mask(len: u8, width: u8) -> u128 {
    if len == 0 || width == 0 || len > width {
        return 0;
    }
    let all = u128::MAX.checked_shr(u32::from(128 - width)).unwrap_or(0);
    let shift = u32::from(width - len);
    all & u128::MAX.checked_shl(shift).unwrap_or(0)
}

fn key_of(addr: IpAddr) -> (u128, u8) {
    match addr {
        IpAddr::V4(a) => (u128::from(u32::from(a)), 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}

impl IpIndex {
    /// Parse a snapshot body.
    pub fn parse(data: &[u8], max_records: u64) -> Result<Self> {
        if data.len() as u64 > MAX_BODY_BYTES {
            return Err(IntelError::rejected(codes::BODY_TOO_LARGE));
        }
        let max_records = max_records.min(MAX_RECORDS);
        let text = std::str::from_utf8(data).map_err(|_| IntelError::rejected(codes::NOT_UTF8))?;
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(IntelError::rejected(codes::TRUNCATED_FEED));
        }
        let mut entries: Vec<IpEntry> = Vec::new();
        let mut seen: HashMap<IpNet, usize> = HashMap::new();
        let mut records = 0u64;
        let mut duplicates = 0u64;
        for raw in text.split('\n') {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if line.len() > MAX_LINE_BYTES {
                return Err(IntelError::rejected(codes::LINE_TOO_LONG));
            }
            // Only LF or CRLF may end a record. Do this before trimming or ignoring comments:
            // a bare CR, C1 control or Unicode line separator must not hide another entry.
            if line.chars().any(|c| (c.is_control() && c != '\t') || matches!(c, '\u{2028}' | '\u{2029}')) {
                return Err(IntelError::rejected(codes::CONTROL_CHARACTER));
            }
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            records += 1;
            if records > max_records {
                return Err(IntelError::rejected(codes::TOO_MANY_RECORDS));
            }
            let entry = parse_line(trimmed)?;
            match seen.get(&entry.net).and_then(|i| entries.get_mut(*i)) {
                None => {
                    seen.insert(entry.net, entries.len());
                    entries.push(entry);
                }
                Some(kept) => {
                    duplicates += 1;
                    // An expired listing must not hide a live one of the same network.
                    let until = |e: &IpEntry| e.expires_at.unwrap_or(i64::MAX);
                    if until(&entry) > until(kept) {
                        *kept = entry;
                    }
                }
            }
        }
        let mut v4: HashMap<u8, HashMap<u128, usize>> = HashMap::new();
        let mut v6: HashMap<u8, HashMap<u128, usize>> = HashMap::new();
        for (idx, e) in entries.iter().enumerate() {
            let (bits, _) = key_of(e.net.network());
            let target = if e.net.network().is_ipv4() { &mut v4 } else { &mut v6 };
            target.entry(e.net.prefix_len()).or_default().insert(bits, idx);
        }
        let sorted = |m: HashMap<u8, HashMap<u128, usize>>| {
            let mut v: Buckets = m.into_iter().collect();
            v.sort_by_key(|a| std::cmp::Reverse(a.0));
            v
        };
        Ok(IpIndex { entries, v4: sorted(v4), v6: sorted(v6), records, duplicates })
    }

    /// Unique networks held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no network is held.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// All entries in file order.
    pub fn entries(&self) -> &[IpEntry] {
        &self.entries
    }

    /// Entries that contain `ip`, most specific first. IPv4-mapped IPv6 addresses
    /// are looked up as IPv4. Entry expiry is **not** applied here.
    pub fn lookup(&self, ip: IpAddr) -> Vec<&IpEntry> {
        let ip = ip.to_canonical();
        let (bits, width) = key_of(ip);
        let buckets = if ip.is_ipv4() { &self.v4 } else { &self.v6 };
        let mut out = Vec::new();
        for (len, table) in buckets {
            if let Some(idx) = table.get(&(bits & mask(*len, width)))
                && let Some(e) = self.entries.get(*idx)
            {
                out.push(e);
            }
        }
        out
    }

    /// Approximate resident size, for the central state budget.
    pub fn approx_bytes(&self) -> usize {
        let per_entry = std::mem::size_of::<IpEntry>() + 48;
        let ids: usize = self.entries.iter().map(|e| e.entry_id.len()).sum();
        self.entries.len() * per_entry + ids + 64
    }
}

fn parse_line(line: &str) -> Result<IpEntry> {
    let fields: Vec<&str> = line.splitn(5, ';').map(str::trim).collect();
    if fields.len() > 4 {
        return Err(IntelError::rejected(codes::BAD_ENTRY));
    }
    let net_text = fields.first().copied().unwrap_or("");
    let net = parse_net(net_text)?;
    if !is_global_net(&net) {
        return Err(IntelError::rejected(codes::SPECIAL_USE_ADDRESS));
    }
    let min = if net.network().is_ipv4() { MIN_PREFIX_V4 } else { MIN_PREFIX_V6 };
    if net.prefix_len() < min {
        return Err(IntelError::rejected(codes::PREFIX_TOO_BROAD));
    }
    let entry_id = match fields.get(1).copied() {
        Some(r) if !r.is_empty() => {
            if !is_token(r, MAX_TOKEN_BYTES) {
                return Err(IntelError::rejected(codes::BAD_ENTRY));
            }
            r.to_owned()
        }
        _ => net.to_string(),
    };
    let expires_at = match fields.get(2).copied() {
        Some(e) if !e.is_empty() => Some(parse_timestamp(e).ok_or(IntelError::rejected(codes::BAD_EXPIRY))?),
        _ => None,
    };
    // One flag is defined. A list with duplicates, empty items or unknown flags is malformed.
    let shared_hosting = match fields.get(3).copied() {
        None | Some("") => false,
        Some("shared_hosting") => true,
        _ => return Err(IntelError::rejected(codes::BAD_FLAGS)),
    };
    Ok(IpEntry { net, entry_id, expires_at, shared_hosting })
}

fn parse_net(text: &str) -> Result<IpNet> {
    if text.is_empty() || text.len() > 64 {
        return Err(IntelError::rejected(codes::BAD_ADDRESS));
    }
    let net = if text.contains('/') {
        IpNet::from_str(text).map_err(|_| IntelError::rejected(codes::BAD_ADDRESS))?
    } else {
        let ip = IpAddr::from_str(text).map_err(|_| IntelError::rejected(codes::BAD_ADDRESS))?;
        IpNet::from(ip)
    };
    if net.trunc() != net {
        return Err(IntelError::rejected(codes::HOST_BITS_SET));
    }
    Ok(net)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn parse(s: &str) -> Result<IpIndex> {
        IpIndex::parse(s.as_bytes(), 1_000)
    }

    #[test]
    fn test_cidr_boundaries_v4() {
        let idx = parse("203.0.114.0/24 ; r1\n").unwrap();
        // 203.0.114.0/24 is global (203.0.113.0/24 is the documentation range).
        assert_eq!(idx.lookup(ip("203.0.114.0")).len(), 1);
        assert_eq!(idx.lookup(ip("203.0.114.255")).len(), 1);
        assert!(idx.lookup(ip("203.0.113.255")).is_empty());
        assert!(idx.lookup(ip("203.0.115.0")).is_empty());
    }

    #[test]
    fn test_host_entries_and_ipv6_boundaries() {
        let idx = parse("8.8.4.4\n2606:4700::/32 ; v6\n2606:4700:1::1\n").unwrap();
        assert_eq!(idx.lookup(ip("8.8.4.4")).len(), 1);
        assert!(idx.lookup(ip("8.8.4.5")).is_empty());
        assert_eq!(idx.lookup(ip("2606:4700:ffff:ffff:ffff:ffff:ffff:ffff")).len(), 1);
        assert!(idx.lookup(ip("2606:4701::")).is_empty());
        // Most specific first.
        let hits = idx.lookup(ip("2606:4700:1::1"));
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].net.prefix_len(), 128);
        assert_eq!(hits[1].entry_id, "v6");
    }

    #[test]
    fn test_ipv4_mapped_query_matches_ipv4_entry() {
        let idx = parse("8.8.4.4\n").unwrap();
        assert_eq!(idx.lookup(ip("::ffff:8.8.4.4")).len(), 1);
    }

    #[test]
    fn test_nested_networks_all_returned() {
        let idx = parse("8.0.0.0/8\n8.8.0.0/16\n8.8.4.0/24\n8.8.4.4\n").unwrap();
        let lens: Vec<u8> = idx.lookup(ip("8.8.4.4")).iter().map(|e| e.net.prefix_len()).collect();
        assert_eq!(lens, vec![32, 24, 16, 8]);
    }

    #[test]
    fn test_fields_comments_and_crlf() {
        let body = "# header\r\n; another\r\n\r\n8.8.4.0/24 ; ref-1 ; 2027-01-01 ; shared_hosting\r\n9.9.9.9\r\n";
        let idx = parse(body).unwrap();
        assert_eq!(idx.records, 2);
        let e = &idx.entries()[0];
        assert_eq!(e.entry_id, "ref-1");
        assert_eq!(e.expires_at, Some(1_798_761_600));
        assert!(e.shared_hosting);
        assert_eq!(idx.entries()[1].entry_id, "9.9.9.9/32");
    }

    #[test]
    fn test_duplicates_counted_first_kept() {
        let idx = parse("8.8.4.0/24 ; a\n8.8.4.0/24 ; b\n").unwrap();
        assert_eq!((idx.len(), idx.records, idx.duplicates), (1, 2, 1));
        assert_eq!(idx.entries()[0].entry_id, "a");
    }

    /// Wave 15I: a network listed twice lost its live listing when an expired one came first, so it
    /// never matched again. The listing that lasts longest is kept, wherever it stands.
    #[test]
    fn wave15i_an_expired_duplicate_does_not_hide_a_live_listing() {
        for (body, id, expires_at) in [
            ("8.8.4.0/24 ; old ; 2001-01-01\n8.8.4.0/24 ; live\n", "live", None),
            ("8.8.4.0/24 ; live\n8.8.4.0/24 ; old ; 2001-01-01\n", "live", None),
            ("8.8.4.0/24 ; old ; 1970-01-02\n8.8.4.0/24 ; new ; 1970-01-03\n", "new", Some(172_800)),
            ("8.8.4.0/24 ; a ; 1970-01-02\n8.8.4.0/24 ; b ; 1970-01-02\n", "a", Some(86_400)),
        ] {
            let idx = parse(body).unwrap();
            assert_eq!((idx.len(), idx.records, idx.duplicates), (1, 2, 1), "{body:?}");
            let hits = idx.lookup(ip("8.8.4.4"));
            assert_eq!((hits[0].entry_id.as_str(), hits[0].expires_at), (id, expires_at), "{body:?}");
        }
    }

    #[test]
    fn test_malformed_lines_reject_whole_feed() {
        for (body, code) in [
            ("8.8.4.0/24\nnot-an-ip\n", "bad_address"),
            ("8.8.4.1/24\n", "cidr_host_bits_set"),
            ("8.8.4.0/33\n", "bad_address"),
            ("8.8.4.0/24 ; bad ref!\n", "bad_entry"),
            ("8.8.4.0/24 ; r ; nope\n", "bad_expiry"),
            ("8.8.4.0/24 ; r ; 2027-01-01 ; wat\n", "bad_flags"),
            ("8.8.4.0/24 ; r ; 2027-01-01 ; shared_hosting ; extra\n", "bad_entry"),
            ("8.8.4.0/24", "truncated_feed"),
            ("8.8.4.0/24\n8.8.", "truncated_feed"),
            ("8.8.4.0/24 \u{0}\n", "control_character"),
            ("8.8.4.0/24 \u{1b}[0m\n", "control_character"),
            ("001.2.3.4\n", "bad_address"),
        ] {
            assert_eq!(parse(body).unwrap_err().code(), code, "{body:?}");
        }
        assert_eq!(IpIndex::parse(&[0xff, 0xfe, b'\n'], 10).unwrap_err().code(), "feed_not_utf8");
    }

    #[test]
    fn test_special_use_space_refused() {
        for body in [
            "172.16.0.0/12\n",
            "192.168.0.0/16\n",
            "127.0.0.1\n",
            "0.0.0.0/0\n",
            "0.0.0.0/4\n",
            "8.0.0.0/6\n",
            "169.254.1.1\n",
            "224.0.0.1\n",
            "255.255.255.255\n",
            "::1\n",
            "fe80::1\n",
            "fc00::/7\n",
            "::ffff:8.8.8.8\n",
            "2001:db8::/32\n",
            "::/0\n",
            "::/2\n",
            "4000::/2\n",
        ] {
            assert_eq!(parse(body).unwrap_err().code(), "special_use_address", "{body:?}");
        }
    }

    /// Review F10: one broad entry would make a large part of the internet "listed"; reserved
    /// IPv6 blocks inside 2000::/3 embed other addresses (6to4, Teredo) or are not routable.
    #[test]
    fn broad_entries_and_reserved_ipv6_blocks_are_refused() {
        for net in ["32.0.0.0/3", "32.0.0.0/4", "16.0.0.0/7", "2600::/7", "2400::/6", "2a00::/15"] {
            assert_eq!(parse(&format!("{net}\n")).unwrap_err().code(), "prefix_too_broad", "{net}");
        }
        for net in [
            "2002:c0a8::/32",
            "2002::/16",
            "2001:0:4136:e378::/64",
            "2001:2::/48",
            "2001:10::/28",
            "2001:20::1",
            "3fff::/20",
            "3fff:fff::1",
            "192.88.99.1",
        ] {
            assert_eq!(parse(&format!("{net}\n")).unwrap_err().code(), "special_use_address", "{net}");
        }
        // The bounds themselves are accepted.
        let idx = parse("8.0.0.0/8\n2a00::/16\n2001:4860::/32\n").unwrap();
        assert_eq!(idx.len(), 3);
    }

    #[test]
    fn text_feeds_require_unambiguous_lines_and_flags() {
        for c in ['\r', '\u{85}', '\u{2028}', '\u{2029}'] {
            let text = format!("# note{c}not-a-comment\n");
            assert_eq!(parse(&text).unwrap_err().code(), "control_character");
        }
        let line = crate::engine_tests::LIST.lines().next().unwrap();
        for flags in ["shared_hosting,", ",shared_hosting", "shared_hosting, shared_hosting", ","] {
            assert_eq!(parse(&format!("{line} ; ; {flags}\n")).unwrap_err().code(), "bad_flags");
        }
        let valid = parse(&format!("# note\r\n{line}\t; ; shared_hosting\r\n")).unwrap();
        assert!(valid.entries()[0].shared_hosting);
    }

    #[test]
    fn test_line_and_record_bounds() {
        let long = format!("8.8.4.0/24 ; {}\n", "a".repeat(300));
        assert_eq!(parse(&long).unwrap_err().code(), "line_too_long");
        let many: String = (1..=10).map(|i| format!("8.8.{i}.0/24\n")).collect();
        assert_eq!(IpIndex::parse(many.as_bytes(), 9).unwrap_err().code(), "too_many_records");
        assert_eq!(IpIndex::parse(many.as_bytes(), 10).unwrap().len(), 10);
        assert!(parse("").unwrap().is_empty());
    }

    #[test]
    fn review_direct_parser_enforces_hard_body_and_record_caps() {
        assert_eq!(IpIndex::parse(&vec![b' '; MAX_BODY_BYTES as usize + 1], u64::MAX).unwrap_err().code(), "body_too_large");
        let data = "8.8.8.8\n".repeat(MAX_RECORDS as usize + 1);
        assert_eq!(IpIndex::parse(data.as_bytes(), u64::MAX).unwrap_err().code(), "too_many_records");
    }

    #[test]
    fn test_mask_helper() {
        assert_eq!(mask(0, 32), 0);
        assert_eq!(mask(32, 32), 0xffff_ffff);
        assert_eq!(mask(24, 32), 0xffff_ff00);
        assert_eq!(mask(128, 128), u128::MAX);
        assert_eq!(mask(1, 128), 1u128 << 127);
        assert_eq!(mask(129, 128), 0);
    }

    proptest! {
        #[test]
        fn prop_parse_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = IpIndex::parse(&data, 100);
        }

        #[test]
        fn prop_parse_never_panics_on_linelike_text(s in "[0-9a-f.:/;# \\n\\r_a-z-]{0,300}") {
            let _ = IpIndex::parse(s.as_bytes(), 100);
        }

        #[test]
        fn prop_every_v4_entry_matches_its_own_range(a in 1u8..=223, b in any::<u8>(), c in any::<u8>(), len in 8u8..=32) {
            let addr = std::net::Ipv4Addr::new(a, b, c, 0);
            if let Ok(net) = ipnet::Ipv4Net::new(addr, len) {
                let net = IpNet::V4(net.trunc());
                let text = format!("{net}\n");
                if let Ok(idx) = parse(&text) {
                    prop_assert_eq!(idx.lookup(net.network()).len(), 1);
                    prop_assert_eq!(idx.lookup(net.broadcast()).len(), 1);
                }
            }
        }

        #[test]
        fn prop_lookup_agrees_with_linear_scan(
            nets in proptest::collection::vec((11u8..=100, any::<u8>(), any::<u8>(), any::<u8>(), 8u8..=32), 1..20),
            probe in any::<u32>(),
        ) {
            let mut body = String::new();
            for (a, b, c, d, len) in nets {
                if let Ok(n) = ipnet::Ipv4Net::new(std::net::Ipv4Addr::new(a, b, c, d), len) {
                    body.push_str(&format!("{}\n", n.trunc()));
                }
            }
            if let Ok(idx) = parse(&body) {
                let addr = IpAddr::V4(std::net::Ipv4Addr::from(probe));
                let fast = idx.lookup(addr).len();
                let slow = idx.entries().iter().filter(|e| e.net.contains(&addr)).count();
                prop_assert_eq!(fast, slow);
            }
        }
    }
}
