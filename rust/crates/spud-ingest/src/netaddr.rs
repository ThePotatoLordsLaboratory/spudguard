//! Python `ipaddress.ip_address(str)` parsing (3.14 grammar) and `str()`
//! formatting. Parsing is a literal port of `IPv4Address._ip_int_from_string`
//! / `IPv6Address._ip_int_from_string`; formatting uses std, whose RFC 5952
//! output (IPv4-mapped shown dotted) matches Python 3.13+.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn parse_octet(s: &str) -> Option<u8> {
    if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s != "0" && s.starts_with('0') {
        return None;
    }
    s.parse::<u16>().ok().and_then(|v| u8::try_from(v).ok())
}

/// Python `IPv4Address(s)`.
pub fn parse_ipv4(s: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut n = 0usize;
    for part in s.split('.') {
        let slot = octets.get_mut(n)?;
        *slot = parse_octet(part)?;
        n += 1;
    }
    (n == 4).then(|| Ipv4Addr::from(octets))
}

fn parse_hextet(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) || s.len() > 4 {
        return None;
    }
    u16::from_str_radix(s, 16).ok()
}

/// Python `IPv6Address(s)` without a scope ID (callers handle `%`).
pub fn parse_ipv6(s: &str) -> Option<Ipv6Addr> {
    if s.is_empty() || s.chars().count() > 45 {
        return None;
    }
    // ip_str.split(':', maxsplit=9)
    let mut parts: Vec<String> = s.splitn(10, ':').map(str::to_owned).collect();
    if parts.len() < 3 {
        return None;
    }
    if parts.last().is_some_and(|p| p.contains('.')) {
        let v4 = parse_ipv4(&parts.pop()?)?;
        let n = u32::from(v4);
        parts.push(format!("{:x}", (n >> 16) & 0xffff));
        parts.push(format!("{:x}", n & 0xffff));
    }
    if parts.len() > 9 {
        return None;
    }
    let len = parts.len();
    let mut skip_index = None;
    for (i, p) in parts.iter().enumerate().take(len - 1).skip(1) {
        if p.is_empty() {
            if skip_index.is_some() {
                return None;
            }
            skip_index = Some(i);
        }
    }
    let first_empty = parts.first().is_some_and(String::is_empty);
    let last_empty = parts.last().is_some_and(String::is_empty);
    let (hi, lo, skipped) = if let Some(skip) = skip_index {
        let mut hi = skip;
        let mut lo = len - skip - 1;
        if first_empty {
            hi -= 1;
            if hi != 0 {
                return None;
            }
        }
        if last_empty {
            lo -= 1;
            if lo != 0 {
                return None;
            }
        }
        let skipped = 8i64 - (hi + lo) as i64;
        if skipped < 1 {
            return None;
        }
        (hi, lo, skipped as usize)
    } else {
        if len != 8 || first_empty || last_empty {
            return None;
        }
        (len, 0, 0)
    };
    let mut value: u128 = 0;
    for p in parts.iter().take(hi) {
        value = (value << 16) | u128::from(parse_hextet(p)?);
    }
    // All eight groups compressed ("::") represents zero, not a 128-bit shift.
    if skipped < 8 {
        value <<= 16 * skipped as u32;
    }
    for p in parts.iter().skip(len - lo) {
        value = (value << 16) | u128::from(parse_hextet(p)?);
    }
    Some(Ipv6Addr::from(value))
}

/// Python `ipaddress.ip_address(s)` for a string without `%` (callers reject
/// or split scope IDs first).
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    if let Some(v4) = parse_ipv4(s) {
        return Some(IpAddr::V4(v4));
    }
    parse_ipv6(s).map(IpAddr::V6)
}

/// Python `str(ipaddress.ip_address(s))`.
pub fn normalize_ip(s: &str) -> Option<String> {
    parse_ip(s).map(|ip| ip.to_string())
}

/// Python `ipaddress.ip_address(s)` accepting an IPv6 scope ID (`addr%scope`),
/// as `network_context.address` does after its own pattern check.
pub fn valid_ip_with_scope(s: &str) -> bool {
    match s.split_once('%') {
        None => parse_ip(s).is_some(),
        Some((addr, scope)) => !scope.is_empty() && !scope.contains('%') && parse_ipv6(addr).is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Expected values from python3.14 `str(ipaddress.ip_address(a))`.
    #[test]
    fn python_parity_examples() {
        let cases = [
            ("::ffff:1.2.3.4", Some("::ffff:1.2.3.4")),
            ("::1.2.3.4", Some("::102:304")),
            ("2001:db8:0:0:1:0:0:1", Some("2001:db8::1:0:0:1")),
            ("2001:0db8::1", Some("2001:db8::1")),
            ("1:0:0:0:0:0:0:0", Some("1::")),
            ("0:0:0:0:0:0:0:1", Some("::1")),
            ("::", Some("::")),
            ("01.2.3.4", None),
            ("1.2.3.04", None),
            ("::ffff:01.2.3.4", None),
            ("1::2:3:4:5:6:7", Some("1:0:2:3:4:5:6:7")),
            ("fe80::1:2:3:4:5:6", Some("fe80:0:1:2:3:4:5:6")),
            ("1:2:3:4:5:6:7::", Some("1:2:3:4:5:6:7:0")),
            ("1.2.3", None),
            ("1.2.3.4.5", None),
            ("1:2:3:4:5:6:7:8:9", None),
            ("::FFFF:A:B", Some("::ffff:0.10.0.11")),
            ("0.0.0.0", Some("0.0.0.0")),
            ("255.255.255.255", Some("255.255.255.255")),
            ("256.1.1.1", None),
            ("1:2:3:4:5:6:1.2.3.4", Some("1:2:3:4:5:6:102:304")),
            ("::0.0.0.1", Some("::1")),
            ("1::", Some("1::")),
            ("::ffff:0:0", Some("::ffff:0.0.0.0")),
        ];
        for (input, expected) in cases {
            assert_eq!(normalize_ip(input).as_deref(), expected, "{input}");
        }
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    proptest::proptest! {
        #[test]
        fn arbitrary_addresses_do_not_panic(s in ".{0,100}") { let _ = parse_ip(&s); }
        #[test]
        fn ipv6_roundtrip(bytes in proptest::prelude::any::<[u8;16]>()) {
            let ip=Ipv6Addr::from(bytes); proptest::prop_assert_eq!(parse_ipv6(&ip.to_string()),Some(ip));
        }
    }
}
