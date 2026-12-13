//! Small typed helpers (MAC/IPv4 text, hex) shared by the modules.

use spud_proto::Rejected;
use std::net::Ipv4Addr;

/// Lowercase colon MAC.
pub fn mac_to_string(mac: &[u8; 6]) -> String {
    let parts: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
    parts.join(":")
}

/// Parse `aa:bb:cc:dd:ee:ff` (either case, colons only).
pub fn parse_mac(s: &str) -> Result<[u8; 6], Rejected> {
    let mut out = [0u8; 6];
    let mut n = 0usize;
    for (i, part) in s.split(':').enumerate() {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Rejected::new("invalid_mac"));
        }
        let slot = out.get_mut(i).ok_or(Rejected::new("invalid_mac"))?;
        *slot = u8::from_str_radix(part, 16).map_err(|_| Rejected::new("invalid_mac"))?;
        n = i.saturating_add(1);
    }
    if n != 6 {
        return Err(Rejected::new("invalid_mac"));
    }
    Ok(out)
}

/// Dotted-quad text.
pub fn ip_to_string(ip: &[u8; 4]) -> String {
    Ipv4Addr::from(*ip).to_string()
}

/// Strict dotted-quad (no leading zeros, exactly four octets).
pub fn parse_ip(s: &str) -> Result<[u8; 4], Rejected> {
    let ip: Ipv4Addr = s.parse().map_err(|_| Rejected::new("invalid_ipv4"))?;
    let out = ip.octets();
    if ip_to_string(&out) != s {
        return Err(Rejected::new("invalid_ipv4"));
    }
    Ok(out)
}

/// Lowercase 64-hex to bytes.
pub fn hex32(s: &str) -> Result<[u8; 32], Rejected> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(Rejected::new("invalid_digest"));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|_| Rejected::new("invalid_digest"))?;
    Ok(out)
}

/// Lowercase canonical UUID spelling or 64-hex digest (lease identifiers).
pub fn valid_lease_id(s: &str) -> bool {
    let hexish = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if s.len() == 64 {
        return s.bytes().all(hexish);
    }
    if s.len() != 36 {
        return false;
    }
    s.bytes().enumerate().all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { hexish(b) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_and_ip_text() {
        spud_response::denylist::enable_test_site();
        assert_eq!(parse_mac("02:00:5e:00:53:ab").unwrap(), [0x02, 0x00, 0x5e, 0x00, 0x53, 0xab]);
        assert_eq!(mac_to_string(&[0x02, 0x00, 0x5e, 0x00, 0x53, 0xab]), "02:00:5e:00:53:ab");
        for bad in ["02:00:00:00:00", "02:00:00:00:00:8f:00", "02-00-00-00-00-02", "2:00:00:00:00:02", ""] {
            assert!(parse_mac(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_ip("192.0.2.110").unwrap(), [192, 0, 2, 110]);
        for bad in ["198.51.100", "198.051.100.1", "192.0.2.256", " 192.0.2.1", "::1"] {
            assert!(parse_ip(bad).is_err(), "{bad}");
        }
        assert!(valid_lease_id("00000000-0000-0000-0000-000000000001"));
        assert!(valid_lease_id(&"a".repeat(64)));
        assert!(!valid_lease_id("00000000-0000-0000-0000-00000000000G"));
        assert!(!valid_lease_id(&"A".repeat(64)));
    }
}
