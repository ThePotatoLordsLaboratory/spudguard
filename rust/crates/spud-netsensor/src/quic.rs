//! RFC 9000 / RFC 9369 QUIC Long Header Initial packet metadata parser.
//!
//! Extracts privacy-safe framing metadata only (QUIC version, packet kind, DCID/SCID
//! lengths, token length, payload length, and whether the Initial datagram meets the
//! RFC 9000 §14.1 1,200-byte minimum). No connection IDs, tokens, or encrypted payload
//! bytes are retained.

use crate::util::{be32, byte_at};
use spud_proto::{Map, Value};

/// RFC 9000 QUIC version 1.
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
/// RFC 9369 QUIC version 2.
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;
/// RFC 9000 §14.1 minimum client Initial UDP datagram size.
pub const QUIC_MIN_INITIAL_DATAGRAM: usize = 1_200;
/// Maximum RFC 9000 v1/v2 connection ID length.
const MAX_V1_CID_LEN: usize = 20;

/// Known QUIC protocol versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicVersion {
    VersionNegotiation,
    V1,
    V2,
    Draft(u8),
    Unknown(u32),
}

impl QuicVersion {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0x0000_0000 => Self::VersionNegotiation,
            QUIC_VERSION_1 => Self::V1,
            QUIC_VERSION_2 => Self::V2,
            draft if (draft & 0xffff_ff00) == 0xff00_0000 => Self::Draft((draft & 0xff) as u8),
            other => Self::Unknown(other),
        }
    }

    pub fn label(self) -> String {
        match self {
            Self::VersionNegotiation => "version_negotiation".to_owned(),
            Self::V1 => "quic-v1".to_owned(),
            Self::V2 => "quic-v2".to_owned(),
            Self::Draft(n) => format!("quic-draft-{n}"),
            Self::Unknown(raw) => format!("quic-0x{raw:08x}"),
        }
    }
}

/// Metadata extracted from one QUIC Long Header Initial packet (no IDs or payloads retained).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuicInitialMeta {
    pub version_raw: u32,
    pub version: QuicVersion,
    pub dcid_len: u8,
    pub scid_len: u8,
    pub token_len: u64,
    pub payload_len: u64,
    pub datagram_len: usize,
    pub padded_to_min_mtu: bool,
}

impl QuicInitialMeta {
    /// Closed canonical JSON representation with zero raw payload bytes.
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("kind".into(), Value::from("quic_initial"));
        m.insert("version".into(), Value::from(self.version.label()));
        m.insert("version_hex".into(), Value::from(format!("0x{:08x}", self.version_raw)));
        m.insert("dcid_len".into(), Value::from(u64::from(self.dcid_len)));
        m.insert("scid_len".into(), Value::from(u64::from(self.scid_len)));
        m.insert("token_len".into(), Value::from(self.token_len));
        m.insert("payload_len".into(), Value::from(self.payload_len));
        m.insert("datagram_len".into(), Value::from(self.datagram_len as u64));
        m.insert("padded_to_min_mtu".into(), Value::from(self.padded_to_min_mtu));
        Value::Object(m)
    }
}

/// Decode an RFC 9000 §16 variable-length integer at `off`, returning `(value, next_offset)`.
fn read_varint(buf: &[u8], off: usize) -> Option<(u64, usize)> {
    let first = byte_at(buf, off)?;
    let len = 1usize << (first >> 6);
    let end = off.checked_add(len)?;
    let slice = buf.get(off..end)?;
    let mut val = u64::from(first & 0x3f);
    for &b in slice.get(1..)? {
        val = (val << 8) | u64::from(b);
    }
    Some((val, end))
}

/// Fast check whether a UDP payload begins with a QUIC Long Header Initial packet.
pub fn looks_like_quic_initial(udp_payload: &[u8]) -> bool {
    parse_quic_initial(udp_payload).is_some()
}

/// Parse one RFC 9000 (v1) or RFC 9369 (v2) QUIC Initial packet header.
///
/// Rejects short headers, non-Initial packet types, fixed-bit violations, overlong CIDs,
/// truncated tokens, or declared payload lengths larger than the remaining datagram.
pub fn parse_quic_initial(udp_payload: &[u8]) -> Option<QuicInitialMeta> {
    if udp_payload.len() < 7 {
        return None;
    }
    let first = byte_at(udp_payload, 0)?;
    // Bit 7 (0x80) = Long Header Form; Bit 6 (0x40) = Fixed Bit must be 1 for QUIC v1/v2.
    if (first & 0xc0) != 0xc0 {
        return None;
    }
    let version_raw = be32(udp_payload, 1)?;
    let version = QuicVersion::from_u32(version_raw);
    if version == QuicVersion::VersionNegotiation {
        return None;
    }
    let packet_type = (first & 0x30) >> 4;
    let is_initial = match version {
        QuicVersion::V2 => packet_type == 1,
        _ => packet_type == 0,
    };
    if !is_initial {
        return None;
    }

    let dcid_len = byte_at(udp_payload, 5)?;
    if matches!(version, QuicVersion::V1 | QuicVersion::V2) && usize::from(dcid_len) > MAX_V1_CID_LEN {
        return None;
    }
    let scid_len_off = 6usize.checked_add(usize::from(dcid_len))?;
    let scid_len = byte_at(udp_payload, scid_len_off)?;
    if matches!(version, QuicVersion::V1 | QuicVersion::V2) && usize::from(scid_len) > MAX_V1_CID_LEN {
        return None;
    }
    let after_cids = scid_len_off.checked_add(1)?.checked_add(usize::from(scid_len))?;
    if after_cids > udp_payload.len() {
        return None;
    }

    let (token_len, after_token_len) = read_varint(udp_payload, after_cids)?;
    let token_len_usize = usize::try_from(token_len).ok()?;
    let after_token = after_token_len.checked_add(token_len_usize)?;
    if after_token > udp_payload.len() {
        return None;
    }

    let (payload_len, after_payload_len) = read_varint(udp_payload, after_token)?;
    let payload_len_usize = usize::try_from(payload_len).ok()?;
    // RFC 9000 Initial payload must carry at least packet number + AEAD tag (minimum 17 bytes)
    // and must fit inside this UDP datagram (allowing coalesced QUIC packets after it).
    if payload_len_usize < 17 || after_payload_len.checked_add(payload_len_usize)? > udp_payload.len() {
        return None;
    }

    Some(QuicInitialMeta {
        version_raw,
        version,
        dcid_len,
        scid_len,
        token_len,
        payload_len,
        datagram_len: udp_payload.len(),
        padded_to_min_mtu: udp_payload.len() >= QUIC_MIN_INITIAL_DATAGRAM,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_initial(
        version: u32,
        pkt_type: u8,
        dcid: &[u8],
        scid: &[u8],
        token: &[u8],
        payload_len: usize,
    ) -> Vec<u8> {
        let mut p = Vec::new();
        p.push(0xc0 | ((pkt_type & 0x03) << 4));
        p.extend_from_slice(&version.to_be_bytes());
        p.push(dcid.len() as u8);
        p.extend_from_slice(dcid);
        p.push(scid.len() as u8);
        p.extend_from_slice(scid);
        // 1-byte varint for small test tokens.
        assert!(token.len() < 64);
        p.push(token.len() as u8);
        p.extend_from_slice(token);
        // 2-byte varint for payload length (up to 16383).
        assert!(payload_len < 16384);
        p.extend_from_slice(&((payload_len as u16) | 0x4000).to_be_bytes());
        p.extend(std::iter::repeat_n(0xaa, payload_len));
        p
    }

    #[test]
    fn parses_rfc9000_v1_and_rfc9369_v2_initial_packets_and_rejects_malformed() {
        // QUIC v1 Initial padded to >= 1200 bytes.
        let v1 = build_initial(QUIC_VERSION_1, 0, &[1; 8], &[2; 4], &[9; 12], 1_180);
        let meta = parse_quic_initial(&v1).expect("valid v1 Initial");
        assert_eq!(meta.version, QuicVersion::V1);
        assert_eq!(meta.dcid_len, 8);
        assert_eq!(meta.scid_len, 4);
        assert_eq!(meta.token_len, 12);
        assert_eq!(meta.payload_len, 1_180);
        assert!(meta.padded_to_min_mtu);
        assert_eq!(meta.to_value().get("version").and_then(Value::as_str), Some("quic-v1"));

        // QUIC v2 Initial uses packet type 1 (RFC 9369); type 0 must be rejected as Retry!
        let v2 = build_initial(QUIC_VERSION_2, 1, &[3; 16], &[], &[], 1_180);
        let meta2 = parse_quic_initial(&v2).expect("valid v2 Initial");
        assert_eq!(meta2.version, QuicVersion::V2);
        assert_eq!(meta2.dcid_len, 16);
        assert_eq!(meta2.scid_len, 0);
        assert!(looks_like_quic_initial(&v2));

        let v2_wrong_type = build_initial(QUIC_VERSION_2, 0, &[3; 8], &[], &[], 1_180);
        assert!(parse_quic_initial(&v2_wrong_type).is_none());

        // Overlong CID (> 20) rejected for v1.
        let bad_cid = build_initial(QUIC_VERSION_1, 0, &[1; 21], &[], &[], 100);
        assert!(parse_quic_initial(&bad_cid).is_none());

        // Truncated datagram rejected cleanly without panic.
        assert!(parse_quic_initial(&v1[..10]).is_none());
        assert!(parse_quic_initial(&[]).is_none());
        // Short-header QUIC packet (top bit 0) rejected.
        let mut short_hdr = v1.clone();
        short_hdr[0] = 0x40;
        assert!(parse_quic_initial(&short_hdr).is_none());
    }
}
