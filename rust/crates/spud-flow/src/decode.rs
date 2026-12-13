//! Data Set and Options Data Set decoding against a validated [`Template`].
//!
//! Known fields are mapped while decoding. Structure errors abort the datagram; a known field with
//! an invalid width only flags its own record (`invalid`), which is counted and withheld later.

use crate::config::Limits;
use crate::cursor::{Cursor, be_uint};
use crate::error::{ParseError, ParseErrorKind};
use crate::model::{FlowDirection, Version};
use crate::template::{Kind, Slot, TimeEnc, Template, VARIABLE_LEN};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Maximum alignment padding accepted after the last record of a Set.
pub const MAX_PADDING: usize = 3;

/// An undecoded exporter timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawTime {
    /// Encoding.
    pub enc: TimeEnc,
    /// Raw big-endian value (NTP: seconds in the high word, fraction in the low word).
    pub value: u64,
}

/// A decoded traffic record before validation against the whole datagram.
#[derive(Clone, Debug, Default)]
pub struct Draft {
    /// Source address (policy: first wins, later non-zero replaces, later all-zero cannot).
    pub src: Option<IpAddr>,
    /// Destination address.
    pub dst: Option<IpAddr>,
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Protocol number.
    pub proto: u8,
    /// Byte counter (last mapping wins).
    pub bytes: u64,
    /// Packet counter (last mapping wins).
    pub packets: u64,
    /// Source MAC.
    pub src_mac: Option<[u8; 6]>,
    /// Destination MAC.
    pub dst_mac: Option<[u8; 6]>,
    /// Input interface.
    pub in_if: u32,
    /// Output interface.
    pub out_if: u32,
    /// TCP flags.
    pub tcp_flags: u16,
    /// Start time as exported.
    pub start: Option<RawTime>,
    /// End time as exported.
    pub end: Option<RawTime>,
    /// A byte counter field (IE 1 / 23) was present and decoded.
    pub bytes_seen: bool,
    /// A packet counter field (IE 2 / 24) was present and decoded.
    pub packets_seen: bool,
    /// Direction (IE 61) when a field was present; `None` means absent.
    pub direction: Option<FlowDirection>,
    /// A known field had an invalid width.
    pub invalid: bool,
}

/// One scope value of an options record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeVal {
    /// Scope IE (IPFIX) or scope type (v9).
    pub ie: u16,
    /// Enterprise number, if any.
    pub enterprise: Option<u32>,
    /// Value when it fits in 8 bytes.
    pub value: Option<u64>,
}

/// A decoded Options Data record.
#[derive(Clone, Debug, Default)]
pub struct OptionsDraft {
    /// Scope values in template order.
    pub scopes: Vec<ScopeVal>,
    /// IE 34 samplingInterval.
    pub s34: Option<u64>,
    /// IE 50 samplerRandomInterval.
    pub s50: Option<u64>,
    /// IE 305 selected packet interval.
    pub s305: Option<u64>,
    /// IE 306 skipped packet space.
    pub s306: Option<u64>,
    /// A known field had an invalid width.
    pub invalid: bool,
}

/// Per-datagram work budget shared by all Sets.
#[derive(Clone, Copy, Debug, Default)]
pub struct Budget {
    /// Records decoded so far.
    pub records: usize,
    /// Field descriptors visited so far.
    pub field_visits: usize,
}

/// Decoded content of one Data Set.
#[derive(Debug)]
pub enum Decoded {
    /// Traffic records.
    Flows(Vec<Draft>),
    /// Options Data records.
    Options(Vec<OptionsDraft>),
}

impl Decoded {
    /// Number of records.
    pub fn len(&self) -> usize {
        match self {
            Decoded::Flows(v) => v.len(),
            Decoded::Options(v) => v.len(),
        }
    }

    /// True when no records were decoded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn set_addr(slot: &mut Option<IpAddr>, new: IpAddr) {
    match slot {
        None => *slot = Some(new),
        Some(_) if !new.is_unspecified() => *slot = Some(new),
        Some(_) => {}
    }
}

fn mac6(v: &[u8]) -> Option<[u8; 6]> {
    v.try_into().ok()
}

/// Map one known value into the draft; `false` means the width/value was invalid.
fn apply(slot: Slot, v: &[u8], d: &mut Draft) -> bool {
    match slot {
        Slot::Skip | Slot::Scope | Slot::Sampling(_) => true,
        Slot::Direction => {
            d.direction = Some(match v {
                [b] => FlowDirection::from_wire(*b),
                _ => FlowDirection::Invalid,
            });
            true
        }
        Slot::SrcAddr4 | Slot::DstAddr4 => match <[u8; 4]>::try_from(v) {
            Ok(a) => {
                let ip = IpAddr::V4(Ipv4Addr::from(a));
                if slot == Slot::SrcAddr4 { set_addr(&mut d.src, ip) } else { set_addr(&mut d.dst, ip) }
                true
            }
            Err(_) => false,
        },
        Slot::SrcAddr6 | Slot::DstAddr6 => match <[u8; 16]>::try_from(v) {
            Ok(a) => {
                let ip = IpAddr::V6(Ipv6Addr::from(a));
                if slot == Slot::SrcAddr6 { set_addr(&mut d.src, ip) } else { set_addr(&mut d.dst, ip) }
                true
            }
            Err(_) => false,
        },
        Slot::SrcPort | Slot::DstPort => match (v.len(), be_uint(v)) {
            (1..=2, Some(p)) => {
                let p = u16::try_from(p).unwrap_or(0);
                if slot == Slot::SrcPort { d.src_port = p } else { d.dst_port = p }
                true
            }
            _ => false,
        },
        Slot::Proto => match v {
            [p] => {
                d.proto = *p;
                true
            }
            _ => false,
        },
        Slot::Bytes => be_uint(v)
            .map(|n| {
                d.bytes = n;
                d.bytes_seen = true;
            })
            .is_some(),
        Slot::Packets => be_uint(v)
            .map(|n| {
                d.packets = n;
                d.packets_seen = true;
            })
            .is_some(),
        Slot::SrcMac => mac6(v).map(|m| d.src_mac = Some(m)).is_some(),
        Slot::DstMac => mac6(v).map(|m| d.dst_mac = Some(m)).is_some(),
        Slot::InIf | Slot::OutIf => match (v.len(), be_uint(v)) {
            (1..=4, Some(n)) => {
                let n = u32::try_from(n).unwrap_or(0);
                if slot == Slot::InIf { d.in_if = n } else { d.out_if = n }
                true
            }
            _ => false,
        },
        Slot::TcpFlags => match (v.len(), be_uint(v)) {
            (1..=2, Some(n)) => {
                d.tcp_flags = u16::try_from(n).unwrap_or(0);
                true
            }
            _ => false,
        },
        Slot::Start(enc) | Slot::End(enc) => {
            let want = match enc {
                TimeEnc::V9Switched | TimeEnc::Secs | TimeEnc::DeltaMicros => 4,
                TimeEnc::Millis | TimeEnc::NtpMicros | TimeEnc::NtpNanos => 8,
            };
            match (v.len() == want, be_uint(v)) {
                (true, Some(value)) => {
                    let t = Some(RawTime { enc, value });
                    if matches!(slot, Slot::Start(_)) { d.start = t } else { d.end = t }
                    true
                }
                _ => false,
            }
        }
    }
}

fn apply_option(slot: Slot, ie: u16, enterprise: Option<u32>, v: &[u8], d: &mut OptionsDraft) {
    match slot {
        Slot::Scope => d.scopes.push(ScopeVal { ie, enterprise, value: be_uint(v) }),
        Slot::Sampling(which) => match be_uint(v) {
            Some(n) => match which {
                34 => d.s34 = Some(n),
                50 => d.s50 = Some(n),
                305 => d.s305 = Some(n),
                _ => d.s306 = Some(n),
            },
            None => d.invalid = true,
        },
        _ => {}
    }
}

/// Read one field value, resolving an IPFIX variable-length prefix. The prefix is not part of the value.
fn field_value<'a>(
    cur: &mut Cursor<'a>,
    length: u16,
    version: Version,
    limits: &Limits,
) -> Result<&'a [u8], ParseError> {
    let bad_prefix = |e: ParseError| ParseError::new(ParseErrorKind::BadVariableLength, e.offset);
    let len = match length {
        VARIABLE_LEN if version != Version::Ipfix => return Err(cur.err(ParseErrorKind::BadFieldLength)),
        VARIABLE_LEN => match cur.u8().map_err(bad_prefix)? {
            255 => usize::from(cur.u16().map_err(bad_prefix)?),
            short => usize::from(short),
        },
        fixed => usize::from(fixed),
    };
    // Cached layouts can have been created with different limits. Check both encoding forms.
    if len > limits.max_value_bytes {
        return Err(cur.err(ParseErrorKind::ValueTooLong));
    }
    let value = cur.take(len);
    if length == VARIABLE_LEN { value.map_err(bad_prefix) } else { value }
}

/// Decode every record of one Data Set body. `body` starts after the 4-byte Set header.
pub fn decode_data_set(
    tpl: &Template,
    body: &mut Cursor<'_>,
    version: Version,
    limits: &Limits,
    budget: &mut Budget,
) -> Result<Decoded, ParseError> {
    if tpl.fields.len() > limits.max_template_fields {
        return Err(body.err(ParseErrorKind::BadFieldCount));
    }
    let mut flows: Vec<Draft> = Vec::new();
    let mut options: Vec<OptionsDraft> = Vec::new();
    let is_options = matches!(tpl.kind, Kind::Options { .. });
    // A record is attempted only when its minimum size fits.
    while body.remaining() > 0 && body.remaining() >= tpl.min_len {
        if budget.records >= limits.max_records {
            return Err(body.err(ParseErrorKind::TooManyRecords));
        }
        budget.records += 1;
        let mut d = Draft::default();
        let mut o = OptionsDraft::default();
        for (spec, slot) in tpl.fields.iter().zip(tpl.slots.iter()) {
            if budget.field_visits >= limits.max_field_visits {
                return Err(body.err(ParseErrorKind::TooManyFieldVisits));
            }
            budget.field_visits += 1;
            let value = field_value(body, spec.length, version, limits)?;
            if is_options {
                apply_option(*slot, spec.ie, spec.enterprise, value, &mut o);
            } else if !apply(*slot, value, &mut d) {
                d.invalid = true;
            }
        }
        if is_options {
            options.push(o);
        } else {
            flows.push(d);
        }
    }
    let tail = body.peek_rest();
    if tail.len() > MAX_PADDING || tail.iter().any(|b| *b != 0) {
        return Err(body.err(ParseErrorKind::TrailingBytes));
    }
    body.rest();
    Ok(if is_options { Decoded::Options(options) } else { Decoded::Flows(flows) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::template::FieldSpec;

    fn tpl(fields: &[(u16, u16)], version: Version) -> Template {
        let f = fields.iter().map(|(ie, length)| FieldSpec { ie: *ie, enterprise: None, length: *length }).collect();
        Template::build(300, Kind::Data, f, version, &Limits::default(), 0).unwrap()
    }

    fn run(t: &Template, data: &[u8]) -> Result<Decoded, ParseError> {
        let mut c = Cursor::new(data, 0);
        decode_data_set(t, &mut c, Version::Ipfix, &Limits::default(), &mut Budget::default())
    }

    fn flows(d: Decoded) -> Vec<Draft> {
        match d {
            Decoded::Flows(f) => f,
            Decoded::Options(_) => panic!("options"),
        }
    }

    #[test]
    fn reduced_size_integers_zero_extend() {
        let t = tpl(&[(1, 3), (7, 1), (11, 2)], Version::Ipfix);
        let f = flows(run(&t, &[0x01, 0x00, 0x00, 0x05, 0x01, 0xbb]).unwrap());
        assert_eq!((f[0].bytes, f[0].src_port, f[0].dst_port), (65536, 5, 443));
    }

    #[test]
    fn wide_port_and_short_address_flag_the_record() {
        let t = tpl(&[(7, 4), (8, 3)], Version::Ipfix);
        let f = flows(run(&t, &[0, 0, 0, 80, 1, 2, 3]).unwrap());
        assert!(f[0].invalid);
        assert_eq!(f[0].src, None);
    }

    #[test]
    fn counter_presence_is_tracked_apart_from_value() {
        let with = tpl(&[(1, 4), (2, 4)], Version::Ipfix);
        let f = flows(run(&with, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
        assert!(f[0].bytes_seen && f[0].packets_seen, "an exporter-reported zero is a seen count");
        let without = tpl(&[(7, 2)], Version::Ipfix);
        let f = flows(run(&without, &[0, 80]).unwrap());
        assert!(!f[0].bytes_seen && !f[0].packets_seen, "no field means no count, not zero");
        assert_eq!(f[0].bytes, 0);
    }

    #[test]
    fn direction_field_states() {
        let t = tpl(&[(61, 1)], Version::Ipfix);
        assert_eq!(flows(run(&t, &[0]).unwrap())[0].direction, Some(FlowDirection::Ingress));
        assert_eq!(flows(run(&t, &[1]).unwrap())[0].direction, Some(FlowDirection::Egress));
        assert_eq!(flows(run(&t, &[2]).unwrap())[0].direction, Some(FlowDirection::Invalid));
        let wide = tpl(&[(61, 2)], Version::Ipfix);
        assert_eq!(flows(run(&wide, &[0, 1]).unwrap())[0].direction, Some(FlowDirection::Invalid));
        let none = tpl(&[(7, 2)], Version::Ipfix);
        assert_eq!(flows(run(&none, &[0, 80]).unwrap())[0].direction, None);
    }

    #[test]
    fn exact_u64_counters() {
        let t = tpl(&[(1, 8)], Version::Ipfix);
        let f = flows(run(&t, &u64::MAX.to_be_bytes()).unwrap());
        assert_eq!(f[0].bytes, u64::MAX);
    }

    #[test]
    fn padding_policy() {
        let t = tpl(&[(1, 4)], Version::Ipfix);
        assert_eq!(flows(run(&t, &[0, 0, 0, 1, 0, 0]).unwrap()).len(), 1, "2 zero bytes pad");
        assert_eq!(flows(run(&t, &[0, 0, 0, 1, 0, 0, 0]).unwrap()).len(), 1, "3 zero bytes pad");
        assert_eq!(run(&t, &[0, 0, 0, 1, 0, 0, 1]).unwrap_err().kind, ParseErrorKind::TrailingBytes);
        // four bytes is a whole zero-valued record, not padding
        assert_eq!(flows(run(&t, &[0, 0, 0, 1, 0, 0, 0, 0]).unwrap()).len(), 2);
        assert_eq!(flows(run(&t, &[]).unwrap()).len(), 0);
    }

    #[test]
    fn variable_length_prefix_forms() {
        let t = tpl(&[(1, 8), (999, VARIABLE_LEN)], Version::Ipfix);
        let mut rec = 5u64.to_be_bytes().to_vec();
        rec.push(0); // zero-length value still consumes its prefix
        rec.extend_from_slice(&7u64.to_be_bytes());
        rec.extend_from_slice(&[255, 0, 3, 1, 2, 3]);
        let f = flows(run(&t, &rec).unwrap());
        assert_eq!((f.len(), f[0].bytes, f[1].bytes), (2, 5, 7));
        // prefix promises more than exists: malformed, never clipped
        let mut bad = 5u64.to_be_bytes().to_vec();
        bad.extend_from_slice(&[10, 1, 2]);
        assert_eq!(run(&t, &bad).unwrap_err().kind, ParseErrorKind::BadVariableLength);
        let mut long = 5u64.to_be_bytes().to_vec();
        long.extend_from_slice(&[255, 0xff, 0xff]);
        assert_eq!(run(&t, &long).unwrap_err().kind, ParseErrorKind::ValueTooLong);
    }

    #[test]
    fn address_replacement_policy() {
        let t = tpl(&[(8, 4), (27, 16), (8, 4)], Version::Ipfix);
        let mut rec = vec![0, 0, 0, 0];
        rec.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        rec.extend_from_slice(&[0, 0, 0, 0]);
        let f = flows(run(&t, &rec).unwrap());
        // zero v4 installed first, v6 non-zero replaces it, later zero v4 cannot overwrite
        assert_eq!(f[0].src, Some("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn cached_layout_honours_current_field_and_value_limits() {
        for version in [Version::Ipfix, Version::NetflowV9] {
            let t = tpl(&[(4, 1), (1, 8)], version);
            let decode = |limits: &Limits| {
                let mut body = Cursor::new(&[0; 9], 20);
                decode_data_set(&t, &mut body, version, limits, &mut Budget::default()).map(|d| d.len())
            };
            let limits = Limits { max_template_fields: 2, max_value_bytes: 8, ..Limits::default() };
            assert_eq!(decode(&limits), Ok(1));
            assert_eq!(
                decode(&Limits { max_template_fields: 1, ..limits.clone() }),
                Err(ParseError::new(ParseErrorKind::BadFieldCount, 20))
            );
            assert_eq!(
                decode(&Limits { max_value_bytes: 7, ..limits }),
                Err(ParseError::new(ParseErrorKind::ValueTooLong, 21))
            );
        }
    }

    #[test]
    fn record_budget_is_enforced() {
        let t = tpl(&[(1, 1)], Version::Ipfix);
        let lim = Limits { max_records: 3, ..Limits::default() };
        let mut c = Cursor::new(&[1, 1, 1, 1], 0);
        let e = decode_data_set(&t, &mut c, Version::Ipfix, &lim, &mut Budget::default()).unwrap_err();
        assert_eq!(e.kind, ParseErrorKind::TooManyRecords);
        let lim = Limits { max_field_visits: 2, ..Limits::default() };
        let mut c = Cursor::new(&[1, 1, 1, 1], 0);
        let e = decode_data_set(&t, &mut c, Version::Ipfix, &lim, &mut Budget::default()).unwrap_err();
        assert_eq!(e.kind, ParseErrorKind::TooManyFieldVisits);
    }

    #[test]
    fn options_records_capture_scope_and_sampling() {
        let f = vec![
            FieldSpec { ie: 149, enterprise: None, length: 4 },
            FieldSpec { ie: 34, enterprise: None, length: 4 },
            FieldSpec { ie: 305, enterprise: None, length: 2 },
        ];
        let t = Template::build(400, Kind::Options { scope_count: 1 }, f, Version::Ipfix, &Limits::default(), 0).unwrap();
        let mut c = Cursor::new(&[0, 0, 0, 7, 0, 0, 3, 232, 0, 9], 0);
        let Decoded::Options(o) =
            decode_data_set(&t, &mut c, Version::Ipfix, &Limits::default(), &mut Budget::default()).unwrap()
        else {
            panic!("options")
        };
        assert_eq!(o[0].scopes, vec![ScopeVal { ie: 149, enterprise: None, value: Some(7) }]);
        assert_eq!((o[0].s34, o[0].s305, o[0].s50), (Some(1000), Some(9), None));
    }
}
