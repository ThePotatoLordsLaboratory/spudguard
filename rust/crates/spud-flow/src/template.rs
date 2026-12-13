//! Template and Options Template records: parsing, validation and field-to-slot resolution.
//!
//! Nothing here mutates cache state; parsing yields immutable [`Template`] values that the
//! collector stages and commits only after the whole datagram parsed.

use crate::config::Limits;
use crate::cursor::Cursor;
use crate::error::{ParseError, ParseErrorKind};
use crate::model::Version;

/// IPFIX variable-length marker in a template field length.
pub const VARIABLE_LEN: u16 = 0xFFFF;

/// One field descriptor. `enterprise` presence is meaningful even for PEN zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    /// Information element id (low 15 bits for IPFIX) or v9 field/scope type.
    pub ie: u16,
    /// Enterprise number when the IPFIX enterprise bit was set.
    pub enterprise: Option<u32>,
    /// Encoded length, or [`VARIABLE_LEN`] (IPFIX only).
    pub length: u16,
}

/// How a timestamp field is encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeEnc {
    /// NetFlow v9 FIRST/LAST_SWITCHED: milliseconds of exporter uptime.
    V9Switched,
    /// Unix seconds.
    Secs,
    /// Unix milliseconds.
    Millis,
    /// NTP 64-bit, microsecond precision.
    NtpMicros,
    /// NTP 64-bit, nanosecond precision.
    NtpNanos,
    /// Microseconds before the export time.
    DeltaMicros,
}

/// Where a field's value goes. Resolved once when a template is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// Decoded for length only.
    Skip,
    /// IE 8.
    SrcAddr4,
    /// IE 12.
    DstAddr4,
    /// IE 27.
    SrcAddr6,
    /// IE 28.
    DstAddr6,
    /// IE 7.
    SrcPort,
    /// IE 11.
    DstPort,
    /// IE 4.
    Proto,
    /// IE 1 / 23 (last wins).
    Bytes,
    /// IE 2 / 24 (last wins).
    Packets,
    /// IE 56 / 81.
    SrcMac,
    /// IE 80 / 57.
    DstMac,
    /// IE 10.
    InIf,
    /// IE 14.
    OutIf,
    /// IE 6.
    TcpFlags,
    /// IE 61 flowDirection (one byte).
    Direction,
    /// Flow start time.
    Start(TimeEnc),
    /// Flow end time.
    End(TimeEnc),
    /// An options scope value.
    Scope,
    /// A sampling parameter (IE 34, 50, 305 or 306) in an options record.
    Sampling(u16),
}

/// Template kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Ordinary (traffic) template.
    Data,
    /// Options template; the first `scope_count` fields are scopes.
    Options {
        /// Number of leading scope fields.
        scope_count: usize,
    },
}

/// An immutable, validated layout.
#[derive(Clone, Debug)]
pub struct Template {
    /// Template id (≥ 256).
    pub id: u16,
    /// Ordinary or options.
    pub kind: Kind,
    /// Descriptors in wire order.
    pub fields: Vec<FieldSpec>,
    /// Resolved destination per descriptor.
    pub slots: Vec<Slot>,
    /// Smallest possible record size in bytes (variable fields count one prefix byte).
    pub min_len: usize,
    /// Exact record size when no field is variable.
    pub fixed_len: Option<usize>,
}

impl Template {
    /// Same wire layout (ignores derived data).
    pub fn same_layout(&self, other: &Template) -> bool {
        self.kind == other.kind && self.fields == other.fields
    }

    /// Accounted in-memory cost in bytes.
    pub fn cost(&self) -> usize {
        96usize.saturating_add(
            self.fields.len().saturating_mul(std::mem::size_of::<FieldSpec>() + std::mem::size_of::<Slot>()),
        )
    }

    /// Build and validate a template.
    pub fn build(
        id: u16,
        kind: Kind,
        fields: Vec<FieldSpec>,
        version: Version,
        limits: &Limits,
        offset: usize,
    ) -> Result<Template, ParseError> {
        if fields.is_empty() || fields.len() > limits.max_template_fields {
            return Err(ParseError::new(ParseErrorKind::BadFieldCount, offset));
        }
        let mut min_len = 0usize;
        let mut fixed = 0usize;
        let mut has_var = false;
        for f in &fields {
            if f.length == VARIABLE_LEN {
                if version != Version::Ipfix {
                    return Err(ParseError::new(ParseErrorKind::BadFieldLength, offset));
                }
                has_var = true;
                min_len = min_len.saturating_add(1);
            } else {
                if usize::from(f.length) > limits.max_value_bytes {
                    return Err(ParseError::new(ParseErrorKind::ValueTooLong, offset));
                }
                fixed = fixed.saturating_add(usize::from(f.length));
                min_len = min_len.saturating_add(usize::from(f.length));
            }
        }
        if min_len == 0 {
            return Err(ParseError::new(ParseErrorKind::ZeroLengthLayout, offset));
        }
        let scope_count = match kind {
            Kind::Data => 0,
            Kind::Options { scope_count } => scope_count,
        };
        let slots = fields
            .iter()
            .enumerate()
            .map(|(i, f)| match kind {
                Kind::Data => data_slot(version, f),
                Kind::Options { .. } => options_slot(i, scope_count, f),
            })
            .collect();
        Ok(Template { id, kind, fields, slots, min_len, fixed_len: if has_var { None } else { Some(fixed) } })
    }
}

fn data_slot(version: Version, f: &FieldSpec) -> Slot {
    if f.enterprise.is_some() {
        return Slot::Skip;
    }
    match (version, f.ie) {
        (_, 8) => Slot::SrcAddr4,
        (_, 12) => Slot::DstAddr4,
        (_, 27) => Slot::SrcAddr6,
        (_, 28) => Slot::DstAddr6,
        (_, 7) => Slot::SrcPort,
        (_, 11) => Slot::DstPort,
        (_, 4) => Slot::Proto,
        (_, 1) | (_, 23) => Slot::Bytes,
        (_, 2) | (_, 24) => Slot::Packets,
        (_, 56) | (_, 81) => Slot::SrcMac,
        (_, 80) | (_, 57) => Slot::DstMac,
        (_, 10) => Slot::InIf,
        (_, 14) => Slot::OutIf,
        (_, 6) => Slot::TcpFlags,
        (_, 61) => Slot::Direction,
        (Version::NetflowV9, 22) => Slot::Start(TimeEnc::V9Switched),
        (Version::NetflowV9, 21) => Slot::End(TimeEnc::V9Switched),
        (Version::Ipfix, 150) => Slot::Start(TimeEnc::Secs),
        (Version::Ipfix, 151) => Slot::End(TimeEnc::Secs),
        (Version::Ipfix, 152) => Slot::Start(TimeEnc::Millis),
        (Version::Ipfix, 153) => Slot::End(TimeEnc::Millis),
        (Version::Ipfix, 154) => Slot::Start(TimeEnc::NtpMicros),
        (Version::Ipfix, 155) => Slot::End(TimeEnc::NtpMicros),
        (Version::Ipfix, 156) => Slot::Start(TimeEnc::NtpNanos),
        (Version::Ipfix, 157) => Slot::End(TimeEnc::NtpNanos),
        (Version::Ipfix, 158) => Slot::Start(TimeEnc::DeltaMicros),
        (Version::Ipfix, 159) => Slot::End(TimeEnc::DeltaMicros),
        _ => Slot::Skip,
    }
}

fn options_slot(index: usize, scope_count: usize, f: &FieldSpec) -> Slot {
    if index < scope_count {
        return Slot::Scope;
    }
    if f.enterprise.is_some() {
        return Slot::Skip;
    }
    match f.ie {
        34 | 50 | 305 | 306 => Slot::Sampling(f.ie),
        _ => Slot::Skip,
    }
}

/// Result of parsing one template record.
#[derive(Debug)]
pub enum TemplateRecord {
    /// A usable layout.
    Defined(Template),
    /// A zero-field record (IPFIX withdrawal): ignored over UDP, never an empty layout.
    Withdrawal,
}

fn read_field(cur: &mut Cursor<'_>, version: Version) -> Result<FieldSpec, ParseError> {
    let raw_ie = cur.u16()?;
    let length = cur.u16()?;
    if version == Version::Ipfix && raw_ie & 0x8000 != 0 {
        let pen = cur.u32()?;
        Ok(FieldSpec { ie: raw_ie & 0x7fff, enterprise: Some(pen), length })
    } else {
        Ok(FieldSpec { ie: raw_ie, enterprise: None, length })
    }
}

fn read_fields(
    cur: &mut Cursor<'_>,
    version: Version,
    count: usize,
    limits: &Limits,
) -> Result<Vec<FieldSpec>, ParseError> {
    if count > limits.max_template_fields {
        return Err(cur.err(ParseErrorKind::BadFieldCount));
    }
    // Every descriptor is at least four bytes: prove they can exist before allocating.
    if cur.remaining() < count.saturating_mul(4) {
        return Err(cur.err(ParseErrorKind::Truncated));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_field(cur, version)?);
    }
    Ok(out)
}

/// Parse one ordinary template record (Set id 2 in IPFIX, 0 in v9).
pub fn parse_template_record(
    cur: &mut Cursor<'_>,
    version: Version,
    limits: &Limits,
) -> Result<TemplateRecord, ParseError> {
    let start = cur.offset();
    let id = cur.u16()?;
    let count = usize::from(cur.u16()?);
    if count == 0 {
        return Ok(TemplateRecord::Withdrawal);
    }
    if id < 256 {
        return Err(ParseError::new(ParseErrorKind::BadTemplateId, start));
    }
    let fields = read_fields(cur, version, count, limits)?;
    Template::build(id, Kind::Data, fields, version, limits, start).map(TemplateRecord::Defined)
}

/// Parse one options template record (Set id 3 in IPFIX, 1 in v9).
///
/// IPFIX: `id, total field count, scope field count, descriptors` with 1 ≤ scope ≤ total.
/// A total of zero is a withdrawal and the record is four bytes (RFC 7011 §8.2).
/// v9: `id, scope length (bytes), option length (bytes), descriptors`; both lengths multiples of
/// four and the scope length non-zero.
pub fn parse_options_record(
    cur: &mut Cursor<'_>,
    version: Version,
    limits: &Limits,
) -> Result<TemplateRecord, ParseError> {
    let start = cur.offset();
    let id = cur.u16()?;
    match version {
        Version::Ipfix => {
            let total = usize::from(cur.u16()?);
            if total == 0 {
                return Ok(TemplateRecord::Withdrawal);
            }
            let scope = usize::from(cur.u16()?);
            if id < 256 {
                return Err(ParseError::new(ParseErrorKind::BadTemplateId, start));
            }
            if scope == 0 || scope > total {
                return Err(ParseError::new(ParseErrorKind::BadOptionsTemplate, start));
            }
            let fields = read_fields(cur, version, total, limits)?;
            Template::build(id, Kind::Options { scope_count: scope }, fields, version, limits, start)
                .map(TemplateRecord::Defined)
        }
        Version::NetflowV9 => {
            let scope_len = usize::from(cur.u16()?);
            let opt_len = usize::from(cur.u16()?);
            if id < 256 {
                return Err(ParseError::new(ParseErrorKind::BadTemplateId, start));
            }
            if scope_len == 0 || scope_len % 4 != 0 || opt_len % 4 != 0 {
                return Err(ParseError::new(ParseErrorKind::BadOptionsTemplate, start));
            }
            let scope_count = scope_len / 4;
            let total = scope_count + opt_len / 4;
            if total > limits.max_template_fields {
                return Err(ParseError::new(ParseErrorKind::BadFieldCount, start));
            }
            let mut body = cur.sub(scope_len + opt_len)?;
            let fields = read_fields(&mut body, version, total, limits)?;
            Template::build(id, Kind::Options { scope_count }, fields, version, limits, start)
                .map(TemplateRecord::Defined)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lim() -> Limits {
        Limits::default()
    }

    #[test]
    fn ordinary_template_with_enterprise_field() {
        // id 300, 2 fields: (IE 8 len 4), (enterprise bit | IE 5, len 2, PEN 0)
        let bytes = [0x01, 0x2c, 0, 2, 0, 8, 0, 4, 0x80, 5, 0, 2, 0, 0, 0, 0];
        let mut c = Cursor::new(&bytes, 0);
        let TemplateRecord::Defined(t) = parse_template_record(&mut c, Version::Ipfix, &lim()).unwrap() else {
            panic!("expected template");
        };
        assert_eq!(t.fields[1], FieldSpec { ie: 5, enterprise: Some(0), length: 2 });
        assert_eq!(t.slots, vec![Slot::SrcAddr4, Slot::Skip]);
        assert_eq!(t.fixed_len, Some(6));
        assert_eq!(c.remaining(), 0);
    }

    #[test]
    fn enterprise_bit_is_not_special_in_v9() {
        let bytes = [0x01, 0x2c, 0, 1, 0x80, 5, 0, 2];
        let mut c = Cursor::new(&bytes, 0);
        let TemplateRecord::Defined(t) = parse_template_record(&mut c, Version::NetflowV9, &lim()).unwrap() else {
            panic!("expected template");
        };
        assert_eq!(t.fields[0].ie, 0x8005);
        assert_eq!(t.fields[0].enterprise, None);
    }

    #[test]
    fn zero_count_is_withdrawal_and_small_id_rejected() {
        let mut c = Cursor::new(&[0x01, 0x2c, 0, 0], 0);
        assert!(matches!(parse_template_record(&mut c, Version::Ipfix, &lim()), Ok(TemplateRecord::Withdrawal)));
        let mut c = Cursor::new(&[0, 2, 0, 0], 0);
        assert!(matches!(parse_template_record(&mut c, Version::Ipfix, &lim()), Ok(TemplateRecord::Withdrawal)));
        let mut c = Cursor::new(&[0, 9, 0, 1, 0, 8, 0, 4], 0);
        assert_eq!(parse_template_record(&mut c, Version::Ipfix, &lim()).unwrap_err().kind, ParseErrorKind::BadTemplateId);
    }

    #[test]
    fn huge_field_count_does_not_allocate() {
        let bytes = [0x01, 0x2c, 0xff, 0xff, 0, 8, 0, 4];
        let mut c = Cursor::new(&bytes, 0);
        assert_eq!(parse_template_record(&mut c, Version::Ipfix, &lim()).unwrap_err().kind, ParseErrorKind::BadFieldCount);
        let small = Limits { max_template_fields: 70_000, ..Limits::default() };
        let mut c = Cursor::new(&bytes, 0);
        assert_eq!(parse_template_record(&mut c, Version::Ipfix, &small).unwrap_err().kind, ParseErrorKind::Truncated);
    }

    #[test]
    fn zero_progress_layout_rejected() {
        let bytes = [0x01, 0x2c, 0, 1, 0, 8, 0, 0];
        let mut c = Cursor::new(&bytes, 0);
        assert_eq!(parse_template_record(&mut c, Version::Ipfix, &lim()).unwrap_err().kind, ParseErrorKind::ZeroLengthLayout);
    }

    #[test]
    fn variable_length_only_in_ipfix() {
        let bytes = [0x01, 0x2c, 0, 1, 0, 8, 0xff, 0xff];
        let mut c = Cursor::new(&bytes, 0);
        let TemplateRecord::Defined(t) = parse_template_record(&mut c, Version::Ipfix, &lim()).unwrap() else {
            panic!("template");
        };
        assert_eq!((t.min_len, t.fixed_len), (1, None));
        let mut c = Cursor::new(&bytes, 0);
        assert_eq!(parse_template_record(&mut c, Version::NetflowV9, &lim()).unwrap_err().kind, ParseErrorKind::BadFieldLength);
    }

    #[test]
    fn ipfix_options_scope_rules() {
        // id 400, total 2, scope 1: scope IE 149 len 4, option IE 34 len 4
        let ok = [0x01, 0x90, 0, 2, 0, 1, 0, 149, 0, 4, 0, 34, 0, 4];
        let mut c = Cursor::new(&ok, 0);
        let TemplateRecord::Defined(t) = parse_options_record(&mut c, Version::Ipfix, &lim()).unwrap() else {
            panic!("template");
        };
        assert_eq!(t.kind, Kind::Options { scope_count: 1 });
        assert_eq!(t.slots, vec![Slot::Scope, Slot::Sampling(34)]);
        let zero_scope = [0x01, 0x90, 0, 2, 0, 0, 0, 149, 0, 4, 0, 34, 0, 4];
        let mut c = Cursor::new(&zero_scope, 0);
        assert_eq!(parse_options_record(&mut c, Version::Ipfix, &lim()).unwrap_err().kind, ParseErrorKind::BadOptionsTemplate);
        let scope_gt_total = [0x01, 0x90, 0, 1, 0, 2, 0, 149, 0, 4];
        let mut c = Cursor::new(&scope_gt_total, 0);
        assert_eq!(parse_options_record(&mut c, Version::Ipfix, &lim()).unwrap_err().kind, ParseErrorKind::BadOptionsTemplate);
    }

    #[test]
    fn ipfix_options_enterprise_normalised_like_ordinary() {
        // scope field with enterprise bit set must lose the bit, exactly as in ordinary templates.
        let b = [0x01, 0x90, 0, 1, 0, 1, 0x80, 7, 0, 4, 0, 0, 0, 9];
        let mut c = Cursor::new(&b, 0);
        let TemplateRecord::Defined(t) = parse_options_record(&mut c, Version::Ipfix, &lim()).unwrap() else {
            panic!("template");
        };
        assert_eq!(t.fields[0], FieldSpec { ie: 7, enterprise: Some(9), length: 4 });
    }

    #[test]
    fn v9_options_lengths_are_descriptor_bytes() {
        // id 400, scope_len 4, opt_len 4; scope type 1 len 4; option type 34 len 4
        let ok = [0x01, 0x90, 0, 4, 0, 4, 0, 1, 0, 4, 0, 34, 0, 4];
        let mut c = Cursor::new(&ok, 0);
        let TemplateRecord::Defined(t) = parse_options_record(&mut c, Version::NetflowV9, &lim()).unwrap() else {
            panic!("template");
        };
        assert_eq!(t.kind, Kind::Options { scope_count: 1 });
        for bad in [[0x01u8, 0x90, 0, 3, 0, 4], [0x01, 0x90, 0, 4, 0, 5], [0x01, 0x90, 0, 0, 0, 4]] {
            let mut data = bad.to_vec();
            data.extend_from_slice(&[0; 16]);
            let mut c = Cursor::new(&data, 0);
            assert_eq!(
                parse_options_record(&mut c, Version::NetflowV9, &lim()).unwrap_err().kind,
                ParseErrorKind::BadOptionsTemplate
            );
        }
        // lengths that do not fit
        let short = [0x01, 0x90, 0, 4, 0, 40, 0, 1, 0, 4];
        let mut c = Cursor::new(&short, 0);
        assert_eq!(parse_options_record(&mut c, Version::NetflowV9, &lim()).unwrap_err().kind, ParseErrorKind::Truncated);
    }

    #[test]
    fn identical_layouts_compare_equal() {
        let f = vec![FieldSpec { ie: 8, enterprise: None, length: 4 }];
        let a = Template::build(300, Kind::Data, f.clone(), Version::Ipfix, &lim(), 0).unwrap();
        let b = Template::build(300, Kind::Data, f, Version::Ipfix, &lim(), 0).unwrap();
        assert!(a.same_layout(&b));
        assert!(a.cost() > 0);
    }
}
