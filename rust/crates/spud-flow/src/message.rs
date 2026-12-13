//! Pure, panic-free IPFIX and NetFlow v9 message parsing.
//!
//! [`parse_datagram`] reads one datagram against a read-only view of the template cache and returns
//! everything it learned (staged template definitions, decoded records, counts) without mutating
//! anything. The caller commits the staged state only when parsing succeeded, which makes a
//! structurally malformed datagram atomic: no cache change, no output.

use crate::config::{Limits, MAX_UDP_PAYLOAD};
use crate::cursor::Cursor;
use crate::decode::{Budget, Decoded, Draft, OptionsDraft, decode_data_set};
use crate::error::{ParseError, ParseErrorKind};
use crate::model::Version;
use crate::template::{Template, TemplateRecord, parse_options_record, parse_template_record};

/// IPFIX header length.
pub const IPFIX_HEADER_LEN: usize = 16;
/// NetFlow v9 header length.
pub const V9_HEADER_LEN: usize = 20;

/// Fields of the message header the collector uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Protocol version.
    pub version: Version,
    /// Sequence number as exported.
    pub sequence: u32,
    /// Observation domain / source id.
    pub domain: u32,
    /// Export time, Unix seconds.
    pub export_secs: u32,
    /// v9 system uptime in milliseconds.
    pub uptime_ms: Option<u32>,
    /// v9 header record Count (not a byte length).
    pub count: Option<u16>,
    /// Header length in bytes.
    pub header_len: usize,
}

/// Read-only access to templates already cached for a stream.
pub trait TemplateSource {
    /// A live (non-expired) template.
    fn template(&self, id: u16) -> Option<&Template>;
}

/// A source with no templates.
pub struct NoTemplates;

impl TemplateSource for NoTemplates {
    fn template(&self, _id: u16) -> Option<&Template> {
        None
    }
}

/// Everything a successfully parsed datagram yields.
#[derive(Debug)]
pub struct Parsed {
    /// Header.
    pub header: Header,
    /// Template definitions to commit (last definition of an id wins).
    pub staged: Vec<Template>,
    /// Traffic records.
    pub flows: Vec<Draft>,
    /// Options Data records with the options template id that described them.
    pub options: Vec<(u16, OptionsDraft)>,
    /// Data and Options Data records delimited (the IPFIX sequence unit count when exact).
    pub data_records: u32,
    /// Data Sets skipped because their template was not cached.
    pub unknown_template_sets: u32,
    /// Reserved Set ids skipped.
    pub unsupported_sets: u32,
    /// Zero-field template records ignored.
    pub withdrawals_ignored: u32,
    /// v9 Count disagreed with the number of records decoded.
    pub count_mismatch: bool,
}

/// Parse and validate just the header. IPFIX length must equal the datagram length.
pub fn parse_header(payload: &[u8]) -> Result<Header, ParseError> {
    let mut c = Cursor::new(payload, 0);
    let ver = c.u16()?;
    match Version::from_wire(ver) {
        None => Err(ParseError::new(ParseErrorKind::UnsupportedVersion, 0)),
        Some(Version::Ipfix) => {
            let len = usize::from(c.u16()?);
            if len < IPFIX_HEADER_LEN || len != payload.len() {
                return Err(ParseError::new(ParseErrorKind::BadMessageLength, 2));
            }
            let export_secs = c.u32()?;
            let sequence = c.u32()?;
            let domain = c.u32()?;
            Ok(Header {
                version: Version::Ipfix,
                sequence,
                domain,
                export_secs,
                uptime_ms: None,
                count: None,
                header_len: IPFIX_HEADER_LEN,
            })
        }
        Some(Version::NetflowV9) => {
            let count = c.u16()?;
            let uptime = c.u32()?;
            let export_secs = c.u32()?;
            let sequence = c.u32()?;
            let domain = c.u32()?;
            Ok(Header {
                version: Version::NetflowV9,
                sequence,
                domain,
                export_secs,
                uptime_ms: Some(uptime),
                count: Some(count),
                header_len: V9_HEADER_LEN,
            })
        }
    }
}

fn template_set_ids(version: Version) -> (u16, u16) {
    match version {
        Version::Ipfix => (2, 3),
        Version::NetflowV9 => (0, 1),
    }
}

/// Parse one datagram. Pure: reads `existing`, mutates nothing.
pub fn parse_datagram(
    payload: &[u8],
    existing: &dyn TemplateSource,
    limits: &Limits,
) -> Result<Parsed, ParseError> {
    // This public entry point can also be called without the collector's admission checks.
    let cap = limits.max_datagram.min(MAX_UDP_PAYLOAD);
    if payload.len() > cap {
        return Err(ParseError::new(ParseErrorKind::Oversized, cap));
    }
    let header = parse_header(payload)?;
    let version = header.version;
    let (tpl_id, opt_id) = template_set_ids(version);
    let mut cur = Cursor::new(payload, 0);
    cur.skip(header.header_len)?;
    let mut out = Parsed {
        header,
        staged: Vec::new(),
        flows: Vec::new(),
        options: Vec::new(),
        data_records: 0,
        unknown_template_sets: 0,
        unsupported_sets: 0,
        withdrawals_ignored: 0,
        count_mismatch: false,
    };
    let mut sets = 0usize;
    let mut defs = 0usize;
    let mut template_records = 0u32;
    let mut budget = Budget::default();

    while cur.remaining() >= 4 {
        let set_start = cur.offset();
        let set_id = cur.u16()?;
        let set_len = usize::from(cur.u16()?);
        if set_len < 4 || set_len - 4 > cur.remaining() {
            return Err(ParseError::new(ParseErrorKind::BadSetLength, set_start));
        }
        sets += 1;
        if sets > limits.max_sets {
            return Err(ParseError::new(ParseErrorKind::TooManySets, set_start));
        }
        let mut body = cur.sub(set_len - 4)?;
        if set_id == tpl_id || set_id == opt_id {
            while body.remaining() >= 4 {
                defs += 1;
                if defs > limits.max_template_defs_per_datagram {
                    return Err(body.err(ParseErrorKind::TooManyTemplates));
                }
                template_records = template_records.saturating_add(1);
                let rec = if set_id == tpl_id {
                    parse_template_record(&mut body, version, limits)?
                } else {
                    parse_options_record(&mut body, version, limits)?
                };
                match rec {
                    TemplateRecord::Withdrawal => {
                        out.withdrawals_ignored = out.withdrawals_ignored.saturating_add(1);
                    }
                    TemplateRecord::Defined(t) => stage(&mut out.staged, t),
                }
            }
            let tail = body.peek_rest();
            if tail.iter().any(|b| *b != 0) {
                return Err(body.err(ParseErrorKind::TrailingBytes));
            }
        } else if set_id >= 256 {
            let found = out.staged.iter().rev().find(|t| t.id == set_id).or_else(|| existing.template(set_id));
            match found {
                None => out.unknown_template_sets = out.unknown_template_sets.saturating_add(1),
                Some(tpl) => {
                    let tid = tpl.id;
                    match decode_data_set(tpl, &mut body, version, limits, &mut budget)? {
                        Decoded::Flows(f) => {
                            out.data_records = out.data_records.saturating_add(u32::try_from(f.len()).unwrap_or(u32::MAX));
                            out.flows.extend(f);
                        }
                        Decoded::Options(o) => {
                            out.data_records = out.data_records.saturating_add(u32::try_from(o.len()).unwrap_or(u32::MAX));
                            out.options.extend(o.into_iter().map(|d| (tid, d)));
                        }
                    }
                }
            }
        } else {
            out.unsupported_sets = out.unsupported_sets.saturating_add(1);
        }
    }
    let tail = cur.peek_rest();
    if tail.iter().any(|b| *b != 0) {
        return Err(cur.err(ParseErrorKind::TrailingBytes));
    }
    if let Some(count) = header.count
        && out.unknown_template_sets == 0
        && out.unsupported_sets == 0
    {
        let decoded = u64::from(template_records) + u64::from(out.data_records);
        out.count_mismatch = decoded != u64::from(count);
    }
    Ok(out)
}

fn stage(staged: &mut Vec<Template>, t: Template) {
    match staged.iter_mut().find(|x| x.id == t.id) {
        Some(slot) => *slot = t,
        None => staged.push(t),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipfix_header(len: usize, seq: u32, domain: u32) -> Vec<u8> {
        let mut v = vec![0, 10];
        v.extend_from_slice(&(len as u16).to_be_bytes());
        v.extend_from_slice(&1_793_580_000u32.to_be_bytes());
        v.extend_from_slice(&seq.to_be_bytes());
        v.extend_from_slice(&domain.to_be_bytes());
        v
    }

    fn msg(sets: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = sets.concat();
        let mut m = ipfix_header(16 + body.len(), 1, 1);
        m.extend_from_slice(&body);
        m
    }

    fn set(id: u16, body: &[u8]) -> Vec<u8> {
        let mut s = id.to_be_bytes().to_vec();
        s.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        s.extend_from_slice(body);
        s
    }

    #[test]
    fn header_checks() {
        assert_eq!(parse_header(&[]).unwrap_err().kind, ParseErrorKind::Truncated);
        assert_eq!(parse_header(&[0, 5, 0, 0]).unwrap_err().kind, ParseErrorKind::UnsupportedVersion);
        let mut m = ipfix_header(16, 1, 1);
        assert_eq!(parse_header(&m).unwrap().sequence, 1);
        m.push(0); // appended byte beyond declared length
        assert_eq!(parse_header(&m).unwrap_err().kind, ParseErrorKind::BadMessageLength);
        let short = ipfix_header(12, 1, 1);
        assert_eq!(parse_header(&short).unwrap_err().kind, ParseErrorKind::BadMessageLength);
        assert!(parse_header(ipfix_header(16, 1, 1).get(..10).unwrap()).is_err());
    }

    #[test]
    fn direct_parser_keeps_the_udp_ceiling_even_with_unvalidated_limits() {
        let limits = Limits { max_datagram: usize::MAX, ..Limits::default() };
        let bytes = vec![0; MAX_UDP_PAYLOAD + 1];
        let err = parse_datagram(&bytes, &NoTemplates, &limits).err();
        assert_eq!(err, Some(ParseError::new(ParseErrorKind::Oversized, MAX_UDP_PAYLOAD)));
        assert_eq!(err.map(|e| e.kind.reason()), Some(crate::Reason::Oversized));
        assert_eq!(err.map(|e| e.kind.code()), Some("oversized"));
    }

    #[test]
    fn set_extents_are_checked() {
        let mut m = ipfix_header(16 + 4, 1, 1);
        m.extend_from_slice(&[1, 0, 0, 200]); // set claims 200 bytes
        assert_eq!(parse_datagram(&m, &NoTemplates, &Limits::default()).unwrap_err().kind, ParseErrorKind::BadSetLength);
        let mut m = ipfix_header(16 + 4, 1, 1);
        m.extend_from_slice(&[1, 0, 0, 2]); // set shorter than its own header
        assert_eq!(parse_datagram(&m, &NoTemplates, &Limits::default()).unwrap_err().kind, ParseErrorKind::BadSetLength);
    }

    #[test]
    fn unknown_template_and_reserved_sets_are_skipped_not_fatal() {
        let m = msg(&[set(300, &[0; 8]), set(77, &[1, 2, 3, 4])]);
        let p = parse_datagram(&m, &NoTemplates, &Limits::default()).unwrap();
        assert_eq!((p.unknown_template_sets, p.unsupported_sets, p.data_records), (1, 1, 0));
    }

    #[test]
    fn set_count_budget() {
        let sets: Vec<Vec<u8>> = (0..5).map(|_| set(300, &[])).collect();
        let m = msg(&sets);
        let l = Limits { max_sets: 4, ..Limits::default() };
        assert_eq!(parse_datagram(&m, &NoTemplates, &l).unwrap_err().kind, ParseErrorKind::TooManySets);
    }

    #[test]
    fn template_def_budget_and_withdrawal() {
        let rec = [1u8, 44, 0, 1, 0, 8, 0, 4];
        let body: Vec<u8> = (0..3).flat_map(|_| rec).collect();
        let m = msg(&[set(2, &body)]);
        let l = Limits { max_template_defs_per_datagram: 2, ..Limits::default() };
        assert_eq!(parse_datagram(&m, &NoTemplates, &l).unwrap_err().kind, ParseErrorKind::TooManyTemplates);
        let wd = msg(&[set(2, &[1, 44, 0, 0])]);
        let p = parse_datagram(&wd, &NoTemplates, &Limits::default()).unwrap();
        assert_eq!((p.withdrawals_ignored, p.staged.len()), (1, 0));
    }

    #[test]
    fn later_template_in_same_message_serves_later_data_set() {
        let t = set(2, &[1, 44, 0, 1, 0, 1, 0, 4]);
        let d = set(300, &[0, 0, 1, 0]);
        let p = parse_datagram(&msg(&[t, d]), &NoTemplates, &Limits::default()).unwrap();
        assert_eq!((p.staged.len(), p.flows.len(), p.data_records), (1, 1, 1));
        assert_eq!(p.flows.first().map(|f| f.bytes), Some(256));
    }

    #[test]
    fn data_set_before_its_template_is_not_revisited() {
        let t = set(2, &[1, 44, 0, 1, 0, 1, 0, 4]);
        let d = set(300, &[0, 0, 1, 0]);
        let p = parse_datagram(&msg(&[d, t]), &NoTemplates, &Limits::default()).unwrap();
        assert_eq!((p.staged.len(), p.flows.len(), p.unknown_template_sets), (1, 0, 1));
    }

    #[test]
    fn malformed_late_set_fails_the_whole_datagram() {
        let t = set(2, &[1, 44, 0, 1, 0, 1, 0, 4]);
        let bad = set(300, &[0, 0, 1, 0, 9]); // non-zero trailing byte
        let r = parse_datagram(&msg(&[t, bad]), &NoTemplates, &Limits::default());
        assert_eq!(r.unwrap_err().kind, ParseErrorKind::TrailingBytes);
    }

    #[test]
    fn v9_count_is_records_not_bytes() {
        // header: version 9, count 1, uptime, secs, seq, source id
        let mut m = vec![0, 9, 0, 1];
        m.extend_from_slice(&[0, 0, 0, 100, 0x6b, 0xd0, 0x1c, 0x60, 0, 0, 0, 7, 0, 0, 0, 5]);
        m.extend_from_slice(&set(0, &[1, 44, 0, 1, 0, 1, 0, 4]));
        let p = parse_datagram(&m, &NoTemplates, &Limits::default()).unwrap();
        assert_eq!((p.header.sequence, p.header.domain, p.count_mismatch), (7, 5, false));
        if let Some(b) = m.get_mut(3) {
            *b = 9;
        }
        let p = parse_datagram(&m, &NoTemplates, &Limits::default()).unwrap();
        assert!(p.count_mismatch);
    }

    #[test]
    fn short_zero_tail_after_last_set_is_tolerated_but_nonzero_is_not() {
        let mut m = msg(&[set(77, &[1, 2, 3, 4])]);
        m.extend_from_slice(&[0, 0]);
        let n = m.len() as u16;
        if let Some(s) = m.get_mut(2..4) {
            s.copy_from_slice(&n.to_be_bytes());
        }
        assert!(parse_datagram(&m, &NoTemplates, &Limits::default()).is_ok());
        m.pop();
        m.push(1);
        assert_eq!(parse_datagram(&m, &NoTemplates, &Limits::default()).unwrap_err().kind, ParseErrorKind::TrailingBytes);
    }
}
