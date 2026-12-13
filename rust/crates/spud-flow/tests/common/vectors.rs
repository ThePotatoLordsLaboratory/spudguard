#![allow(dead_code)]

//! Independent, byte-accurate test vectors for IPFIX (RFC 7011) and
//! NetFlow v9 (RFC 3954) Export Packets.
//!
//! Information Element identifiers come from the IPFIX Information Model
//! (RFC 7012). NetFlow v9 uses the same numbering for the field types used
//! here (RFC 3954 section 8).
//!
//! This module uses only the Rust standard library and deliberately does not
//! import or call any parser code: it is the independent "golden" side of the
//! tests.
//!
//! All multi-byte integers are big endian, as required by both RFCs. Builders
//! that emit a complete message compute the header Length field from the bytes
//! actually written. The `malformed_*` builders do the opposite on purpose;
//! each says which invariant it breaks.
//!
//! No Set padding is added. Both protocols allow padding, but a collector
//! must rely on the Template to find record boundaries anyway, so omitting it
//! keeps the vectors minimal and unambiguous.

use std::net::{Ipv4Addr, Ipv6Addr};

// ---------------------------------------------------------------------------
// IPFIX constants (RFC 7011)
// ---------------------------------------------------------------------------

/// IPFIX Version Number, always 10 (RFC 7011 section 3.1).
pub const IPFIX_VERSION: u16 = 10;

/// Size of the IPFIX Message Header in octets (RFC 7011 section 3.1).
pub const IPFIX_HEADER_LEN: usize = 16;

/// Set ID reserved for Template Sets (RFC 7011 section 3.3).
pub const IPFIX_SET_ID_TEMPLATE: u16 = 2;

/// Set ID reserved for Options Template Sets (RFC 7011 section 3.3).
pub const IPFIX_SET_ID_OPTIONS_TEMPLATE: u16 = 3;

/// Lowest Set ID usable for Data Sets; it is the Template ID
/// (RFC 7011 section 3.3).
pub const IPFIX_MIN_DATA_SET_ID: u16 = 256;

/// Lowest legal Template ID (RFC 7011 section 3.4.1).
pub const IPFIX_MIN_TEMPLATE_ID: u16 = 256;

/// Fixed template IDs used by the sample vectors.
pub const IPFIX_TEMPLATE_ID_IPV4: u16 = 256;
pub const IPFIX_TEMPLATE_ID_IPV6: u16 = 257;
pub const IPFIX_TEMPLATE_ID_OPTIONS: u16 = 258;
pub const IPFIX_TEMPLATE_ID_VARLEN: u16 = 259;
pub const IPFIX_TEMPLATE_ID_ENTERPRISE: u16 = 260;

// ---------------------------------------------------------------------------
// NetFlow v9 constants (RFC 3954)
// ---------------------------------------------------------------------------

/// NetFlow v9 Version Number (RFC 3954 section 5.1).
pub const NETFLOW9_VERSION: u16 = 9;

/// Size of the NetFlow v9 Packet Header in octets (RFC 3954 section 5.1).
pub const NETFLOW9_HEADER_LEN: usize = 20;

/// FlowSet ID reserved for Template Flowsets (RFC 3954 section 5.2).
pub const NETFLOW9_FLOWSET_ID_TEMPLATE: u16 = 0;

/// FlowSet ID reserved for Options Template Flowsets (RFC 3954 section 5.4).
pub const NETFLOW9_FLOWSET_ID_OPTIONS_TEMPLATE: u16 = 1;

/// Lowest FlowSet ID usable for Data Flowsets; it is the Template ID
/// (RFC 3954 section 5.3).
pub const NETFLOW9_MIN_DATA_FLOWSET_ID: u16 = 256;

/// Template ID used by the sample NetFlow v9 vectors.
pub const NETFLOW9_TEMPLATE_ID_IPV4: u16 = 300;

// ---------------------------------------------------------------------------
// Information Element / field type identifiers (RFC 7012, RFC 3954 section 8)
// ---------------------------------------------------------------------------

/// octetDeltaCount, unsigned64 (IPFIX); IN_BYTES (NetFlow v9).
pub const IE_OCTET_DELTA_COUNT: u16 = 1;

/// packetDeltaCount, unsigned64 (IPFIX); IN_PKTS (NetFlow v9).
pub const IE_PACKET_DELTA_COUNT: u16 = 2;

/// protocolIdentifier, unsigned8.
pub const IE_PROTOCOL_IDENTIFIER: u16 = 4;

/// sourceTransportPort, unsigned16.
pub const IE_SOURCE_TRANSPORT_PORT: u16 = 7;

/// sourceIPv4Address, ipv4Address.
pub const IE_SOURCE_IPV4_ADDRESS: u16 = 8;

/// destinationTransportPort, unsigned16.
pub const IE_DESTINATION_TRANSPORT_PORT: u16 = 11;

/// destinationIPv4Address, ipv4Address.
pub const IE_DESTINATION_IPV4_ADDRESS: u16 = 12;

/// flowEndSysUpTime, unsigned32; NetFlow v9 LAST_SWITCHED.
pub const IE_FLOW_END_SYS_UP_TIME: u16 = 21;

/// flowStartSysUpTime, unsigned32; NetFlow v9 FIRST_SWITCHED.
pub const IE_FLOW_START_SYS_UP_TIME: u16 = 22;

/// sourceIPv6Address, ipv6Address.
pub const IE_SOURCE_IPV6_ADDRESS: u16 = 27;

/// destinationIPv6Address, ipv6Address.
pub const IE_DESTINATION_IPV6_ADDRESS: u16 = 28;

/// exportedOctetTotalCount, unsigned64.
pub const IE_EXPORTED_OCTET_TOTAL_COUNT: u16 = 40;

/// interfaceName, string, variable length.
pub const IE_INTERFACE_NAME: u16 = 82;

/// observationDomainId, unsigned32 (valid as an Options scope field).
pub const IE_OBSERVATION_DOMAIN_ID: u16 = 149;

/// flowStartMilliseconds, dateTimeMilliseconds.
pub const IE_FLOW_START_MILLISECONDS: u16 = 152;

/// flowEndMilliseconds, dateTimeMilliseconds.
pub const IE_FLOW_END_MILLISECONDS: u16 = 153;

/// Field Length value marking a variable-length Information Element
/// (RFC 7011 sections 3.2 and 7).
pub const IE_VARIABLE_LENGTH: u16 = 0xFFFF;

// ---------------------------------------------------------------------------
// Record sizes
// ---------------------------------------------------------------------------

/// 4 + 4 + 2 + 2 + 1 + 8 + 8 + 8 + 8.
pub const IPFIX_IPV4_RECORD_LEN: usize = 45;

/// 16 + 16 + 2 + 2 + 1 + 8 + 8 + 8 + 8.
pub const IPFIX_IPV6_RECORD_LEN: usize = 69;

/// 8 + 8 + 1 + 2 + 4 + 2 + 4 + 4 + 4.
pub const NETFLOW9_IPV4_RECORD_LEN: usize = 37;

// Sample metadata used by the complete-message builders.
const SAMPLE_EXPORT_TIME: u32 = 1_700_000_000;
const SAMPLE_OBSERVATION_DOMAIN_ID: u32 = 1;

// ---------------------------------------------------------------------------
// Field Specifier / encoding helpers
// ---------------------------------------------------------------------------

/// One IPFIX Field Specifier (RFC 7011 section 3.2).
///
/// NetFlow v9 has a plain two-byte Field Type with no enterprise bit
/// (RFC 3954 section 5.2), so the same struct is reused there with
/// `enterprise_number: None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    /// Information Element identifier (RFC 7012).
    pub ie: u16,
    /// Field Length in octets; 0xFFFF means variable length
    /// (RFC 7011 sections 3.2 and 7).
    pub length: u16,
    /// `Some(pen)` sets the enterprise bit and appends the Enterprise Number
    /// (RFC 7011 section 3.2).
    pub enterprise_number: Option<u32>,
}

impl FieldSpec {
    /// A regular Field Specifier: IE ID followed by Field Length
    /// (RFC 7011 section 3.2).
    pub const fn new(ie: u16, length: u16) -> Self {
        Self {
            ie,
            length,
            enterprise_number: None,
        }
    }

    /// An enterprise-specific Field Specifier: bit 15 of the IE ID is set,
    /// then the Field Length, then the Enterprise Number
    /// (RFC 7011 section 3.2).
    pub const fn enterprise(ie: u16, length: u16, enterprise_number: u32) -> Self {
        Self {
            ie,
            length,
            enterprise_number: Some(enterprise_number),
        }
    }

    fn encoded_len(&self) -> usize {
        if self.enterprise_number.is_some() {
            8
        } else {
            4
        }
    }

    fn encode_ipfix(&self, out: &mut Vec<u8>) {
        let ie = if self.enterprise_number.is_some() {
            self.ie | 0x8000
        } else {
            self.ie
        };
        push_u16(out, ie);
        push_u16(out, self.length);
        if let Some(pen) = self.enterprise_number {
            push_u32(out, pen);
        }
    }

    fn encode_netflow9(&self, out: &mut Vec<u8>) {
        assert!(
            self.enterprise_number.is_none(),
            "NetFlow v9 Field Types have no enterprise bit (RFC 3954 section 5.2)"
        );
        push_u16(out, self.ie);
        push_u16(out, self.length);
    }
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

// ---------------------------------------------------------------------------
// Generic IPFIX builders
// ---------------------------------------------------------------------------

/// Builds the 16-byte IPFIX Message Header (RFC 7011 section 3.1).
///
/// `length` is written verbatim into the Length field; it must count the
/// header plus every Set. Use [`ipfix_message`] when the length should be
/// computed from the payload.
pub fn ipfix_header(
    length: u16,
    export_time: u32,
    sequence_number: u32,
    observation_domain_id: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(IPFIX_HEADER_LEN);
    push_u16(&mut out, IPFIX_VERSION);
    push_u16(&mut out, length);
    push_u32(&mut out, export_time);
    push_u32(&mut out, sequence_number);
    push_u32(&mut out, observation_domain_id);
    debug_assert_eq!(out.len(), IPFIX_HEADER_LEN);
    out
}

/// Builds a complete IPFIX Message: header plus the given Sets, with the
/// Length field computed from the actual bytes (RFC 7011 section 3.1).
///
/// The Sequence Number is the count of Data Records exported before this
/// message (RFC 7011 section 3.1), so it is supplied by the caller.
pub fn ipfix_message(
    export_time: u32,
    sequence_number: u32,
    observation_domain_id: u32,
    sets: &[Vec<u8>],
) -> Vec<u8> {
    let body_len: usize = sets.iter().map(Vec::len).sum();
    let total = IPFIX_HEADER_LEN + body_len;
    assert!(
        total <= u16::MAX as usize,
        "IPFIX Message exceeds the 16-bit Length field"
    );
    let mut out = ipfix_header(
        total as u16,
        export_time,
        sequence_number,
        observation_domain_id,
    );
    for set in sets {
        out.extend_from_slice(set);
    }
    out
}

/// Builds one Set with a Length computed from the payload
/// (RFC 7011 section 3.3).
pub fn ipfix_set(set_id: u16, payload: &[u8]) -> Vec<u8> {
    let length = 4 + payload.len();
    assert!(
        length <= u16::MAX as usize,
        "Set exceeds the 16-bit Length field"
    );
    ipfix_raw_set(set_id, length as u16, payload)
}

/// Builds one Set with an arbitrary declared Length, for malformed vectors
/// (RFC 7011 section 3.3).
pub fn ipfix_raw_set(set_id: u16, declared_length: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    push_u16(&mut out, set_id);
    push_u16(&mut out, declared_length);
    out.extend_from_slice(payload);
    out
}

/// Builds a Template Set (Set ID 2) holding exactly one Template Record
/// (RFC 7011 sections 3.4 and 3.4.1).
pub fn ipfix_template_set(template_id: u16, fields: &[FieldSpec]) -> Vec<u8> {
    assert!(
        template_id >= IPFIX_MIN_TEMPLATE_ID,
        "Template IDs below 256 are reserved (RFC 7011 section 3.4.1)"
    );
    let mut record = Vec::with_capacity(
        4 + fields
            .iter()
            .map(FieldSpec::encoded_len)
            .sum::<usize>(),
    );
    push_u16(&mut record, template_id);
    push_u16(&mut record, fields.len() as u16);
    for field in fields {
        field.encode_ipfix(&mut record);
    }
    ipfix_set(IPFIX_SET_ID_TEMPLATE, &record)
}

/// Builds an Options Template Set (Set ID 3) holding one Options Template
/// Record (RFC 7011 section 3.4.2).
///
/// Field Count includes the scope fields; Scope Field Count counts only the
/// leading scope fields (RFC 7011 section 3.4.2).
pub fn ipfix_options_template_set(
    template_id: u16,
    scope_fields: &[FieldSpec],
    option_fields: &[FieldSpec],
) -> Vec<u8> {
    assert!(
        template_id >= IPFIX_MIN_TEMPLATE_ID,
        "Template IDs below 256 are reserved (RFC 7011 section 3.4.1)"
    );
    assert!(
        !scope_fields.is_empty(),
        "an Options Template needs at least one scope field (RFC 7011 section 3.4.2)"
    );
    let field_count = scope_fields.len() + option_fields.len();
    let mut record = Vec::new();
    push_u16(&mut record, template_id);
    push_u16(&mut record, field_count as u16);
    push_u16(&mut record, scope_fields.len() as u16);
    for field in scope_fields {
        field.encode_ipfix(&mut record);
    }
    for field in option_fields {
        field.encode_ipfix(&mut record);
    }
    ipfix_set(IPFIX_SET_ID_OPTIONS_TEMPLATE, &record)
}

/// Builds a Data Set whose Set ID is the Template ID
/// (RFC 7011 sections 3.3 and 3.5).
///
/// `records` must already be encoded in the field order of that Template.
pub fn ipfix_data_set(template_id: u16, records: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = Vec::new();
    for record in records {
        payload.extend_from_slice(record);
    }
    ipfix_set(template_id, &payload)
}

// ---------------------------------------------------------------------------
// IPv4 flow: IPFIX
// ---------------------------------------------------------------------------

/// Field list of the sample IPv4 flow record, in wire order: addresses,
/// ports, protocol, octet/packet counts and millisecond timestamps
/// (RFC 7012 IEs encoded per RFC 7011 section 3.2).
pub fn ipfix_ipv4_flow_fields() -> Vec<FieldSpec> {
    vec![
        FieldSpec::new(IE_SOURCE_IPV4_ADDRESS, 4),
        FieldSpec::new(IE_DESTINATION_IPV4_ADDRESS, 4),
        FieldSpec::new(IE_SOURCE_TRANSPORT_PORT, 2),
        FieldSpec::new(IE_DESTINATION_TRANSPORT_PORT, 2),
        FieldSpec::new(IE_PROTOCOL_IDENTIFIER, 1),
        FieldSpec::new(IE_OCTET_DELTA_COUNT, 8),
        FieldSpec::new(IE_PACKET_DELTA_COUNT, 8),
        FieldSpec::new(IE_FLOW_START_MILLISECONDS, 8),
        FieldSpec::new(IE_FLOW_END_MILLISECONDS, 8),
    ]
}

/// Template Set with Template ID 256 describing the IPv4 flow record
/// (RFC 7011 section 3.4.1).
pub fn ipfix_ipv4_flow_template_set() -> Vec<u8> {
    ipfix_template_set(IPFIX_TEMPLATE_ID_IPV4, &ipfix_ipv4_flow_fields())
}

/// Encodes one IPv4 flow record matching [`ipfix_ipv4_flow_template_set`]
/// (RFC 7011 section 3.5; IEs from RFC 7012).
pub fn ipfix_ipv4_flow_record(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    protocol: u8,
    octet_count: u64,
    packet_count: u64,
    start_ms: u64,
    end_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(IPFIX_IPV4_RECORD_LEN);
    out.extend_from_slice(&source.octets());
    out.extend_from_slice(&destination.octets());
    push_u16(&mut out, source_port);
    push_u16(&mut out, destination_port);
    out.push(protocol);
    push_u64(&mut out, octet_count);
    push_u64(&mut out, packet_count);
    push_u64(&mut out, start_ms);
    push_u64(&mut out, end_ms);
    debug_assert_eq!(out.len(), IPFIX_IPV4_RECORD_LEN);
    out
}

fn sample_ipv4_flow_record() -> Vec<u8> {
    ipfix_ipv4_flow_record(
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(198, 51, 100, 2),
        49_152,
        443,
        6,
        1_500,
        3,
        1_700_000_000_000,
        1_700_000_001_500,
    )
}

/// Data Set for Template ID 256 holding the given pre-encoded IPv4 flow
/// records (RFC 7011 sections 3.3 and 3.5).
pub fn ipfix_ipv4_flow_data_set(records: &[Vec<u8>]) -> Vec<u8> {
    ipfix_data_set(IPFIX_TEMPLATE_ID_IPV4, records)
}

/// Complete IPFIX Message with the IPv4 Template Set and one sample Data
/// Record, correct Length and the caller's Sequence Number
/// (RFC 7011 sections 3.1 and 3.4).
pub fn ipfix_ipv4_flow_message(sequence_number: u32) -> Vec<u8> {
    let template = ipfix_ipv4_flow_template_set();
    let data = ipfix_ipv4_flow_data_set(&[sample_ipv4_flow_record()]);
    ipfix_message(
        SAMPLE_EXPORT_TIME,
        sequence_number,
        SAMPLE_OBSERVATION_DOMAIN_ID,
        &[template, data],
    )
}

// ---------------------------------------------------------------------------
// IPv6 flow: IPFIX
// ---------------------------------------------------------------------------

/// Field list of the sample IPv6 flow record, in wire order
/// (RFC 7012 IEs encoded per RFC 7011 section 3.2).
pub fn ipfix_ipv6_flow_fields() -> Vec<FieldSpec> {
    vec![
        FieldSpec::new(IE_SOURCE_IPV6_ADDRESS, 16),
        FieldSpec::new(IE_DESTINATION_IPV6_ADDRESS, 16),
        FieldSpec::new(IE_SOURCE_TRANSPORT_PORT, 2),
        FieldSpec::new(IE_DESTINATION_TRANSPORT_PORT, 2),
        FieldSpec::new(IE_PROTOCOL_IDENTIFIER, 1),
        FieldSpec::new(IE_OCTET_DELTA_COUNT, 8),
        FieldSpec::new(IE_PACKET_DELTA_COUNT, 8),
        FieldSpec::new(IE_FLOW_START_MILLISECONDS, 8),
        FieldSpec::new(IE_FLOW_END_MILLISECONDS, 8),
    ]
}

/// Template Set with Template ID 257 describing the IPv6 flow record
/// (RFC 7011 section 3.4.1).
pub fn ipfix_ipv6_flow_template_set() -> Vec<u8> {
    ipfix_template_set(IPFIX_TEMPLATE_ID_IPV6, &ipfix_ipv6_flow_fields())
}

/// Encodes one IPv6 flow record matching [`ipfix_ipv6_flow_template_set`]
/// (RFC 7011 section 3.5; IEs from RFC 7012).
pub fn ipfix_ipv6_flow_record(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    source_port: u16,
    destination_port: u16,
    protocol: u8,
    octet_count: u64,
    packet_count: u64,
    start_ms: u64,
    end_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(IPFIX_IPV6_RECORD_LEN);
    out.extend_from_slice(&source.octets());
    out.extend_from_slice(&destination.octets());
    push_u16(&mut out, source_port);
    push_u16(&mut out, destination_port);
    out.push(protocol);
    push_u64(&mut out, octet_count);
    push_u64(&mut out, packet_count);
    push_u64(&mut out, start_ms);
    push_u64(&mut out, end_ms);
    debug_assert_eq!(out.len(), IPFIX_IPV6_RECORD_LEN);
    out
}

fn sample_ipv6_flow_record() -> Vec<u8> {
    ipfix_ipv6_flow_record(
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2),
        51_000,
        8443,
        17,
        2_400,
        4,
        1_700_000_000_000,
        1_700_000_002_000,
    )
}

/// Data Set for Template ID 257 holding the given pre-encoded IPv6 flow
/// records (RFC 7011 sections 3.3 and 3.5).
pub fn ipfix_ipv6_flow_data_set(records: &[Vec<u8>]) -> Vec<u8> {
    ipfix_data_set(IPFIX_TEMPLATE_ID_IPV6, records)
}

/// Complete IPFIX Message with the IPv6 Template Set and one sample Data
/// Record, correct Length and the caller's Sequence Number
/// (RFC 7011 sections 3.1 and 3.4).
pub fn ipfix_ipv6_flow_message(sequence_number: u32) -> Vec<u8> {
    let template = ipfix_ipv6_flow_template_set();
    let data = ipfix_ipv6_flow_data_set(&[sample_ipv6_flow_record()]);
    ipfix_message(
        SAMPLE_EXPORT_TIME,
        sequence_number,
        SAMPLE_OBSERVATION_DOMAIN_ID,
        &[template, data],
    )
}

// ---------------------------------------------------------------------------
// Options template: IPFIX
// ---------------------------------------------------------------------------

/// Sample Options Template Set (Template ID 258): scope
/// observationDomainId, option exportedOctetTotalCount
/// (RFC 7011 section 3.4.2).
pub fn ipfix_options_template_sample() -> Vec<u8> {
    ipfix_options_template_set(
        IPFIX_TEMPLATE_ID_OPTIONS,
        &[FieldSpec::new(IE_OBSERVATION_DOMAIN_ID, 4)],
        &[FieldSpec::new(IE_EXPORTED_OCTET_TOTAL_COUNT, 8)],
    )
}

// ---------------------------------------------------------------------------
// NetFlow v9
// ---------------------------------------------------------------------------

/// Builds the 20-byte NetFlow v9 Packet Header (RFC 3954 section 5.1).
///
/// `count` is the total number of records in the packet: Template Records
/// plus Data Records (RFC 3954 section 5.1). Doubt noted: some exporters and
/// collectors interpret Count as a number of Flowsets, but the RFC text says
/// records, which is what the sample builders write.
pub fn netflow9_header(
    count: u16,
    system_uptime: u32,
    unix_secs: u32,
    sequence_number: u32,
    source_id: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(NETFLOW9_HEADER_LEN);
    push_u16(&mut out, NETFLOW9_VERSION);
    push_u16(&mut out, count);
    push_u32(&mut out, system_uptime);
    push_u32(&mut out, unix_secs);
    push_u32(&mut out, sequence_number);
    push_u32(&mut out, source_id);
    debug_assert_eq!(out.len(), NETFLOW9_HEADER_LEN);
    out
}

/// Builds a complete NetFlow v9 Export Packet: header plus Flowsets
/// (RFC 3954 section 5.1). NetFlow v9 has no packet Length field; `count`
/// must match the records in `flowsets` and is supplied by the caller.
pub fn netflow9_message(
    count: u16,
    system_uptime: u32,
    unix_secs: u32,
    sequence_number: u32,
    source_id: u32,
    flowsets: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = netflow9_header(
        count,
        system_uptime,
        unix_secs,
        sequence_number,
        source_id,
    );
    for flowset in flowsets {
        out.extend_from_slice(flowset);
    }
    out
}

/// Builds one FlowSet with a Length computed from the payload
/// (RFC 3954 section 5.2).
pub fn netflow9_flowset(flowset_id: u16, payload: &[u8]) -> Vec<u8> {
    let length = 4 + payload.len();
    assert!(
        length <= u16::MAX as usize,
        "FlowSet exceeds the 16-bit Length field"
    );
    let mut out = Vec::with_capacity(length);
    push_u16(&mut out, flowset_id);
    push_u16(&mut out, length as u16);
    out.extend_from_slice(payload);
    out
}

/// Builds a Template FlowSet (FlowSet ID 0) holding one Template Record
/// (RFC 3954 section 5.2).
pub fn netflow9_template_flowset(template_id: u16, fields: &[FieldSpec]) -> Vec<u8> {
    assert!(
        template_id >= NETFLOW9_MIN_DATA_FLOWSET_ID,
        "Template IDs below 256 are reserved (RFC 3954 section 5.2)"
    );
    let mut record = Vec::new();
    push_u16(&mut record, template_id);
    push_u16(&mut record, fields.len() as u16);
    for field in fields {
        field.encode_netflow9(&mut record);
    }
    netflow9_flowset(NETFLOW9_FLOWSET_ID_TEMPLATE, &record)
}

/// Builds a Data FlowSet whose FlowSet ID is the Template ID
/// (RFC 3954 section 5.3).
pub fn netflow9_data_flowset(template_id: u16, records: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = Vec::new();
    for record in records {
        payload.extend_from_slice(record);
    }
    netflow9_flowset(template_id, &payload)
}

/// Field list of the sample NetFlow v9 IPv4 flow record, in wire order:
/// IN_BYTES, IN_PKTS, PROTOCOL, L4_SRC_PORT, IPV4_SRC_ADDR, L4_DST_PORT,
/// IPV4_DST_ADDR, FIRST_SWITCHED, LAST_SWITCHED
/// (RFC 3954 sections 5.2 and 8).
pub fn netflow9_ipv4_flow_fields() -> Vec<FieldSpec> {
    vec![
        FieldSpec::new(IE_OCTET_DELTA_COUNT, 8),
        FieldSpec::new(IE_PACKET_DELTA_COUNT, 8),
        FieldSpec::new(IE_PROTOCOL_IDENTIFIER, 1),
        FieldSpec::new(IE_SOURCE_TRANSPORT_PORT, 2),
        FieldSpec::new(IE_SOURCE_IPV4_ADDRESS, 4),
        FieldSpec::new(IE_DESTINATION_TRANSPORT_PORT, 2),
        FieldSpec::new(IE_DESTINATION_IPV4_ADDRESS, 4),
        FieldSpec::new(IE_FLOW_START_SYS_UP_TIME, 4),
        FieldSpec::new(IE_FLOW_END_SYS_UP_TIME, 4),
    ]
}

/// Template FlowSet with Template ID 300 for the sample IPv4 flow record
/// (RFC 3954 section 5.2).
pub fn netflow9_ipv4_flow_template_flowset() -> Vec<u8> {
    netflow9_template_flowset(NETFLOW9_TEMPLATE_ID_IPV4, &netflow9_ipv4_flow_fields())
}

/// Encodes one NetFlow v9 IPv4 flow record matching
/// [`netflow9_ipv4_flow_template_flowset`] (RFC 3954 sections 5.3 and 8).
pub fn netflow9_ipv4_flow_record(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    protocol: u8,
    octet_count: u64,
    packet_count: u64,
    first_switched: u32,
    last_switched: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(NETFLOW9_IPV4_RECORD_LEN);
    push_u64(&mut out, octet_count);
    push_u64(&mut out, packet_count);
    out.push(protocol);
    push_u16(&mut out, source_port);
    out.extend_from_slice(&source.octets());
    push_u16(&mut out, destination_port);
    out.extend_from_slice(&destination.octets());
    push_u32(&mut out, first_switched);
    push_u32(&mut out, last_switched);
    debug_assert_eq!(out.len(), NETFLOW9_IPV4_RECORD_LEN);
    out
}

fn sample_netflow9_ipv4_record() -> Vec<u8> {
    netflow9_ipv4_flow_record(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(203, 0, 113, 20),
        12_345,
        80,
        6,
        9_000,
        12,
        1_000,
        2_000,
    )
}

/// Data FlowSet for Template ID 300 holding the given pre-encoded records
/// (RFC 3954 section 5.3).
pub fn netflow9_ipv4_flow_data_flowset(records: &[Vec<u8>]) -> Vec<u8> {
    netflow9_data_flowset(NETFLOW9_TEMPLATE_ID_IPV4, records)
}

/// Complete NetFlow v9 Export Packet with the IPv4 Template FlowSet and one
/// sample Data FlowSet. Count is 2: one Template Record plus one Data Record
/// (RFC 3954 sections 5.1 through 5.3).
pub fn netflow9_ipv4_flow_message(sequence_number: u32) -> Vec<u8> {
    let template = netflow9_ipv4_flow_template_flowset();
    let data = netflow9_ipv4_flow_data_flowset(&[sample_netflow9_ipv4_record()]);
    netflow9_message(
        2,
        123_456,
        1_700_000_000,
        sequence_number,
        1,
        &[template, data],
    )
}

// ---------------------------------------------------------------------------
// Deliberately malformed vectors
// ---------------------------------------------------------------------------

/// RFC 7011 section 3.1: the Length field counts the whole message and can
/// never be smaller than the 16-byte header. This buffer *is* a full header
/// but declares Length 8.
pub fn ipfix_malformed_length_shorter_than_header() -> Vec<u8> {
    ipfix_header(8, SAMPLE_EXPORT_TIME, 1, SAMPLE_OBSERVATION_DOMAIN_ID)
}

/// RFC 7011 section 3.3: Set Length covers the Set Header plus contents and
/// must fit inside the message. This Set declares 4096 bytes while only four
/// payload bytes follow, although the message's own Length is honest.
pub fn ipfix_malformed_set_length_past_end() -> Vec<u8> {
    let mut message = ipfix_header(
        (IPFIX_HEADER_LEN + 8) as u16,
        SAMPLE_EXPORT_TIME,
        1,
        SAMPLE_OBSERVATION_DOMAIN_ID,
    );
    message.extend_from_slice(&ipfix_raw_set(300, 4096, &[0u8; 4]));
    message
}

/// RFC 7011 section 3.3: the smallest possible Set Length is 4 (the Set
/// Header itself). This Set claims 0.
pub fn ipfix_malformed_set_length_zero() -> Vec<u8> {
    let mut message = ipfix_header(
        (IPFIX_HEADER_LEN + 4) as u16,
        SAMPLE_EXPORT_TIME,
        1,
        SAMPLE_OBSERVATION_DOMAIN_ID,
    );
    message.extend_from_slice(&ipfix_raw_set(300, 0, &[]));
    message
}

/// RFC 7011 section 3.1: the Version Number must be 10. This header says 11.
pub fn ipfix_malformed_wrong_version() -> Vec<u8> {
    let mut message = ipfix_header(
        IPFIX_HEADER_LEN as u16,
        SAMPLE_EXPORT_TIME,
        1,
        SAMPLE_OBSERVATION_DOMAIN_ID,
    );
    message[0..2].copy_from_slice(&11u16.to_be_bytes());
    message
}

/// RFC 7011 section 3.4: a Data Set may only use a Template ID previously
/// exported on the same transport session. This message carries a Data Set
/// for Template ID 300 and no template at all.
pub fn ipfix_malformed_unknown_template() -> Vec<u8> {
    let data = ipfix_data_set(300, &[vec![0u8; 8]]);
    ipfix_message(
        SAMPLE_EXPORT_TIME,
        1,
        SAMPLE_OBSERVATION_DOMAIN_ID,
        &[data],
    )
}

/// Builds a Template Set whose Template Record has Field Count 0
/// (RFC 7011 section 3.4.1).
///
/// Doubt noted: under RFC 7011 a zero Field Count is not a syntax error but a
/// Template Withdrawal (RFC 7011 section 3.4.3). It is listed with the
/// malformed vectors because a test may reasonably expect a Data Set for this
/// Template ID afterwards to be rejected; the withdrawal itself is valid.
pub fn ipfix_malformed_template_zero_fields() -> Vec<u8> {
    let set = ipfix_template_set(IPFIX_TEMPLATE_ID_IPV4, &[]);
    ipfix_message(
        SAMPLE_EXPORT_TIME,
        1,
        SAMPLE_OBSERVATION_DOMAIN_ID,
        &[set],
    )
}

/// A variable-length IE (Field Length 0xFFFF, RFC 7011 sections 3.2 and 7)
/// whose one-octet length prefix announces 10 bytes while only 4 remain in
/// the Set. Message and Set lengths are honest; the record body is truncated.
pub fn ipfix_malformed_varlen_truncated() -> Vec<u8> {
    let template = ipfix_template_set(
        IPFIX_TEMPLATE_ID_VARLEN,
        &[
            FieldSpec::new(IE_SOURCE_IPV4_ADDRESS, 4),
            FieldSpec::new(IE_INTERFACE_NAME, IE_VARIABLE_LENGTH),
        ],
    );
    let mut record = vec![192, 0, 2, 1];
    record.push(10); // declared value length
    record.extend_from_slice(b"eth0"); // only 4 of the 10 announced bytes
    let data = ipfix_data_set(IPFIX_TEMPLATE_ID_VARLEN, &[record]);
    ipfix_message(
        SAMPLE_EXPORT_TIME,
        1,
        SAMPLE_OBSERVATION_DOMAIN_ID,
        &[template, data],
    )
}

/// Two messages from the same Observation Domain whose Sequence Numbers skip.
///
/// RFC 7011 section 3.1: Sequence Number counts Data Records, so after a
/// message holding one Data Record the next must be previous + 1. The first
/// message here has Sequence Number 100 (one Data Record), the second says
/// 110, implying nine lost Data Records.
///
/// Returns `(first_message, second_message)`.
pub fn ipfix_sequence_gap_pair() -> (Vec<u8>, Vec<u8>) {
    let template = ipfix_ipv4_flow_template_set();
    let data = ipfix_ipv4_flow_data_set(&[sample_ipv4_flow_record()]);
    let first = ipfix_message(
        SAMPLE_EXPORT_TIME,
        100,
        SAMPLE_OBSERVATION_DOMAIN_ID,
        &[template, data.clone()],
    );
    let second = ipfix_message(
        SAMPLE_EXPORT_TIME + 1,
        110,
        SAMPLE_OBSERVATION_DOMAIN_ID,
        &[data],
    );
    (first, second)
}

/// Template Set exercising the enterprise bit (RFC 7011 section 3.2): the
/// second Field Specifier has bit 15 set, a length, and an Enterprise Number.
///
/// Doubt noted: this encoding is *valid* IPFIX, even though the task brief
/// lists the enterprise-bit field among the malformed vectors. A conforming
/// parser should accept the template and treat information element 1000 as
/// enterprise-specific. PEN 32473 is only an example value.
pub fn ipfix_enterprise_field_template() -> Vec<u8> {
    const EXAMPLE_PEN: u32 = 32473;
    let template = ipfix_template_set(
        IPFIX_TEMPLATE_ID_ENTERPRISE,
        &[
            FieldSpec::new(IE_SOURCE_IPV4_ADDRESS, 4),
            FieldSpec::enterprise(1000, 4, EXAMPLE_PEN),
        ],
    );
    ipfix_message(
        SAMPLE_EXPORT_TIME,
        1,
        SAMPLE_OBSERVATION_DOMAIN_ID,
        &[template],
    )
}

/// NetFlow v9 variant of the enterprise-bit case: RFC 3954 section 5.2 gives
/// the Field Type only two bytes with no enterprise bit. Bit 15 is set here
/// (`0x8000 | 8`), so a v9 collector can only treat the field as unknown.
pub fn netflow9_malformed_enterprise_bit_field() -> Vec<u8> {
    let fields = [
        FieldSpec::new(IE_SOURCE_IPV4_ADDRESS, 4),
        FieldSpec::new(0x8000 | IE_SOURCE_IPV4_ADDRESS, 4),
    ];
    let template = netflow9_template_flowset(NETFLOW9_TEMPLATE_ID_IPV4, &fields);
    netflow9_message(1, 123_456, 1_700_000_000, 1, 1, &[template])
}

// ---------------------------------------------------------------------------
// Self-checks: every header Length must equal the bytes actually emitted
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn u16_at(bytes: &[u8], offset: usize) -> u16 {
        u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
    }

    fn u32_at(bytes: &[u8], offset: usize) -> u32 {
        u32::from_be_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ])
    }

    /// Walks the Sets of a well-formed IPFIX message and returns
    /// `(Set ID, Set Length)` pairs, asserting that they tile the message.
    fn ipfix_sets(message: &[u8]) -> Vec<(u16, u16)> {
        assert!(message.len() >= IPFIX_HEADER_LEN);
        assert_eq!(u16_at(message, 0), IPFIX_VERSION);
        assert_eq!(u16_at(message, 2) as usize, message.len());

        let mut sets = Vec::new();
        let mut offset = IPFIX_HEADER_LEN;
        while offset < message.len() {
            assert!(offset + 4 <= message.len(), "truncated Set Header");
            let set_id = u16_at(message, offset);
            let set_length = u16_at(message, offset + 2);
            assert!(set_length >= 4, "Set Length below the 4-byte header");
            assert!(
                offset + set_length as usize <= message.len(),
                "Set runs past the end of the message"
            );
            sets.push((set_id, set_length));
            offset += set_length as usize;
        }
        assert_eq!(offset, message.len());
        sets
    }

    fn netflow9_flowsets(packet: &[u8]) -> Vec<(u16, u16)> {
        assert!(packet.len() >= NETFLOW9_HEADER_LEN);
        assert_eq!(u16_at(packet, 0), NETFLOW9_VERSION);

        let mut flowsets = Vec::new();
        let mut offset = NETFLOW9_HEADER_LEN;
        while offset < packet.len() {
            assert!(offset + 4 <= packet.len(), "truncated FlowSet Header");
            let flowset_id = u16_at(packet, offset);
            let flowset_length = u16_at(packet, offset + 2);
            assert!(flowset_length >= 4);
            assert!(offset + flowset_length as usize <= packet.len());
            flowsets.push((flowset_id, flowset_length));
            offset += flowset_length as usize;
        }
        assert_eq!(offset, packet.len());
        flowsets
    }

    #[test]
    fn ipfix_header_length_field_matches_its_bytes() {
        let header = ipfix_header(16, SAMPLE_EXPORT_TIME, 42, 7);
        assert_eq!(header.len(), IPFIX_HEADER_LEN);
        assert_eq!(u16_at(&header, 0), IPFIX_VERSION);
        assert_eq!(u16_at(&header, 2) as usize, header.len());
        assert_eq!(u32_at(&header, 8), 42);
        assert_eq!(u32_at(&header, 12), 7);
    }

    #[test]
    fn ipfix_ipv4_message_length_and_sets_match() {
        let message = ipfix_ipv4_flow_message(5);
        assert_eq!(u32_at(&message, 8), 5);
        let sets = ipfix_sets(&message);
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0].0, IPFIX_SET_ID_TEMPLATE);
        assert_eq!(sets[0].1 as usize, ipfix_ipv4_flow_template_set().len());
        assert_eq!(sets[1].0, IPFIX_TEMPLATE_ID_IPV4);
        assert_eq!(sets[1].1 as usize, 4 + IPFIX_IPV4_RECORD_LEN);
    }

    #[test]
    fn ipfix_ipv6_message_length_and_sets_match() {
        let message = ipfix_ipv6_flow_message(6);
        assert_eq!(u32_at(&message, 8), 6);
        let sets = ipfix_sets(&message);
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0].0, IPFIX_SET_ID_TEMPLATE);
        assert_eq!(sets[1].0, IPFIX_TEMPLATE_ID_IPV6);
        assert_eq!(sets[1].1 as usize, 4 + IPFIX_IPV6_RECORD_LEN);
    }

    #[test]
    fn ipfix_options_template_length_matches_its_bytes() {
        let set = ipfix_options_template_sample();
        assert_eq!(u16_at(&set, 0), IPFIX_SET_ID_OPTIONS_TEMPLATE);
        assert_eq!(u16_at(&set, 2) as usize, set.len());
        // Set header + template ID + field count + scope count + 2 specs.
        assert_eq!(set.len(), 4 + 2 + 2 + 2 + 4 + 4);
    }

    #[test]
    fn standalone_set_lengths_match_their_bytes() {
        let sets = [
            ipfix_ipv4_flow_template_set(),
            ipfix_ipv6_flow_template_set(),
            ipfix_data_set(IPFIX_TEMPLATE_ID_IPV4, &[sample_ipv4_flow_record()]),
            netflow9_ipv4_flow_template_flowset(),
            netflow9_ipv4_flow_data_flowset(&[sample_netflow9_ipv4_record()]),
        ];
        for set in sets {
            assert!(set.len() >= 4);
            assert_eq!(u16_at(&set, 2) as usize, set.len());
        }
    }

    #[test]
    fn netflow9_header_and_flowsets_match() {
        let packet = netflow9_ipv4_flow_message(9);
        assert!(packet.len() >= NETFLOW9_HEADER_LEN);
        assert_eq!(u16_at(&packet, 0), NETFLOW9_VERSION);
        assert_eq!(u16_at(&packet, 2), 2); // Template Record + Data Record
        assert_eq!(u32_at(&packet, 12), 9);
        let flowsets = netflow9_flowsets(&packet);
        assert_eq!(flowsets.len(), 2);
        assert_eq!(flowsets[0].0, NETFLOW9_FLOWSET_ID_TEMPLATE);
        assert_eq!(flowsets[1].0, NETFLOW9_TEMPLATE_ID_IPV4);
        assert_eq!(
            flowsets[1].1 as usize,
            4 + NETFLOW9_IPV4_RECORD_LEN
        );
    }

    #[test]
    fn malformed_vectors_break_the_intended_invariant() {
        let short = ipfix_malformed_length_shorter_than_header();
        assert_eq!(short.len(), IPFIX_HEADER_LEN);
        assert_eq!(u16_at(&short, 2), 8);

        let past_end = ipfix_malformed_set_length_past_end();
        assert_eq!(u16_at(&past_end, 2) as usize, past_end.len());
        let declared = u16_at(&past_end, IPFIX_HEADER_LEN + 2) as usize;
        assert!(declared > past_end.len() - IPFIX_HEADER_LEN);

        let zero_length = ipfix_malformed_set_length_zero();
        assert_eq!(u16_at(&zero_length, IPFIX_HEADER_LEN + 2), 0);

        let wrong_version = ipfix_malformed_wrong_version();
        assert_ne!(u16_at(&wrong_version, 0), IPFIX_VERSION);

        let unknown = ipfix_malformed_unknown_template();
        let sets = ipfix_sets(&unknown);
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].0, 300);

        let zero_fields = ipfix_malformed_template_zero_fields();
        // Header 16 + Set header 4 + Template ID 2 = Field Count offset.
        assert_eq!(u16_at(&zero_fields, 22), 0);
        assert_eq!(u16_at(&zero_fields, 20), IPFIX_TEMPLATE_ID_IPV4);

        let varlen = ipfix_malformed_varlen_truncated();
        assert_eq!(u16_at(&varlen, 30), IE_VARIABLE_LENGTH);

        let (first, second) = ipfix_sequence_gap_pair();
        assert_eq!(u32_at(&first, 8), 100);
        assert_eq!(u32_at(&second, 8), 110);

        let enterprise = ipfix_enterprise_field_template();
        assert_eq!(u16_at(&enterprise, 28), 0x8000 | 1000);
        assert_eq!(u16_at(&enterprise, 30), 4);
        assert_eq!(u32_at(&enterprise, 32), 32473);
    }

    #[test]
    fn malformed_messages_keep_honest_message_lengths_where_claimed() {
        // These vectors declare a correct message Length; only the contents
        // are wrong.
        for message in [
            ipfix_malformed_set_length_past_end(),
            ipfix_malformed_set_length_zero(),
            ipfix_malformed_unknown_template(),
            ipfix_malformed_template_zero_fields(),
            ipfix_malformed_varlen_truncated(),
        ] {
            assert_eq!(u16_at(&message, 2) as usize, message.len());
        }
    }
}
