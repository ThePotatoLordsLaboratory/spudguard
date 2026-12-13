//! Bounded content validation of one already projected protocol-v1 record.
//!
//! This ports the owned pilot's `protocol_store.validate_record` field contract,
//! not a raw log/packet/exporter decoder or a privacy projection producer. Token
//! syntax proves neither anonymization nor source authenticity; retain private
//! handling. Supplied endpoint/uid labels are not authenticated identities.
//! Success creates no Fact, verified context, target binding or action authority.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use spud_proto::strict::{self, Limits};
use spud_proto::types::Timestamp;
use spud_proto::{Error, Map, Rejected, Value, canonical};
use std::net::IpAddr;

const MAX_RECORD_BYTES: usize = 4096;
const MAX_TIME: u64 = 4_102_444_800;
const MAX_COUNTER: u64 = 9_007_199_254_740_991;
const LIMITS: Limits = Limits {
    max_bytes: MAX_RECORD_BYTES,
    max_depth: 2,
    max_string_bytes: 128,
    max_container_items: 18,
    max_total_values: 64,
    allow_floats: true,
};

const BASE: &[&str] = &[
    "schema_version", "kind", "ts", "uid", "orig_h", "orig_p", "resp_h", "resp_p", "transport",
];

// These lists also define optional-field refusal precedence, unlike Python's
// set iteration. recorded_at is checked earlier, immediately after native ts.
const CONN: &[&str] = &[
    "duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "conn_state", "service", "missed_bytes",
];
const DNS: &[&str] = &["qtype", "rcode", "rejected"];
const TLS: &[&str] = &["version", "cipher", "resumed", "established"];
const HTTP: &[&str] = &["method", "status_code", "request_body_len", "response_body_len"];

/// Validate one unwrapped, already projected conn/dns/tls/http v1 JSON record.
///
/// Returns the original parsed Value without changing numeric forms (including
/// float -0.0), strings or absent optionals. This preserves parsed numeric form,
/// not original JSON lexemes/bytes. Unknown keys refuse, including free text.
/// Strict parser budgets/rejections deliberately tighten the Python object API.
///
/// `now` is an optional injected, validated timestamp for the old admission
/// freshness comparison only; no clock is read. Native `ts` and optional source
/// emission `recorded_at` stay distinct. Missing emission may use native time
/// only for that legacy comparison, never for context matching or as a new time.
/// `None` skips freshness; it does not establish current data or source health.
/// No receipt time, defaults, source/vantage/interface scope or loss proof is
/// invented. In particular, optional missed_bytes is not capture completeness.
pub fn parse_projected_record(bytes: &[u8], now: Option<Timestamp>) -> Result<Value, Error> {
    let value = strict::parse(bytes, &LIMITS)?;
    validate_projected_record_value(&value, now)?;
    Ok(value)
}

fn validate_projected_record_value(value: &Value, now: Option<Timestamp>) -> Result<(), Error> {
    let fields = value.as_object().ok_or(Rejected::new("record_schema"))?;
    if BASE.iter().any(|name| !fields.contains_key(*name)) {
        return Err(Rejected::new("record_schema").into());
    }
    let optional = match required(fields, "kind")?.as_str() {
        Some("conn") => CONN,
        Some("dns") => DNS,
        Some("tls") => TLS,
        Some("http") => HTTP,
        _ => return Err(Rejected::new("record_fields").into()),
    };
    if fields.keys().any(|name| {
        !BASE.contains(&name.as_str()) && name != "recorded_at" && !optional.contains(&name.as_str())
    }) {
        return Err(Rejected::new("record_fields").into());
    }
    if required(fields, "schema_version")?.as_u64() != Some(1) {
        return Err(Rejected::new("record_version").into());
    }

    let ts = bounded_number(required(fields, "ts")?)?;
    let available = if let Some(recorded_at) = fields.get("recorded_at") {
        let emitted = bounded_number(recorded_at)?;
        if ts > emitted + 5.0 {
            return Err(Rejected::new("record_time_order").into());
        }
        emitted
    } else {
        ts
    };
    if let Some(now) = now {
        // Timestamp's private representation guarantees finite 0..=MAX_TIME.
        // Do not use checked_add_secs: comparison bounds may extend beyond it.
        let reference = now.as_f64();
        if !(reference - 86_400.0..=reference + 5.0).contains(&available) {
            return Err(Rejected::new("record_clock").into());
        }
    }

    let uid = required(fields, "uid")?.as_str().ok_or(Rejected::new("record_uid"))?;
    if !(1..=40).contains(&uid.len()) || !uid.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(Rejected::new("record_uid").into());
    }
    canonical_address(required(fields, "orig_h")?)?;
    canonical_address(required(fields, "resp_h")?)?;
    bounded_integer(required(fields, "orig_p")?, 65_535)?;
    bounded_integer(required(fields, "resp_p")?, 65_535)?;
    if !matches!(
        required(fields, "transport")?.as_str(),
        Some("tcp" | "udp" | "icmp" | "icmp6" | "unknown")
    ) {
        return Err(Rejected::new("record_transport").into());
    }
    for name in optional {
        if let Some(field) = fields.get(*name) {
            validate_optional(name, field)?;
        }
    }

    // Only v1, only after all field checks; no replacement tree or wire event.
    if canonical::to_vec(value).len() > MAX_RECORD_BYTES {
        return Err(Rejected::new("record_size").into());
    }
    Ok(())
}

const MAX_BATCH_BYTES: usize = 131_072;
const MAX_BATCH_RECORDS: usize = 100;
const BATCH_LIMITS: Limits = Limits {
    max_bytes: MAX_BATCH_BYTES,
    max_depth: 4,
    max_string_bytes: 128,
    max_container_items: MAX_BATCH_RECORDS,
    max_total_values: 4096,
    allow_floats: true,
};
const BATCH_KEYS: &[&str] = &[
    "schema_version", "sensor_id", "epoch", "generated_at", "source_last_seq",
    "last_record_at", "capture_status", "source_heartbeat_at", "records",
];
const BATCH_ITEM_KEYS: &[&str] = &["seq", "record", "sha256"];

/// Validate one bounded projected-protocol v1 batch as supplied content only.
///
/// `expected_sensor_id` is a nonempty label of at most 128 bytes, compared
/// exactly; it is not authenticated identity or enrollment. `now` is injected,
/// and no clock is read. Canonical epoch spelling and per-record self-digests
/// do not authenticate the producer, sequence, epoch or batch.
///
/// Sequences are contiguous only within this batch. Empty/partial/replayed
/// batches and any positive first sequence can be valid content; no durable
/// cursor, replay protection, backlog, commit or ACK follows. Historical native
/// and emission times, absent emission, null/stale heartbeat and status claims
/// remain unchanged. None establishes current capture, custody or coverage.
///
/// Returns the original parsed Value, preserving numeric forms and nulls.
/// Strict raw budgets tighten the Python object API. Nested records retain
/// their 4 KiB canonical limit; no separate raw record slice exists here.
/// Batch canonical size is checked after content validation to avoid encoding
/// unchecked subtrees; multiply-invalid oversize failure precedence can differ.
/// This grants no source admission, context selection or action authority.
pub fn parse_projected_batch(
    bytes: &[u8],
    expected_sensor_id: &str,
    now: spud_proto::types::Timestamp,
) -> Result<spud_proto::Value, spud_proto::Error> {
    let value = strict::parse(bytes, &BATCH_LIMITS)?;
    let fields = value.as_object().ok_or(Rejected::new("batch_schema_or_size"))?;
    if fields.len() != BATCH_KEYS.len()
        || BATCH_KEYS.iter().any(|name| !fields.contains_key(*name))
    {
        return Err(Rejected::new("batch_schema_or_size").into());
    }
    if expected_sensor_id.is_empty()
        || expected_sensor_id.len() > 128
        || required(fields, "schema_version")?.as_u64() != Some(1)
        || required(fields, "sensor_id")?.as_str() != Some(expected_sensor_id)
    {
        return Err(Rejected::new("batch_source").into());
    }

    let epoch = required(fields, "epoch")?.as_str().ok_or(Rejected::new("epoch_schema"))?;
    let parsed_epoch = uuid::Uuid::parse_str(epoch).map_err(|_| Rejected::new("epoch_schema"))?;
    if parsed_epoch.hyphenated().to_string() != epoch {
        return Err(Rejected::new("epoch_schema").into());
    }
    let generated_at = bounded_number(required(fields, "generated_at")?)?;
    let age = now.as_f64() - generated_at;
    if !(-5.0..=150.0).contains(&age) {
        return Err(Rejected::new("batch_clock").into());
    }

    let source_last_seq = bounded_integer(required(fields, "source_last_seq")?, MAX_COUNTER)?;
    if !matches!(
        required(fields, "capture_status")?.as_str(),
        Some("starting" | "running" | "stopped" | "fault")
    ) {
        return Err(Rejected::new("capture_status").into());
    }
    for name in ["source_heartbeat_at", "last_record_at"] {
        let time = required(fields, name)?;
        if !time.is_null() && bounded_number(time)? > generated_at + 5.0 {
            return Err(Rejected::new("source_clock").into());
        }
    }

    let records = required(fields, "records")?.as_array().ok_or(Rejected::new("batch_records"))?;
    if records.len() > MAX_BATCH_RECORDS {
        return Err(Rejected::new("batch_records").into());
    }
    let mut previous: Option<u64> = None;
    for item in records {
        let item = item.as_object().ok_or(Rejected::new("batch_record_schema"))?;
        if item.len() != BATCH_ITEM_KEYS.len()
            || BATCH_ITEM_KEYS.iter().any(|name| !item.contains_key(*name))
        {
            return Err(Rejected::new("batch_record_schema").into());
        }
        let seq = bounded_integer(required(item, "seq")?, source_last_seq)?;
        if seq == 0 || previous.is_some_and(|prior| prior.checked_add(1) != Some(seq)) {
            return Err(Rejected::new("batch_sequence").into());
        }
        let record = required(item, "record")?;
        validate_projected_record_value(record, None)?;
        let record_fields = record.as_object().ok_or(Rejected::new("record_schema"))?;
        if bounded_number(required(record_fields, "ts")?)? > generated_at + 5.0 {
            return Err(Rejected::new("record_clock").into());
        }
        if let Some(recorded_at) = record_fields.get("recorded_at")
            && bounded_number(recorded_at)? > generated_at + 5.0
        {
            return Err(Rejected::new("record_clock").into());
        }
        let computed = spud_proto::digest::digest_value(record);
        if required(item, "sha256")?.as_str() != Some(computed.as_str()) {
            return Err(Rejected::new("batch_record_integrity").into());
        }
        previous = Some(seq);
    }

    if source_last_seq > 0 && required(fields, "last_record_at")?.is_null() {
        return Err(Rejected::new("missing_record_timestamp").into());
    }
    // Every subtree is validated before this final, bounded v1 encoding.
    if canonical::to_vec(&value).len() > MAX_BATCH_BYTES {
        return Err(Rejected::new("batch_schema_or_size").into());
    }
    Ok(value)
}

/// Compare one projected record with supplied observed endpoints and emission time.
///
/// This is content comparison only: no source/case authentication, endpoint
/// identity, causality, coverage or action authority follows from either bool.
/// Both endpoint strings are required; absent ports remain unconstrained, so
/// this is not a complete five-tuple when any port is missing. Addresses and
/// known transports compare literally, with no normalization or ICMPv6 alias.
/// Missing emission never falls back to native start time. The supplied event
/// window says nothing about current freshness or source health.
///
/// Only bounded endpoint/transport text, typed ports and observed_at are read
/// from the Alert; extra, narrative, source labels and identity are untouched.
/// The parsed record remains local and no record is selected or emitted.
pub fn matches_observed_tuple_content(
    event: &spud_proto::types::Alert,
    record_bytes: &[u8],
) -> Result<bool, spud_proto::Error> {
    let record = parse_projected_record(record_bytes, None)?;

    let (Some(src_ip), Some(dst_ip)) = (event.src_ip.as_deref(), event.dst_ip.as_deref()) else {
        return Ok(false);
    };
    if src_ip.is_empty() || src_ip.len() > 45 || dst_ip.is_empty() || dst_ip.len() > 45 {
        return Ok(false);
    }
    if event.transport.len() > 7
        || !spud_proto::types::alert::TRANSPORTS.contains(&event.transport.as_str())
    {
        return Err(Rejected::new("event_transport").into());
    }

    let fields = record.as_object().ok_or(Rejected::new("record_schema"))?;
    let Some(recorded_at) = fields.get("recorded_at") else {
        return Ok(false);
    };
    let emitted = bounded_number(recorded_at)?;
    let observed = event.observed_at.as_f64();
    if !(observed - 300.0..=observed).contains(&emitted) {
        return Ok(false);
    }

    let transport = required(fields, "transport")?.as_str().ok_or(Rejected::new("record_transport"))?;
    if event.transport != "unknown" && event.transport.as_str() != transport {
        return Ok(false);
    }

    let orig_h = required(fields, "orig_h")?.as_str().ok_or(Rejected::new("invalid_address"))?;
    let resp_h = required(fields, "resp_h")?.as_str().ok_or(Rejected::new("invalid_address"))?;
    let orig_p = bounded_integer(required(fields, "orig_p")?, 65_535)?;
    let resp_p = bounded_integer(required(fields, "resp_p")?, 65_535)?;
    let matches_orientation = |src_h: &str, dst_h: &str, src_p: u64, dst_p: u64| {
        src_ip == src_h
            && dst_ip == dst_h
            && event.src_port.is_none_or(|port| u64::from(port) == src_p)
            && event.dst_port.is_none_or(|port| u64::from(port) == dst_p)
    };
    Ok(matches_orientation(orig_h, resp_h, orig_p, resp_p)
        || matches_orientation(resp_h, orig_h, resp_p, orig_p))
}

fn required<'a>(fields: &'a Map, name: &str) -> Result<&'a Value, Rejected> {
    fields.get(name).ok_or(Rejected::new("record_schema"))
}

fn bounded_integer(value: &Value, maximum: u64) -> Result<u64, Rejected> {
    // as_u64 is representation-sensitive: bools, floats (even 1.0), negatives
    // and integers outside u64 refuse before any float conversion/rounding.
    value.as_u64().filter(|number| *number <= maximum).ok_or(Rejected::new("invalid_number"))
}

fn bounded_number(value: &Value) -> Result<f64, Rejected> {
    let number = value.as_number().ok_or(Rejected::new("invalid_number"))?;
    if number.is_integer() {
        // Range-check the integer first. MAX_TIME < 2^53, so this comparison
        // copy is exact. The original Number in the tree remains untouched.
        return bounded_integer(value, MAX_TIME).map(|integer| integer as f64);
    }
    number
        .as_f64()
        .filter(|float| float.is_finite() && (0.0..=MAX_TIME as f64).contains(float))
        .ok_or(Rejected::new("invalid_number"))
}

fn canonical_address(value: &Value) -> Result<(), Rejected> {
    let text = value.as_str().ok_or(Rejected::new("invalid_address"))?;
    if text.len() > 45 || text.contains('%') {
        return Err(Rejected::new("invalid_address"));
    }
    let address: IpAddr = text.parse().map_err(|_| Rejected::new("invalid_address"))?;
    // Keep the supplied family, including IPv4-mapped IPv6. Compare default
    // Display directly; do not normalize/rewrite or collapse via to_canonical.
    if address.to_string() != text {
        return Err(Rejected::new("invalid_address"));
    }
    Ok(())
}

fn validate_optional(name: &str, field: &Value) -> Result<(), Rejected> {
    match name {
        "duration" => bounded_number(field).map(|_| ()),
        "orig_bytes" | "resp_bytes" | "orig_pkts" | "resp_pkts" | "missed_bytes"
        | "request_body_len" | "response_body_len" => bounded_integer(field, MAX_COUNTER).map(|_| ()),
        "qtype" => bounded_integer(field, 65_535).map(|_| ()),
        "rcode" => bounded_integer(field, 4095).map(|_| ()),
        "status_code" => {
            let status = field.as_u64().ok_or(Rejected::new("record_status"))?;
            if status != 0 && !(100..=599).contains(&status) {
                return Err(Rejected::new("record_status"));
            }
            Ok(())
        }
        "rejected" | "resumed" | "established" => {
            field.as_bool().ok_or(Rejected::new("record_flag")).map(|_| ())
        }
        "conn_state" => {
            if !matches!(
                field.as_str(),
                Some(
                    "S0" | "S1" | "SF" | "REJ" | "S2" | "S3" | "RSTO" | "RSTR" | "RSTOS0" | "RSTRH"
                        | "SH" | "SHR" | "OTH"
                )
            ) {
                return Err(Rejected::new("record_state"));
            }
            Ok(())
        }
        "service" => {
            let text = field.as_str().ok_or(Rejected::new("record_service"))?;
            if text.len() > 80
                || !text.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b',' | b'.' | b'-'))
            {
                return Err(Rejected::new("record_service"));
            }
            Ok(())
        }
        "version" | "cipher" => {
            let text = field.as_str().ok_or(Rejected::new("record_tls"))?;
            if !(1..=128).contains(&text.len())
                || !text.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
            {
                return Err(Rejected::new("record_tls"));
            }
            Ok(())
        }
        "method" => {
            if !matches!(
                field.as_str(),
                Some(
                    "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE" | "PATCH" | "OTHER"
                )
            ) {
                return Err(Rejected::new("record_method"));
            }
            Ok(())
        }
        _ => Err(Rejected::new("record_fields")),
    }
}
