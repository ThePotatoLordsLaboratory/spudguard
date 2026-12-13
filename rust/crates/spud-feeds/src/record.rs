//! The recorded-line formats: one received message per line, with its receive time.
//!
//! Every line is one strict JSON object (no duplicate keys, exact key sets, bounded size).
//!
//! **Gateway, `recorded`:** `{"received_at": TIME, "source_ip": TEXT, "raw_b64": BASE64}`: the
//! whole datagram, the address it came from and when. The receiver numbers it (the line count of
//! the input) in that input's stream.
//!
//! **Gateway, `receiver_row`:** the old receiver's own row,
//! `{"id": N, "received_at": TIME, "source_ip": TEXT, "raw_b64": BASE64, "sha256": HEX, "canonical_json": TEXT}`.
//! The row id is the sequence, and the stored digest and parse are checked against the datagram.
//! Fed the old receiver's rows with the old receiver's stream id, this gives the old events exactly.
//!
//! **Storage and DNS servers:** `{"received_at": TIME, "document": {...}}`: the JSON document the
//! old system received on its fixed channel, and when.
//!
//! TIME is ISO 8601 with an offset, at most 64 characters. BASE64 is standard, padded base64.

use crate::unifi;
use base64::Engine as _;
use spud_proto::{Map, Rejected, Value, strict};

/// Longest gateway line: a 64 KiB datagram in base64 plus its stored parse, escaped.
pub const MAX_UNIFI_LINE: usize = 384 * 1024;
/// Longest storage-server line.
pub const MAX_NAS_LINE: usize = crate::nas::MAX_DOCUMENT_BYTES + 1024;
/// Longest DNS-server line.
pub const MAX_DNS_LINE: usize = crate::dns::MAX_DOCUMENT_BYTES + 1024;
/// Longest base64 text (`unifi_events`: 87,384 characters).
pub const MAX_RAW_B64: usize = 87_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Shape {
    Recorded,
    ReceiverRow,
}

/// A decoded gateway line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayLine {
    pub sequence: Option<i64>,
    pub received_at: String,
    pub source_ip: String,
    pub raw: Vec<u8>,
    pub sha256: Option<String>,
    pub canonical_json: Option<String>,
}

impl GatewayLine {
    pub fn received(&self, sequence: i64) -> unifi::Received<'_> {
        unifi::Received {
            sequence,
            received_at: &self.received_at,
            source_ip: &self.source_ip,
            raw: &self.raw,
            sha256: self.sha256.as_deref(),
            canonical_json: self.canonical_json.as_deref(),
        }
    }
}

fn reject(code: &'static str) -> Rejected {
    Rejected::new(code)
}

fn object(line: &[u8], max: usize) -> Result<Map, Rejected> {
    let limits = strict::Limits::with_max_bytes(max).max_depth(32);
    match strict::parse(line, &limits) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(reject("line_not_object")),
        Err(_) => Err(reject("line_not_json")),
    }
}

fn exact(m: &Map, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}

fn take_text(m: &mut Map, key: &str) -> Result<String, Rejected> {
    match m.remove(key) {
        Some(Value::String(text)) => Ok(text),
        _ => Err(reject("line_field_type")),
    }
}

/// Standard padded base64, as `base64.b64decode(s, validate=True)` decodes the receiver's own output.
pub fn decode_raw(b64: &str) -> Result<Vec<u8>, Rejected> {
    if b64.len() > MAX_RAW_B64 {
        // Preserve the character-based refusal code for invalid non-ASCII text
        // without asking the decoder to reserve space for it.
        let code = if b64.chars().nth(MAX_RAW_B64).is_some() { "invalid_raw" } else { "invalid_row" };
        return Err(reject(code));
    }
    // All three final padding lengths fit the encoded limit. Only the decoded size
    // establishes whether the datagram fits the same bound as a UDP receive.
    let raw = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| reject("invalid_row"))?;
    if raw.len() > unifi::MAX_RAW_BYTES {
        return Err(reject("invalid_raw"));
    }
    Ok(raw)
}

/// One gateway line of the configured shape.
pub fn gateway(line: &[u8], shape: Shape) -> Result<GatewayLine, Rejected> {
    let mut m = object(line, MAX_UNIFI_LINE)?;
    let keys: &[&str] = match shape {
        Shape::Recorded => &["received_at", "source_ip", "raw_b64"],
        Shape::ReceiverRow => &["id", "received_at", "source_ip", "raw_b64", "sha256", "canonical_json"],
    };
    if !exact(&m, keys) {
        return Err(reject("line_shape"));
    }
    let sequence = match shape {
        Shape::Recorded => None,
        Shape::ReceiverRow => {
            Some(spud_ingest::py::int_in(m.get("id"), 1, i64::MAX).ok_or(reject("invalid_occurrence"))?)
        }
    };
    let received_at = take_text(&mut m, "received_at")?;
    let source_ip = take_text(&mut m, "source_ip")?;
    let raw = decode_raw(&take_text(&mut m, "raw_b64")?)?;
    let (sha256, canonical_json) = match shape {
        Shape::Recorded => (None, None),
        Shape::ReceiverRow => (Some(take_text(&mut m, "sha256")?), Some(take_text(&mut m, "canonical_json")?)),
    };
    Ok(GatewayLine { sequence, received_at, source_ip, raw, sha256, canonical_json })
}

/// One storage- or DNS-server line: the receive time (Unix seconds) and the document.
pub fn document(line: &[u8], max: usize) -> Result<(f64, Value), Rejected> {
    let mut m = object(line, max)?;
    if !exact(&m, &["received_at", "document"]) {
        return Err(reject("line_shape"));
    }
    let now = unifi::received_time(&take_text(&mut m, "received_at")?)?;
    let doc = m.remove("document").unwrap_or(Value::Null);
    Ok((now, doc))
}

/// Encode one gateway message as a `recorded` line (used by tests and by anyone recording datagrams).
pub fn encode_recorded(received_at: &str, source_ip: &str, raw: &[u8]) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("received_at".into(), received_at.into());
    m.insert("source_ip".into(), source_ip.into());
    m.insert("raw_b64".into(), base64::engine::general_purpose::STANDARD.encode(raw).into());
    spud_proto::canonical::to_vec(&Value::Object(m))
}

/// Every refusal code this module can return.
pub const CODES: &[&str] =
    &["line_not_json", "line_not_object", "line_shape", "line_field_type", "invalid_raw", "invalid_row", "invalid_occurrence", "invalid_received_at", "missing_timezone"];
