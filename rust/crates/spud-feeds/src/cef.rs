//! Bounded parser for one Common Event Format payload as the gateway sends it.
//!
//! A port of the earlier Python `unifi_cef.parse_cef`: the same grammar, the same limits and the same
//! refusal codes. The input is the CEF text only (from `CEF:` to the end of the datagram), not a
//! syslog envelope; [`crate::unifi`] finds the start. Every returned field is untrusted source text.
//!
//! Grammar, as the earlier Python adapter accepts it:
//!
//! * `CEF:` then exactly seven header fields, each ended by `|`. In a header field `\|` and `\\`
//!   are the only escapes; control characters are refused; every field is non-empty and at most
//!   1,024 bytes. Vendor and product must be `Ubiquiti` and `UniFi Network`.
//! * Then `key=value` pairs. A key is an ASCII letter followed by ASCII letters, digits or `_`, at
//!   most 128 bytes, never repeated, at most 128 keys. In a value `\=`, `\\`, `\n` and `\r` are the
//!   only escapes and an unescaped `=` is refused. White space ends a value only when a further
//!   `key=` follows it; otherwise it belongs to the value. A value is at most 8,192 bytes.
//!   Each white-space run is scanned once, so a payload costs time in proportion to its length.
//! * The whole payload is at most 65,536 bytes.

use spud_proto::{Map, Rejected, Value};
use std::collections::BTreeMap;

pub const MAX_INPUT_BYTES: usize = 65536;
pub const MAX_HEADER_FIELD_BYTES: usize = 1024;
pub const MAX_EXTENSION_FIELDS: usize = 128;
pub const MAX_EXTENSION_VALUE_BYTES: usize = 8192;
pub const MAX_KEY_BYTES: usize = 128;

/// The parsed payload: header fields and extension pairs, all untrusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cef {
    pub cef_version: String,
    pub device_vendor: String,
    pub device_product: String,
    pub device_version: String,
    pub device_event_class_id: String,
    pub name: String,
    pub source_severity: String,
    pub extension: BTreeMap<String, String>,
}

impl Cef {
    /// The value the earlier Python receiver stored as `canonical_json` (a dict with `untrusted: true`).
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("untrusted".into(), Value::Bool(true));
        m.insert("cef_version".into(), self.cef_version.as_str().into());
        m.insert("device_vendor".into(), self.device_vendor.as_str().into());
        m.insert("device_product".into(), self.device_product.as_str().into());
        m.insert("device_version".into(), self.device_version.as_str().into());
        m.insert("device_event_class_id".into(), self.device_event_class_id.as_str().into());
        m.insert("name".into(), self.name.as_str().into());
        m.insert("source_severity".into(), self.source_severity.as_str().into());
        let ext: Map = self.extension.iter().map(|(k, v)| (k.clone(), Value::from(v.as_str()))).collect();
        m.insert("extension".into(), Value::Object(ext));
        Value::Object(m)
    }
}

fn reject(code: &'static str) -> Rejected {
    Rejected::new(code)
}

fn is_control(c: char) -> bool {
    (c as u32) < 32 || (c as u32) == 127
}

fn is_cef_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// Length of a key (`[A-Za-z][A-Za-z0-9_]*`) starting at `pos`, or 0 when none starts there.
fn key_len(text: &[char], pos: usize) -> usize {
    match text.get(pos) {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return 0,
    }
    let mut end = pos + 1;
    while text.get(end).is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_') {
        end += 1;
    }
    end - pos
}

fn header(payload: &[char]) -> Result<(Vec<String>, usize), Rejected> {
    if payload.get(..4) != Some(&['C', 'E', 'F', ':']) {
        return Err(reject("missing_cef_prefix"));
    }
    let mut fields: Vec<String> = Vec::with_capacity(7);
    let mut chars = String::new();
    let mut pos = 4;
    while pos < payload.len() && fields.len() < 7 {
        let mut ch = payload.get(pos).copied().ok_or(reject("invalid_header"))?;
        if ch == '|' {
            fields.push(std::mem::take(&mut chars));
            pos += 1;
            continue;
        }
        if ch == '\\' {
            pos += 1;
            match payload.get(pos) {
                Some(c @ ('|' | '\\')) => ch = *c,
                _ => return Err(reject("invalid_header_escape")),
            }
        }
        if is_control(ch) {
            return Err(reject("invalid_header_character"));
        }
        chars.push(ch);
        if chars.len() > MAX_HEADER_FIELD_BYTES {
            // Already over the field limit; the earlier Python adapter refuses it as an invalid header.
            return Err(reject("invalid_header"));
        }
        pos += 1;
    }
    if fields.len() != 7 || fields.iter().any(|f| f.is_empty() || f.len() > MAX_HEADER_FIELD_BYTES) {
        return Err(reject("invalid_header"));
    }
    if fields.get(1).map(String::as_str) != Some("Ubiquiti") || fields.get(2).map(String::as_str) != Some("UniFi Network")
    {
        return Err(reject("unexpected_vendor_or_product"));
    }
    Ok((fields, pos))
}

fn extension(text: &[char]) -> Result<BTreeMap<String, String>, Rejected> {
    let mut result = BTreeMap::new();
    let mut pos = 0;
    while pos < text.len() {
        let klen = key_len(text, pos);
        let key_end = pos + klen;
        if klen == 0 || key_end >= text.len() || text.get(key_end) != Some(&'=') {
            return Err(reject("invalid_extension_key"));
        }
        // Keys are ASCII, so the character count is the byte count. Check
        // both bounds before allocating a key that will never be retained.
        if klen > MAX_KEY_BYTES || result.len() >= MAX_EXTENSION_FIELDS {
            return Err(reject("duplicate_or_oversize_extension"));
        }
        let key: String = text.get(pos..key_end).ok_or(reject("invalid_extension_key"))?.iter().collect();
        if result.contains_key(&key) {
            return Err(reject("duplicate_or_oversize_extension"));
        }
        pos = key_end + 1;
        let mut value = String::new();
        while let Some(&c) = text.get(pos) {
            let mut ch = c;
            if ch == '\\' {
                pos += 1;
                ch = match text.get(pos) {
                    Some('=') => '=',
                    Some('\\') => '\\',
                    Some('n') => '\n',
                    Some('r') => '\r',
                    _ => return Err(reject("invalid_extension_escape")),
                };
            } else if ch == '=' {
                return Err(reject("unescaped_extension_equals"));
            } else if is_cef_space(ch) {
                // Scan the whole white-space run once (review F1: scanning it again from every
                // character of the run cost time in the square of its length). The run is bounded
                // by the payload limit; it is either a separator (a further `key=` follows) or it
                // belongs to the value whole, where the value limit bounds what is kept.
                let mut end = pos;
                while text.get(end).is_some_and(|c| is_cef_space(*c)) {
                    end += 1;
                }
                let next = key_len(text, end);
                if next > 0 && end + next < text.len() && text.get(end + next) == Some(&'=') {
                    pos = end;
                    break;
                }
                for c in text.get(pos..end).unwrap_or(&[]) {
                    value.push(*c);
                    if value.len() > MAX_EXTENSION_VALUE_BYTES {
                        return Err(reject("extension_value_too_large"));
                    }
                }
                pos = end;
                continue;
            } else if is_control(ch) {
                return Err(reject("invalid_extension_character"));
            }
            value.push(ch);
            if value.len() > MAX_EXTENSION_VALUE_BYTES {
                return Err(reject("extension_value_too_large"));
            }
            pos += 1;
        }
        result.insert(key, value);
    }
    Ok(result)
}

/// Parse one CEF payload. Python `unifi_cef.parse_cef`.
pub fn parse(payload: &str) -> Result<Cef, Rejected> {
    if payload.len() > MAX_INPUT_BYTES {
        return Err(reject("invalid_input"));
    }
    let chars: Vec<char> = payload.chars().collect();
    let (fields, pos) = header(&chars)?;
    let ext = extension(chars.get(pos..).unwrap_or(&[]))?;
    let mut f = fields.into_iter();
    let mut next = || f.next().unwrap_or_default();
    Ok(Cef {
        cef_version: next(),
        device_vendor: next(),
        device_product: next(),
        device_version: next(),
        device_event_class_id: next(),
        name: next(),
        source_severity: next(),
        extension: ext,
    })
}

/// Every refusal code this module can return.
pub const CODES: &[&str] = &[
    "invalid_input",
    "missing_cef_prefix",
    "invalid_header_escape",
    "invalid_header_character",
    "invalid_header",
    "unexpected_vendor_or_product",
    "invalid_extension_key",
    "duplicate_or_oversize_extension",
    "invalid_extension_escape",
    "unescaped_extension_equals",
    "invalid_extension_character",
    "extension_value_too_large",
];

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "CEF:0|Ubiquiti|UniFi Network|1|203|Name|5|";

    #[test]
    fn values_with_spaces_and_escapes() {
        let c = parse(&format!("{HEAD}msg=a b  c\\=d\\n src=192.0.2.1 x=")).unwrap();
        assert_eq!(c.extension.get("msg").unwrap(), "a b  c=d\n");
        assert_eq!(c.extension.get("src").unwrap(), "192.0.2.1");
        assert_eq!(c.extension.get("x").unwrap(), "");
        let c = parse(&format!("{HEAD}msg=trailing ")).unwrap();
        assert_eq!(c.extension.get("msg").unwrap(), "trailing ");
    }

    #[test]
    fn refusals() {
        for (input, code) in [
            ("CEF0|", "missing_cef_prefix"),
            ("CEF:0|Ubiquiti|UniFi Network|1|2|n|5", "invalid_header"),
            ("CEF:0|Ubiquiti|Other|1|2|n|5|", "unexpected_vendor_or_product"),
            ("CEF:0|Ubiquiti|UniFi Network|1|2|\\x|5|", "invalid_header_escape"),
            ("CEF:0|Ubiquiti|UniFi Network|1|2||5|", "invalid_header"),
            ("CEF:0|Ubiquiti|UniFi Network|1|2|\u{7f}|5|", "invalid_header_character"),
            ("CEF:0|Ubiquiti|UniFi Network|1|2|n|5| a=1", "invalid_extension_key"),
            ("CEF:0|Ubiquiti|UniFi Network|1|2|n|5|a=1 a=2", "duplicate_or_oversize_extension"),
            ("CEF:0|Ubiquiti|UniFi Network|1|2|n|5|a=\\q", "invalid_extension_escape"),
            ("CEF:0|Ubiquiti|UniFi Network|1|2|n|5|a=b=c", "unescaped_extension_equals"),
            ("CEF:0|Ubiquiti|UniFi Network|1|2|n|5|a=\u{1}", "invalid_extension_character"),
        ] {
            assert_eq!(parse(input).unwrap_err().code(), code, "{input:?}");
        }
        assert_eq!(parse(&format!("{HEAD}a={}", "x".repeat(8193))).unwrap_err().code(), "extension_value_too_large");
        assert!(parse(&format!("{HEAD}a={}", "x".repeat(8192))).is_ok());
        assert_eq!(parse(&"x".repeat(65537)).unwrap_err().code(), "invalid_input");
        for code in CODES {
            assert!(Rejected::is_valid_code(code));
        }
    }

    /// Review F1: a long white-space run must cost time in proportion to its length, not its square.
    #[test]
    fn long_white_space_runs_are_linear() {
        let room = MAX_INPUT_BYTES - HEAD.len() - 8;
        let shapes = [
            format!("{HEAD}a={}", " ".repeat(room)),
            format!("{HEAD}a=x{}", " \t".repeat(room / 3)),
            format!("{HEAD}a=x{}b=1", " ".repeat(room - 4)),
            format!("{HEAD}a={}", " b".repeat(room / 2)),
            format!("{HEAD}a={}", " bb\\=".repeat(room / 6)),
            format!("{HEAD}a=x{}", " \n".repeat(room / 3)),
        ];
        for input in &shapes {
            let started = std::time::Instant::now();
            let _ = parse(input);
            let spent = started.elapsed();
            assert!(spent < std::time::Duration::from_millis(50), "{} bytes took {spent:?}", input.len());
        }
        // The meaning is unchanged: a run that ends the payload belongs to the value (until the
        // value limit), and a run before a further key separates.
        assert_eq!(parse(&format!("{HEAD}a={}", " ".repeat(9000))).unwrap_err().code(), "extension_value_too_large");
        let c = parse(&format!("{HEAD}a=x{}b=1", " ".repeat(20_000))).unwrap();
        assert_eq!(c.extension.get("a").unwrap(), "x");
        assert_eq!(c.extension.get("b").unwrap(), "1");
        let c = parse(&format!("{HEAD}a=x \t y")).unwrap();
        assert_eq!(c.extension.get("a").unwrap(), "x \t y");
    }
}
