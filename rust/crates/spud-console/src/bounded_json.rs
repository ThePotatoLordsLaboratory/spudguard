//! One size and shape budget for an optional snapshot member, whether it arrives as file bytes or
//! as a value already in memory. A value is written out through a writer that stops at the byte
//! budget, then parsed again by the strict parser under the same limits, so both routes are held
//! to exactly the same depth, string, container, value-count and float rules.
//!
//! No I/O beyond the in-memory writer; no clocks; no authority.

use std::io::{self, Write};

use serde::{Deserialize, Deserializer};
use serde_json::Value;
use spud_proto::strict::{self, Limits};

/// A `Write` that refuses once more than `max` bytes would be held.
struct Capped {
    bytes: Vec<u8>,
    max: usize,
}

impl Write for Capped {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.bytes.len().saturating_add(buf.len()) > self.max {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Strictly parse file bytes under `limits` (size, depth, strings, containers, value count,
/// floats, duplicate members, UTF-8), then decode them as JSON for the typed projection.
pub(crate) fn parse(bytes: &[u8], limits: &Limits) -> Option<Value> {
    strict::parse(bytes, limits).ok()?;
    serde_json::from_slice(bytes).ok()
}

/// [`parse`], for a document its producer writes as canonical JSON: the bytes must be exactly the
/// canonical form of what they say (one line break may follow), so a file edited or re-encoded on
/// the way is refused. That shows it is unchanged in form, not who wrote it.
pub(crate) fn parse_canonical(bytes: &[u8], limits: &Limits) -> Option<Value> {
    let value = strict::parse(bytes, limits).ok()?;
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if spud_proto::canonical::to_vec(&value) != body {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

/// `deserialize_with` for a member that may be null but must be there: an absent one is an error,
/// never a silent null.
pub(crate) fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

/// Hold an in-memory value to the same `limits` as [`parse`]: written out with a byte cap, then
/// strictly parsed again. Returns the re-parsed value, or `None` when any limit is exceeded.
pub(crate) fn rebound(value: &Value, limits: &Limits) -> Option<Value> {
    // The serializer below recurses once per nesting level; hold the value to the depth and
    // value-count limits first, without recursion, so no in-memory tree can exhaust the stack.
    if !within_depth_and_count(value, limits) {
        return None;
    }
    let mut out = Capped { bytes: Vec::new(), max: limits.max_bytes };
    serde_json::to_writer(&mut out, value).ok()?;
    parse(&out.bytes, limits)
}

/// The strict parser's depth and value-count rules, checked iteratively (an explicit stack, no
/// recursion): every value counts once (object keys do not), each array or object is one level
/// deeper than the container holding it, and the depth bound is `max_depth` capped at
/// [`strict::HARD_MAX_DEPTH`].
fn within_depth_and_count(value: &Value, limits: &Limits) -> bool {
    let max_depth = limits.max_depth.min(strict::HARD_MAX_DEPTH);
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    let mut counted = 0usize;
    while let Some((v, outer)) = stack.pop() {
        counted += 1;
        let children: Box<dyn Iterator<Item = &Value>> = match v {
            Value::Array(items) => Box::new(items.iter()),
            Value::Object(members) => Box::new(members.values()),
            _ => continue,
        };
        let depth = outer + 1;
        if depth > max_depth {
            return false;
        }
        stack.extend(children.map(|c| (c, depth)));
        // Every value still on the stack will be counted, so refusing here is exact and keeps the
        // stack itself bounded by the value budget.
        if counted.saturating_add(stack.len()) > limits.max_total_values {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SMALL: Limits = Limits {
        max_bytes: 64,
        max_depth: 3,
        max_string_bytes: 8,
        max_container_items: 4,
        max_total_values: 16,
        allow_floats: false,
    };

    #[test]
    fn rebound_applies_every_strict_limit_to_values_in_memory() {
        assert_eq!(rebound(&json!({"a": [1, 2]}), &SMALL), Some(json!({"a": [1, 2]})));
        // Bytes, depth, string length, container size, floats.
        assert_eq!(rebound(&json!({"a": "x".repeat(80)}), &SMALL), None);
        assert_eq!(rebound(&json!({"a": {"b": {"c": {}}}}), &SMALL), None);
        assert_eq!(rebound(&json!({"a": "123456789"}), &SMALL), None);
        assert_eq!(rebound(&json!([1, 2, 3, 4, 5]), &SMALL), None);
        assert_eq!(rebound(&json!({"a": 1.5}), &SMALL), None);
    }

    #[test]
    fn only_the_canonical_bytes_are_accepted_and_a_null_must_be_written() {
        let ok = |b: &[u8]| parse_canonical(b, &SMALL).is_some();
        assert!(ok(br#"{"a":1,"b":null}"#) && ok(b"{\"a\":1}\n"));
        for bad in [&br#"{"a": 1}"#[..], br#"{"b":1,"a":1}"#, br#"{"a":1,"a":1}"#, b"{\"a\":1}\n\n", b" {\"a\":1}", b"{\"a\":\"\xc3\xa9\"}", b""] {
            assert!(!ok(bad), "{bad:?}");
        }
        #[derive(Deserialize)]
        struct One {
            #[serde(deserialize_with = "nullable")]
            a: Option<u64>,
        }
        assert_eq!(serde_json::from_str::<One>(r#"{"a":null}"#).unwrap().a, None);
        assert!(serde_json::from_str::<One>("{}").is_err());
    }

    /// The pre-check agrees with the strict parser at the depth and value-count boundaries.
    #[test]
    fn depth_and_count_precheck_matches_the_strict_parser() {
        let roomy = Limits { max_bytes: 4096, max_container_items: 64, ..SMALL };
        for (v, ok) in [
            (json!([[[1]]]), true),
            (json!([[[[1]]]]), false),
            (json!({"a": {"b": [1]}}), true),
            (json!({"a": {"b": {"c": {}}}}), false),
            // 1 + 3 + 9 = 13 values, then 1 + 4 + 12 = 17 against a budget of 16.
            (json!([[1, 2, 3], [1, 2, 3], [1, 2, 3]]), true),
            (json!([[1, 2, 3], [1, 2, 3], [1, 2, 3], [1, 2, 3]]), false),
            (json!(1), true),
        ] {
            let parsed = strict::parse(serde_json::to_string(&v).unwrap().as_bytes(), &roomy).is_ok();
            assert_eq!((within_depth_and_count(&v, &roomy), parsed), (ok, ok), "{v}");
            assert_eq!(rebound(&v, &roomy).is_some(), ok, "{v}");
        }
    }

    /// A programmatic tree far deeper than any limit is refused on a small stack, where the
    /// recursive serializer would overflow it before the byte cap stopped it.
    #[test]
    fn deeply_nested_values_are_refused_without_recursion() {
        let wide_open = Limits { max_bytes: 1 << 20, max_depth: 8, max_string_bytes: 8, max_container_items: 4, max_total_values: 1 << 20, allow_floats: false };
        // Building and dropping the tree recurses too; give that its own large stack, and run
        // `rebound` on a deliberately small one.
        let big = std::thread::Builder::new().stack_size(512 << 20);
        big.spawn(move || {
            let deep = (0..200_000).fold(json!(1), |v, _| Value::Array(vec![v]));
            std::thread::scope(|scope| {
                let small = std::thread::Builder::new().stack_size(128 << 10);
                let refused = small.spawn_scoped(scope, || rebound(&deep, &wide_open).is_none()).unwrap().join().unwrap();
                assert!(refused);
            });
            drop(deep);
        })
        .unwrap()
        .join()
        .unwrap();
    }
}
