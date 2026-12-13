//! Bounded hash-pinned replay. Normalization is supplied by the ingest adapter.
use crate::{
    CoreResult,
    error::reject,
    queue::{Admission, WorkQueue},
};
use spud_proto::{
    Map, Value,
    strict::{Limits, parse},
    types::Timestamp,
};
use std::{io::Read, path::Path};
pub trait Normalizer {
    fn normalize(&self, record: &Value) -> CoreResult<Map>;
}
pub fn replay(
    queue: &mut WorkQueue,
    path: &Path,
    sha256: &str,
    normalizer: &dyn Normalizer,
    now: Timestamp,
) -> CoreResult<Admission> {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return reject("invalid_hash");
    }
    let bytes =
        spud_store::fs::read_private_file_bounded(path, 4 * 1024 * 1024, spud_store::fs::ModeRule::ExactlyOwnerRw)?;
    replay_bytes(queue, &bytes, sha256, normalizer, now)
}
pub fn replay_bytes(
    queue: &mut WorkQueue,
    bytes: &[u8],
    sha256: &str,
    normalizer: &dyn Normalizer,
    now: Timestamp,
) -> CoreResult<Admission> {
    const MAX: usize = 4 * 1024 * 1024;
    if bytes.len() > MAX {
        return reject("file_too_large");
    }
    if spud_proto::digest::sha256_hex(bytes).as_str() != sha256 {
        return reject("hash_mismatch");
    }
    let mut decoded = Vec::new();
    let data = if bytes.starts_with(&[0x1f, 0x8b]) {
        flate2::read::MultiGzDecoder::new(bytes)
            .take((MAX + 1) as u64)
            .read_to_end(&mut decoded)
            .map_err(|_| spud_proto::Rejected::new("invalid_gzip"))?;
        if decoded.len() > MAX {
            return reject("decompressed_size_limit");
        }
        decoded.as_slice()
    } else {
        bytes
    };
    if data.is_empty() || !data.ends_with(b"\n") {
        return reject("partial_line");
    }
    if data.split_inclusive(|b| *b == b'\n').any(|l| l.len() > 65536) {
        return reject("line_too_large");
    }
    let records = match parse(data, &Limits::IMPORT) {
        Ok(Value::Array(a)) => a,
        Ok(v) => vec![v],
        Err(_) => {
            let mut out = Vec::new();
            for line in data.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                if out.len() >= 1000 {
                    return reject("record_count_limit");
                }
                out.push(parse(line, &Limits::EVENT).map_err(|_| spud_proto::Rejected::new("malformed_record"))?);
            }
            out
        }
    };
    if !(1..=1000).contains(&records.len()) {
        return reject("record_count_limit");
    }
    let events = records.iter().map(|v| normalizer.normalize(v)).collect::<CoreResult<Vec<_>>>()?;
    queue.enqueue_many(&events, now)
}
