//! Fixed, read-only probes over an approved offline snapshot. A request binds
//! the two directory identities, never executor-local path strings. The only
//! output is a private, write-once record containing a manifest and its receipt.
//! Files contribute bounded metadata, hashes and counts, never raw contents.
//! The default build can prepare requests and verify records but cannot publish.
pub use spud_proto::types::Receipt;
use spud_proto::{
    Map, Rejected, Sha256Hex, Value, canonical,
    digest::digest_value,
    map_of, strict,
    types::{CaseId, LeaseId, ReceiptId, ReceiptResult, Timestamp, receipt::RECEIPT_SCHEMA_V1, text::token},
};

#[cfg(feature = "store")]
mod files;
#[cfg(feature = "store")]
pub(crate) use files::collect;
#[cfg(feature = "store")]
pub use files::{Paths, dry_run, read_receipt};

/// Both aggregate source bytes and the entire encoded record have this ceiling.
pub const MAX_BYTES: usize = 2 * 1024 * 1024;
/// Do not truncate an oversized file or silently omit a requested member.
pub const MAX_FILE_BYTES: usize = 128 * 1024;
pub const MAX_FILES: usize = 32;

const ACTION: &str = "collect_evidence";
const INVALID: Rejected = Rejected::new("evidence_record_invalid");
const LIMIT: Rejected = Rejected::new("evidence_capacity");

/// Scope to review and bind into the signed manifest. Files are unique,
/// byte-sorted, relative to the pinned snapshot and constrained by one probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub case_id: CaseId,
    pub target_id: String,
    pub containment_id: LeaseId,
    pub probe_id: String,
    pub files: Vec<String>,
    /// Device and inode of the offline snapshot root.
    pub source: (u64, u64),
    /// Device and inode of the separate evidence directory.
    pub destination: (u64, u64),
}

// A subset of the remediation catalogue. No walks, ad-hoc paths or prefix
// matches across components. In particular, "proc" means staged regular files.
fn allowed(probe: &str, path: &str) -> bool {
    let leaf = |root: &str| {
        path.strip_prefix(root).is_some_and(|name| {
            name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && token(name, 120).is_ok()
                && !name.contains("..")
                && !["spud", "sg-", "wazuh"].iter().any(|prefix| name.starts_with(prefix))
        })
    };
    match probe {
        "processes" => matches!(path, "proc/stat" | "proc/loadavg"),
        "listeners" => matches!(path, "proc/net/tcp" | "proc/net/tcp6" | "proc/net/udp" | "proc/net/udp6"),
        "units" => leaf("etc/systemd/system/") && path.ends_with(".service"),
        "timers" => leaf("etc/systemd/system/") && path.ends_with(".timer"),
        "cron" => leaf("etc/cron.d/"),
        "profile_d" => leaf("etc/profile.d/") && path.ends_with(".sh"),
        "usr_local_bin" => leaf("usr/local/bin/"),
        "ld_so_preload" => path == "etc/ld.so.preload",
        _ => false,
    }
}

impl Request {
    fn value(&self) -> Result<Value, Rejected> {
        if self.files.is_empty() || self.files.len() > MAX_FILES {
            return Err(LIMIT);
        }
        if token(&self.target_id, 120).is_err()
            || self.probe_id.len() > 32
            || self.source == self.destination
            || self.source.1 == 0
            || self.destination.1 == 0
            || self.files.iter().any(|p| p.len() > 160 || !allowed(&self.probe_id, p))
            || !self.files.is_sorted_by(|a, b| a < b)
        {
            return Err(Rejected::new("evidence_scope_refused"));
        }
        Ok(Value::Object(map_of([
            ("schema", Value::from("spudguard.evidence_request.v1")),
            ("action", ACTION.into()),
            ("case_id", self.case_id.to_string().into()),
            ("target_id", self.target_id.as_str().into()),
            ("lease_id", self.containment_id.to_string().into()),
            ("probe_id", self.probe_id.as_str().into()),
            ("files", Value::Array(self.files.iter().cloned().map(Value::from).collect())),
            ("source_device", self.source.0.into()),
            ("source_inode", self.source.1.into()),
            ("destination_device", self.destination.0.into()),
            ("destination_inode", self.destination.1.into()),
        ])))
    }

    /// Canonical SHA-256 of the reviewed request, including all identity pins.
    pub fn digest(&self) -> Result<Sha256Hex, Rejected> {
        Ok(digest_value(&self.value()?))
    }
}

fn counts(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "proc/stat" => Some(("running", "blocked")),
        "proc/loadavg" => Some(("runnable", "tasks")),
        "proc/net/tcp" | "proc/net/tcp6" => Some(("listening", "sockets")),
        "proc/net/udp" | "proc/net/udp6" => Some(("unconnected", "sockets")),
        _ => None,
    }
}

fn number(m: &Map, name: &str) -> Result<u64, Rejected> {
    m.get(name).and_then(Value::as_u64).ok_or(INVALID)
}

// Enforce exactly the permitted metadata, including on readback. File hashes
// cover the whole input, entry hashes also cover the path, metadata and counts.
fn entry(path: &str, metadata: Value, total: &mut u64) -> Result<Value, Rejected> {
    let m = metadata.as_object().ok_or(INVALID)?;
    let bytes = number(m, "bytes")?;
    *total = total.checked_add(bytes).ok_or(LIMIT)?;
    if bytes > MAX_FILE_BYTES as u64 || *total > MAX_BYTES as u64 {
        return Err(LIMIT);
    }
    let hash = m.get("file_sha256").and_then(Value::as_str).ok_or(INVALID)?;
    if m.get("path").and_then(Value::as_str) != Some(path)
        || Sha256Hex::parse(hash).map_err(|_| INVALID)?.is_zero()
        || number(m, "mode")? > 0o7777
        || number(m, "uid")? > u64::from(u32::MAX)
        || number(m, "gid")? > u64::from(u32::MAX)
        || m.get("mtime").and_then(Value::as_i64).is_none()
    {
        return Err(INVALID);
    }
    if let Some((first, second)) = counts(path) {
        let (a, b) = (number(m, first)?, number(m, second)?);
        if m.len() != 9 || bytes == 0 || (path != "proc/stat" && a > b) {
            return Err(INVALID);
        }
    } else if m.len() != 7 {
        return Err(INVALID);
    }
    Ok(Value::Object(map_of([("entry_sha256", Value::from(digest_value(&metadata).as_str())), ("metadata", metadata)])))
}

fn seal(
    request: &Request,
    approval_digest: &Sha256Hex,
    collected_at: i64,
    receipt_id: ReceiptId,
    metadata: Vec<Value>,
) -> Result<(Vec<u8>, Receipt), Rejected> {
    let scope = request.value()?;
    if approval_digest.is_zero() || metadata.len() != request.files.len() {
        return Err(INVALID);
    }
    let inputs_sha256 = digest_value(&scope);
    let mut total = 0;
    let entries = request
        .files
        .iter()
        .zip(metadata)
        .map(|(path, m)| entry(path, m, &mut total))
        .collect::<Result<Vec<_>, _>>()?;
    let bundle = Value::Object(map_of([
        ("schema", Value::from("spudguard.evidence_bundle.v1")),
        ("request", scope),
        ("manifest_digest", approval_digest.as_str().into()),
        ("collected_at", collected_at.into()),
        ("entries", Value::Array(entries)),
    ]));
    // A self-contained one-receipt chain per admitted manifest. The caller
    // should retain its digest independently of the evidence directory.
    let receipt = Receipt {
        schema: RECEIPT_SCHEMA_V1.to_owned(),
        receipt_id,
        kind: ACTION.to_owned(),
        created_at: Timestamp::from_secs(collected_at)?,
        inputs_sha256,
        captured_output_sha256: Some(digest_value(&bundle)),
        stderr_tail: String::new(),
        result: ReceiptResult::Ok,
        reason: None,
        manifest_digest: Some(approval_digest.clone()),
        prev_receipt_sha256: Sha256Hex::zero(),
        signer: None,
        details: map_of([
            ("case_id", Value::from(request.case_id.to_string())),
            ("target_id", request.target_id.as_str().into()),
            ("lease_id", request.containment_id.to_string().into()),
            ("probe_id", request.probe_id.as_str().into()),
            ("entry_count", request.files.len().into()),
            ("source_bytes", total.into()),
            ("result_sealed", true.into()),
        ]),
    };
    receipt.validate()?;
    let record = Value::Object(map_of([
        ("bundle", bundle),
        ("receipt", spud_proto::to_value(&receipt).map_err(|_| INVALID)?),
        ("receipt_sha256", Value::from(receipt.digest().map_err(|_| INVALID)?.as_str())),
    ]));
    let bytes = canonical::to_vec(&record);
    if bytes.len() > MAX_BYTES {
        return Err(LIMIT);
    }
    Ok((bytes, receipt))
}

const LIMITS: strict::Limits = strict::Limits {
    max_bytes: MAX_BYTES,
    max_depth: 8,
    max_string_bytes: 160,
    max_container_items: MAX_FILES,
    max_total_values: 1024,
    allow_floats: false,
};

fn decode(request: &Request, approval_digest: &Sha256Hex, bytes: &[u8]) -> Result<Receipt, Rejected> {
    let parsed = strict::parse(bytes, &LIMITS).map_err(|_| INVALID)?;
    let bundle = parsed.get("bundle").ok_or(INVALID)?;
    let collected_at = bundle.get("collected_at").and_then(Value::as_i64).ok_or(INVALID)?;
    let id = parsed.get("receipt").and_then(|r| r.get("receipt_id")).and_then(Value::as_str).ok_or(INVALID)?;
    let entries = bundle.get("entries").and_then(Value::as_array).ok_or(INVALID)?;
    let metadata = entries.iter().map(|e| e.get("metadata").cloned().ok_or(INVALID)).collect::<Result<_, _>>()?;
    // Rebuild every field, including all hashes, from the expected request.
    // Byte equality also excludes extra fields and noncanonical encodings.
    let (expected, receipt) = seal(request, approval_digest, collected_at, ReceiptId::parse(id)?, metadata)?;
    if bytes != expected {
        return Err(INVALID);
    }
    Ok(receipt)
}

/// Verify a retained record against the signed request, admitted manifest
/// digest and independently retained receipt hash. No I/O or admission.
pub fn verify(
    request: &Request,
    approval_digest: &Sha256Hex,
    receipt_sha256: &Sha256Hex,
    bytes: &[u8],
) -> Result<Receipt, Rejected> {
    let receipt = decode(request, approval_digest, bytes)?;
    if receipt.digest().map_err(|_| INVALID)? != *receipt_sha256 {
        return Err(INVALID);
    }
    Ok(receipt)
}

#[cfg(test)]
mod tests;
