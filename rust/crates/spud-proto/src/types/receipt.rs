//! Receipts (SPUDGUARD-PLAN.md 3.5, Q&R 5.9). Receipts form a hash chain:
//! `prev_receipt_sha256` is the [`Receipt::digest`] of the previous receipt
//! ([`crate::digest::ZERO_HASH`] for the first).

use crate::digest::{self, Sha256Hex};
use crate::reject::Rejected;
use crate::types::ids::ReceiptId;
use crate::types::time::Timestamp;
use crate::value::Value;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema tag.
pub const RECEIPT_SCHEMA_V1: &str = "spudguard.receipt.v1";
/// Maximum bytes of `stderr_tail`.
pub const MAX_STDERR_TAIL_BYTES: usize = 2048;

/// Outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptResult {
    /// Completed and verified.
    Ok,
    /// Refused before acting (admission failure).
    Refused,
    /// Attempted and failed.
    Failed,
    /// Some layers/steps succeeded, others did not.
    Partial,
}

/// A receipt.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    /// [`RECEIPT_SCHEMA_V1`].
    pub schema: String,
    /// Identifier.
    pub receipt_id: ReceiptId,
    /// What was done (stable snake_case code, e.g. `activate`, `release`, `restore_verify`).
    pub kind: String,
    /// When.
    pub created_at: Timestamp,
    /// Digest of the inputs (manifest, request, plan).
    pub inputs_sha256: Sha256Hex,
    /// Digest of captured command output, if any.
    pub captured_output_sha256: Option<Sha256Hex>,
    /// Bounded stderr tail (no secrets; <= 2048 bytes).
    pub stderr_tail: String,
    /// Outcome.
    pub result: ReceiptResult,
    /// Stable reason code (refusals and failures).
    pub reason: Option<String>,
    /// Manifest digest, for executor receipts.
    pub manifest_digest: Option<Sha256Hex>,
    /// Previous receipt digest in this chain.
    pub prev_receipt_sha256: Sha256Hex,
    /// Signing key identifier, if signed.
    pub signer: Option<String>,
    /// Structured details (per-layer results, before/after state hashes, timestamps).
    pub details: BTreeMap<String, Value>,
}

impl Receipt {
    /// `sha256(canonical(receipt))`: the chain link for the next receipt.
    pub fn digest(&self) -> Result<Sha256Hex, crate::ser::SerError> {
        digest::digest(self)
    }

    /// Shape checks.
    pub fn validate(&self) -> Result<(), Rejected> {
        if self.schema != RECEIPT_SCHEMA_V1 {
            return Err(Rejected::new("receipt_schema"));
        }
        if !Rejected::is_valid_code(&self.kind) {
            return Err(Rejected::new("receipt_kind"));
        }
        if self.stderr_tail.len() > MAX_STDERR_TAIL_BYTES {
            return Err(Rejected::new("receipt_stderr_budget"));
        }
        if let Some(r) = &self.reason
            && !Rejected::is_valid_code(r) {
                return Err(Rejected::new("receipt_reason"));
            }
        if matches!(self.result, ReceiptResult::Refused | ReceiptResult::Failed) && self.reason.is_none() {
            return Err(Rejected::new("receipt_reason_required"));
        }
        if self.details.len() > 64 {
            return Err(Rejected::new("receipt_details_budget"));
        }
        Ok(())
    }

    /// Check that `self` follows `previous` in a chain.
    pub fn follows(&self, previous: Option<&Receipt>) -> Result<(), Rejected> {
        let expected = match previous {
            None => Sha256Hex::zero(),
            Some(p) => p.digest().map_err(|_| Rejected::new("receipt_encoding"))?,
        };
        if self.prev_receipt_sha256 == expected {
            Ok(())
        } else {
            Err(Rejected::new("receipt_chain_break"))
        }
    }
}

/// Truncate stderr to the last [`MAX_STDERR_TAIL_BYTES`] bytes on a char boundary,
/// replacing control characters other than newline.
pub fn stderr_tail(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let cleaned: String = text.chars().map(|c| if c.is_control() && c != '\n' { '?' } else { c }).collect();
    if cleaned.len() <= MAX_STDERR_TAIL_BYTES {
        return cleaned;
    }
    let mut start = cleaned.len().saturating_sub(MAX_STDERR_TAIL_BYTES);
    while !cleaned.is_char_boundary(start) {
        start = start.saturating_add(1);
    }
    cleaned.get(start..).unwrap_or("").to_owned()
}
