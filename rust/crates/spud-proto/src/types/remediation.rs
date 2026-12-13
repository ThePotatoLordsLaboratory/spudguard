//! Remediation proposal envelope (Q&R 8.3). The envelope is stable; the
//! `payload` is versioned by `schema` and owned by spud-remediate, so the
//! proposal body can evolve without changing spud-proto.
//!
//! `digest = sha256(canonical(envelope without "digest"))`, matching the Q&R
//! 8.3 rule "digest = sha256(canonical(all fields above))".

use crate::digest::{self, Sha256Hex};
use crate::reject::Rejected;
use crate::types::ids::{CaseId, ManifestId, ProposalId};
use crate::types::time::Timestamp;
use crate::value::Value;
use serde::{Deserialize, Serialize};

/// Schema prefix; the full tag is `spudguard.remediation_proposal/v<N>`.
pub const PROPOSAL_SCHEMA_PREFIX: &str = "spudguard.remediation_proposal/v";
/// Current version tag.
pub const PROPOSAL_SCHEMA_V2: &str = "spudguard.remediation_proposal/v2";
/// Maximum canonical size of the payload.
pub const MAX_PROPOSAL_PAYLOAD_BYTES: usize = 256 * 1024;

/// Versioned envelope around an opaque proposal payload.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemediationProposalEnvelope {
    /// `spudguard.remediation_proposal/v<N>`.
    pub schema: String,
    /// `rp-<uuid>`.
    pub proposal_id: ProposalId,
    /// Cases (usually `evt-…`).
    pub case_ids: Vec<CaseId>,
    /// Manifest ID of the active hold, if any.
    pub hold_id: Option<ManifestId>,
    /// Registry target.
    pub target_id: String,
    /// When proposed.
    pub created_at: Timestamp,
    /// Opaque, schema-versioned body (an object).
    pub payload: Value,
    /// Self digest (see module docs).
    pub digest: Sha256Hex,
}

impl RemediationProposalEnvelope {
    /// Build an envelope and compute its digest.
    pub fn seal(
        schema: &str,
        proposal_id: ProposalId,
        case_ids: Vec<CaseId>,
        hold_id: Option<ManifestId>,
        target_id: &str,
        created_at: Timestamp,
        payload: Value,
    ) -> Result<Self, Rejected> {
        let mut env = RemediationProposalEnvelope {
            schema: schema.to_owned(),
            proposal_id,
            case_ids,
            hold_id,
            target_id: target_id.to_owned(),
            created_at,
            payload,
            digest: Sha256Hex::zero(),
        };
        env.digest = env.compute_digest()?;
        env.validate()?;
        Ok(env)
    }

    /// Digest of every field except `digest`.
    pub fn compute_digest(&self) -> Result<Sha256Hex, Rejected> {
        match crate::ser::to_value(self).map_err(|_| Rejected::new("proposal_encoding"))? {
            Value::Object(m) => Ok(digest::digest_excluding(&m, "digest")),
            _ => Err(Rejected::new("proposal_encoding")),
        }
    }

    /// The `<N>` of the schema tag.
    pub fn schema_version(&self) -> Option<u32> {
        self.schema.strip_prefix(PROPOSAL_SCHEMA_PREFIX)?.parse().ok()
    }

    /// Shape checks, including the self digest.
    pub fn validate(&self) -> Result<(), Rejected> {
        if self.schema_version().is_none_or(|v| v == 0) {
            return Err(Rejected::new("proposal_schema"));
        }
        crate::types::text::label(&self.target_id, 120)?;
        if self.case_ids.is_empty() || self.case_ids.len() > 16 {
            return Err(Rejected::new("proposal_case_ids"));
        }
        if !matches!(self.payload, Value::Object(_)) {
            return Err(Rejected::new("proposal_payload"));
        }
        if crate::canonical::to_vec(&self.payload).len() > MAX_PROPOSAL_PAYLOAD_BYTES {
            return Err(Rejected::new("proposal_payload_budget"));
        }
        if self.compute_digest()? != self.digest {
            return Err(Rejected::new("proposal_digest"));
        }
        Ok(())
    }
}

/// Exact stopped-tree preconditions carried in an owner's signed action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileBinding {
    /// Complete link inventory, including masks and aliases.
    DisableUnit {
        /// Absolute guest path.
        path: String,
        /// Whole file preimage digest.
        before: Sha256Hex,
        /// Complete enablement and mask set.
        links: Vec<UnitLink>,
    },
    /// Exactly one line, including its terminating newline if present.
    RemoveAuthorizedKey {
        /// Absolute guest path.
        path: String,
        /// Whole file preimage digest.
        before: Sha256Hex,
        /// Exact line digest.
        line: Sha256Hex,
        /// Owner UID.
        uid: u32,
        /// Owner GID.
        gid: u32,
        /// Permission bits.
        mode: u32,
    },
    /// Exact database entries.
    LockLocalAccount {
        /// Local account name.
        account: String,
        /// Exact entry preconditions.
        entries: Vec<AccountEntry>,
    },
    /// Private artifact named by raw content digest.
    Config {
        /// Absolute guest path.
        path: String,
        /// Whole file preimage digest.
        before: Sha256Hex,
        /// Artifact content digest.
        content: Sha256Hex,
        /// Artifact byte length.
        length: u64,
        /// Owner UID.
        uid: u32,
        /// Owner GID.
        gid: u32,
        /// Permission bits.
        mode: u32,
    },
}
/// Signed symlink precondition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitLink {
    /// Absolute guest path.
    pub path: String,
    /// Literal link target.
    pub target: String,
}
/// Exact database entry precondition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountEntry {
    /// Absolute database path.
    pub path: String,
    /// Whole file digest.
    pub file_sha256: Sha256Hex,
    /// Exact entry digest, including newline.
    pub entry_sha256: Sha256Hex,
}

#[cfg(test)]
mod file_binding_tests {
    use super::*;
    #[test]
    fn exact_binding_roundtrips_and_rejects_extra_fields() {
        let b = FileBinding::Config {
            path: "/etc/fixture.conf".into(),
            before: Sha256Hex::zero(),
            content: Sha256Hex::zero(),
            length: 3,
            uid: 0,
            gid: 0,
            mode: 0o600,
        };
        let value = crate::to_value(&b).unwrap();
        assert_eq!(crate::from_value::<FileBinding>(value.clone()).unwrap(), b);
        let Value::Object(mut fields) = value else { panic!("object") };
        fields.insert("extra".into(), Value::Bool(true));
        assert!(crate::from_value::<FileBinding>(Value::Object(fields)).is_err());
    }
}
