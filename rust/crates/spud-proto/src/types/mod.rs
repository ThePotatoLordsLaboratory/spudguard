//! Shared domain types. Minimal and stable: crate agents cannot change these;
//! put crate-specific structure in opaque [`crate::Value`] payloads or in your
//! own crate.

pub mod alert;
pub mod asset;
pub mod case;
pub mod evidence;
pub mod ids;
pub mod manifest;
pub mod quarantine;
pub mod receipt;
pub mod remediation;
pub mod severity;
pub mod text;
pub mod time;
pub mod verdict;

pub use alert::Alert;
pub use asset::{Asset, AssetClass, Nic, Protection, RemediationAllowed, Target};
pub use case::{CaseState, CaseSummary, IdentityAssurance};
pub use evidence::Evidence;
pub use ids::{CaseId, EventId, EvidenceId, EvidencePackId, LeaseId, ManifestId, PlanId, ProposalId, ReceiptId, VerdictId};
pub use manifest::{ActionManifest, ManifestKind, RemediationBinding, SignatureAlg, SignatureEnvelope, SignedManifest};
pub use quarantine::{Hold, Layer, Lease, LeaseMode, LeaseState, QuarantineLevel};
pub use receipt::{Receipt, ReceiptResult};
pub use remediation::RemediationProposalEnvelope;
pub use severity::Severity;
pub use time::Timestamp;
pub use verdict::{ConfidenceBand, Disposition, TokenUsage, Verdict};
pub use verdict::{ActionClassCode, ContractVersion, ProposedAction, RuleAssessment, VerdictV2};
