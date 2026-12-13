//! Synthetic stored proposals for tests and demos. Example names only.
//!
//! [`save_proposal_for`] runs the real `spud_remediate` producer on a made-up
//! retained case bound to `event`, and stores the result the way
//! `spud_remediate::store` does (`<dir>/rp-<id>.json`, mode 0600). Nothing here
//! describes a real machine, and a stored proposal grants no authority.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use serde_json::json;
use spud_proto::types::{
    AssetClass, CaseId, EventId, EvidencePackId, LeaseMode, ManifestId, ProposalId, Protection, QuarantineLevel,
};
use spud_proto::{Rejected, Sha256Hex};
use spud_remediate::catalogue::VerbClass;
use spud_remediate::facts::{CleanAssurance, FactSet};
use spud_remediate::policy::{PolicyConfig, TargetPolicy};
use spud_remediate::producer::{self, ProducerContext, RetainedCase};
use spud_remediate::proposal::{EvidencePackRef, ProposalTarget};
use spud_remediate::rehearsal::RehearsalReceipt;
use spud_remediate::{RemediateError, RemediationProposal};

const NOW: i64 = 1_793_629_800;
const FILE_SHA: &str = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";

/// Accepts the example target; offline facts only, so nothing matches a live host.
struct ExamplePolicy;

impl TargetPolicy for ExamplePolicy {
    fn check_target(&self, _: &ProposalTarget) -> Result<(), Rejected> {
        Ok(())
    }
    fn permits(&self, _: &str, _: VerbClass) -> bool {
        true
    }
    fn resolve_path(&self, _: &str, _: &str) -> Result<(), Rejected> {
        Ok(())
    }
    fn facts_match_live(&self, _: &str, _: &FactSet) -> Result<(), Rejected> {
        Err(Rejected::new("offline_only"))
    }
    fn preservation_verified(&self, _: &RemediationProposal) -> Result<(), Rejected> {
        Ok(())
    }
    fn rehearsal_verified(&self, _: &RehearsalReceipt) -> Result<(), Rejected> {
        Err(Rejected::new("offline_only"))
    }
}

/// Store one valid synthetic proposal for `event` in `dir` (an existing private directory).
pub fn save_proposal_for(dir: &Path, event: &EventId) -> Result<(), RemediateError> {
    let path = "/etc/systemd/system/example-unit.service";
    let retained = json!({
        "schema": "spudguard.retained-remediation-case.v1",
        "case_id": event.as_str(),
        "rule_id": "100766",
        "evidence": [
            {"source": "file_restore.b0", "assurance": "out_of_guest", "collected_at": NOW, "implicated": true,
             "type": "file_object",
             "data": {"path": path, "device": 42, "inode": 4242, "mode": 33188, "uid": 0, "size": 512,
                      "sha256": FILE_SHA, "view": "B0"}},
            {"source": "crossview.b0", "assurance": "out_of_guest", "collected_at": NOW, "implicated": true,
             "type": "crossview",
             "data": {"subject_path": path, "guest_sha256": FILE_SHA, "out_of_guest_sha256": FILE_SHA,
                      "consistent": true}},
        ],
    });
    let bytes = serde_json::to_vec(&retained).map_err(|_| Rejected::new("synthetic_encode"))?;
    let case = RetainedCase::parse(&bytes)?;
    debug_assert_eq!(case.case_id, CaseId::from_event(event));
    let policy = ExamplePolicy;
    let context = ProducerContext {
        proposal_id: ProposalId::new_v4(),
        target: ProposalTarget {
            target_id: "example-vm".into(),
            wazuh_agent: Some("015".into()),
            class: AssetClass::PveQemu,
            cluster_or_host: "example".into(),
            node: "example-node".into(),
            vmid: Some(1001),
            protection_class: Protection::Disposable,
            registry_digest: Sha256Hex::zero(),
        },
        hold: Some((ManifestId::new_v4(), LeaseMode::Hold, QuarantineLevel::Q2)),
        evidence_pack: Some(EvidencePackRef {
            pack_id: EvidencePackId::new_v4(),
            digest: Sha256Hex::zero(),
            sealed_at: NOW,
            anchored: true,
            snapshots: BTreeMap::from([("S0".into(), "example-s0".into())]),
            backups: BTreeMap::from([("B0".into(), "example-b0".into()), ("B_pre".into(), "example-pre".into())]),
            baseline_assurance: CleanAssurance::ProvablyClean,
            dwell_caveat_acknowledged: false,
        }),
        now: NOW,
        contained_at: NOW - 200,
        target_policy: &policy,
        target_state_digest: Sha256Hex::zero(),
        capacity_ok: true,
        rollback_ready: true,
        other_open: false,
        attempts: 0,
        rebuilds: 0,
        frozen: false,
    };
    let produced = producer::produce(&case, &context, &PolicyConfig::default())?;
    // Same layout and checks as `spud_remediate::store::save_proposal` (feature-gated there).
    let storage = |_| Rejected::new("proposal_storage");
    let bytes = produced.proposal.canonical_bytes()?;
    RemediationProposal::parse_for_case(&case.case_id, &bytes)?;
    spud_store::fs::check_private_dir(dir).map_err(storage)?;
    let file = dir.join(format!("{}.json", produced.proposal.proposal_id));
    spud_store::fs::create_private_file_excl(&file).map_err(storage)?;
    let mut out = spud_store::fs::open_private_append(&file).map_err(storage)?;
    out.write_all(&bytes).map_err(|_| Rejected::new("proposal_storage"))?;
    out.sync_all().map_err(|_| Rejected::new("proposal_storage"))?;
    spud_store::fs::sync_dir(dir).map_err(storage)?;
    Ok(())
}
