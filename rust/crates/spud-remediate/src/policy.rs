//! PR1–PR18, re-run with executor-owned observations at apply. Policy stamps are not authority.
use crate::{
    catalogue::{self, ParamKind, Scope, TypedAction, Verb, VerbClass},
    facts::{CleanAssurance, FactBody, FactSet},
    playbook::{self, RuleRole},
    proposal::{EvidenceRef, ProposalTarget, RemediationProposal},
    rehearsal::RehearsalReceipt,
};
use spud_proto::types::{EventId, LeaseMode, ManifestId, QuarantineLevel};
use spud_proto::{Rejected, Sha256Hex};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Plan,
    Apply,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    Pr1,
    Pr2,
    Pr3,
    Pr4,
    Pr5,
    Pr6,
    Pr7,
    Pr8,
    Pr9,
    Pr10,
    Pr11,
    Pr12,
    Pr13,
    Pr14,
    Pr15,
    Pr16,
    Pr17,
    Pr18,
}
/// This boundary is implemented from the signed registry intersected with the
/// compiled protected inventory. A proposal's own protection field is never sufficient.
pub trait TargetPolicy {
    /// Independent service/blast-radius or protected-account qualification for an exact bound action.
    fn qualify_file_action(&self, _action: &crate::proposal::Action) -> Result<(), Rejected> {
        Err(Rejected::new("verb_external_qualification_required"))
    }
    fn check_target(&self, target: &ProposalTarget) -> Result<(), Rejected>;
    fn permits(&self, target: &str, class: VerbClass) -> bool;
    fn resolve_path(&self, target: &str, path: &str) -> Result<(), Rejected>;
    fn facts_match_live(&self, target: &str, facts: &FactSet) -> Result<(), Rejected>;
    fn preservation_verified(&self, proposal: &RemediationProposal) -> Result<(), Rejected>;
    fn rehearsal_verified(&self, receipt: &RehearsalReceipt) -> Result<(), Rejected>;
    /// Permit removal only after checking an executor-owned fingerprint inventory
    /// for this exact target/path. The fact's `lab_identity` flag cannot establish
    /// that a key is unprotected. Missing or incomplete inventory must refuse.
    fn check_authorized_key_removal(&self, _target: &str, _path: &str, _fingerprint: &str) -> Result<(), Rejected> {
        Err(Rejected::new("key_inventory_unqualified"))
    }
}
/// PR5: a proposal older than this many seconds is refused as stale.
pub const MAX_PROPOSAL_AGE_S: i64 = 21600;
pub struct PolicyConfig {
    pub max_actions: usize,
    pub max_fact_age_s: i64,
    pub max_attempts: u32,
    pub max_rebuilds: u32,
}
impl Default for PolicyConfig {
    fn default() -> Self {
        Self { max_actions: 5, max_fact_age_s: 21600, max_attempts: 2, max_rebuilds: 1 }
    }
}
/// Trusted local inputs, never decoded from the proposal or model output.
pub struct PolicyInput<'a> {
    pub proposal: &'a RemediationProposal,
    pub stage: Stage,
    pub now: i64,
    pub contained_at: i64,
    pub hold: Option<(ManifestId, LeaseMode, QuarantineLevel)>,
    pub target_policy: &'a dyn TargetPolicy,
    pub primary_events: &'a [EventId],
    pub target_state_digest: &'a Sha256Hex,
    pub rehearsal: Option<&'a RehearsalReceipt>,
    pub capacity_ok: bool,
    pub rollback_ready: bool,
    pub other_open: bool,
    pub attempts: u32,
    pub rebuilds: u32,
    pub authority_verified: bool,
    pub approver_device_implicated: bool,
    pub frozen: bool,
}
#[derive(Debug)]
pub struct PolicyOutcome {
    reasons: Vec<(Rule, &'static str)>,
    actions: Vec<TypedAction>,
    apply_authorized: bool,
}
impl PolicyOutcome {
    pub fn valid(&self) -> bool {
        self.reasons.is_empty()
    }
    pub fn reasons(&self) -> &[(Rule, &'static str)] {
        &self.reasons
    }
    pub fn actions(&self) -> &[TypedAction] {
        &self.actions
    }
    pub fn apply_authorized(&self) -> bool {
        self.apply_authorized && self.valid()
    }
    #[cfg(test)]
    pub(crate) fn fixture(actions: Vec<TypedAction>) -> Self {
        Self { reasons: Vec::new(), actions, apply_authorized: true }
    }
}
/// Conservative submitted-identifier check, not proof of filesystem aliases.
fn check_file_removal_set(actions: &[TypedAction]) -> Result<(), Rejected> {
    if actions.len() > crate::proposal::MAX_ACTIONS {
        return Err(Rejected::new("file_removal_set_capacity"));
    }
    for action in actions {
        if let TypedAction::RemoveFile { path, .. } = action {
            crate::text::canonical_abs_path(path)?;
        }
    }
    // Separate passes keep every path collision ahead of any identity collision.
    // Each pass visits at most 28 unordered input pairs (56 visits total).
    for (index, action) in actions.iter().enumerate() {
        if let TypedAction::RemoveFile { path, .. } = action {
            for other in actions.iter().skip(index + 1) {
                if let TypedAction::RemoveFile { path: other_path, .. } = other
                    && path == other_path
                {
                    return Err(Rejected::new("file_removal_path_reused"));
                }
            }
        }
    }
    for (index, action) in actions.iter().enumerate() {
        if let TypedAction::RemoveFile { device, inode, .. } = action {
            for other in actions.iter().skip(index + 1) {
                if let TypedAction::RemoveFile { device: other_device, inode: other_inode, .. } = other
                    && device == other_device
                    && inode == other_inode
                {
                    return Err(Rejected::new("file_removal_identity_reused"));
                }
            }
        }
    }
    // The executor refuses any two steps on one path or one nominal object
    // (`duplicate_object`), whatever their verbs. A plan must not be stamped
    // valid when the executor would refuse it, so the same rule applies here
    // across verbs. These passes run after the removal-only passes, so an
    // all-removal collision keeps its established code.
    for (index, action) in actions.iter().enumerate() {
        if let Some(path) = action_path(action)
            && actions.iter().skip(index + 1).any(|other| action_path(other) == Some(path))
        {
            return Err(Rejected::new("action_path_reused"));
        }
    }
    for (index, action) in actions.iter().enumerate() {
        if let Some(identity) = action_identity(action)
            && actions.iter().skip(index + 1).any(|other| action_identity(other) == Some(identity))
        {
            return Err(Rejected::new("action_identity_reused"));
        }
    }
    Ok(())
}
/// The one target path a typed action names, if any.
fn action_path(action: &TypedAction) -> Option<&str> {
    match action {
        TypedAction::RemoveFile { path, .. }
        | TypedAction::RemoveAuthorizedKey { path, .. }
        | TypedAction::RevertConfigFromBaseline { path, .. }
        | TypedAction::DeployReviewedConfig { path, .. } => Some(path),
        TypedAction::DisableUnit { unit_path, .. } => Some(unit_path),
        _ => None,
    }
}
/// The submitted nominal `(device, inode)` a typed action names, if any.
fn action_identity(action: &TypedAction) -> Option<(u64, u64)> {
    match action {
        TypedAction::RemoveFile { device, inode, .. } | TypedAction::DisableUnit { device, inode, .. } => {
            Some((*device, *inode))
        }
        _ => None,
    }
}
pub fn evaluate(cfg: &PolicyConfig, i: &PolicyInput<'_>) -> PolicyOutcome {
    let mut out = PolicyOutcome {
        reasons: Vec::new(),
        actions: Vec::new(),
        apply_authorized: i.stage == Stage::Apply
            && i.authority_verified
            && !i.frozen
            && i.hold.is_some_and(|(_, m, l)| m == LeaseMode::Hold && l == QuarantineLevel::Q2),
    };
    let mut deny = |r, c| out.reasons.push((r, c));
    let p = i.proposal;
    if cfg.max_actions == 0
        || cfg.max_actions > 5
        || !(1..=21600).contains(&cfg.max_fact_age_s)
        || cfg.max_attempts == 0
        || cfg.max_attempts > 2
        || cfg.max_rebuilds > 1
    {
        deny(Rule::Pr1, "policy_config");
        return out;
    }
    if p.validate_shape().is_err() {
        deny(Rule::Pr1, "proposal_shape");
        return out;
    }
    let facts = match p.fact_set() {
        Ok(f) => f,
        Err(_) => {
            deny(Rule::Pr1, "fact_set");
            return out;
        }
    };
    if facts.iter().any(|f| f.implicated && matches!(f.body, FactBody::Unparseable(_))) {
        deny(Rule::Pr4, "implicated_evidence_unparseable");
    }
    if i.target_policy.check_target(&p.target).is_err() || !p.target.protection_class.may_contain() {
        deny(Rule::Pr2, "target_not_eligible");
    }
    if p.playbook.rule_role != RuleRole::Subject {
        deny(Rule::Pr2, "observer_not_subject");
    }
    let has_host_change = p.actions.iter().any(|a| matches!(a.verb.spec().scope, Scope::InPlace | Scope::Rebuild));
    if has_host_change {
        let held =
            i.hold.is_some_and(|(id, m, l)| Some(id) == p.hold_id && m == LeaseMode::Hold && l == QuarantineLevel::Q2);
        if !held {
            deny(Rule::Pr3, "active_q2_hold_required");
        }
        if i.target_policy.preservation_verified(p).is_err() || !i.capacity_ok || !i.rollback_ready {
            deny(Rule::Pr12, "preservation_or_capacity");
        }
        match &p.evidence_pack {
            Some(pack)
                if pack.anchored
                    && pack.snapshots.contains_key("S0")
                    && pack.backups.contains_key("B0")
                    && pack.backups.contains_key("B_pre")
                    && pack.sealed_at >= i.contained_at
                    && i.now >= pack.sealed_at
                    && i.now.saturating_sub(pack.sealed_at) <= 21600 => {}
            _ => deny(Rule::Pr12, "preservation_unverified"),
        }
        if i.stage == Stage::Apply
            && i.rehearsal.is_none_or(|r| {
                r.validate(&p.digest, i.target_state_digest, i.now).is_err()
                    || i.target_policy.rehearsal_verified(r).is_err()
            })
        {
            deny(Rule::Pr13, "rehearsal_required");
        }
        if p.rehearsal.is_none() {
            deny(Rule::Pr13, "rehearsal_plan_required");
        }
        if p.release_plan.is_none() {
            deny(Rule::Pr12, "release_plan_required");
        }
        if p.evidence_pack
            .as_ref()
            .is_none_or(|b| b.baseline_assurance != CleanAssurance::ProvablyClean && !b.dwell_caveat_acknowledged)
        {
            deny(Rule::Pr18, "baseline_unacknowledged");
        }
    }
    if i.now < p.created_at || i.now.saturating_sub(p.created_at) > MAX_PROPOSAL_AGE_S {
        deny(Rule::Pr5, "proposal_stale");
    }
    if facts.iter().any(|f| {
        f.collected_at < i.contained_at
            || f.collected_at > i.now
            || i.now.saturating_sub(f.collected_at) > cfg.max_fact_age_s
    }) {
        deny(Rule::Pr5, "fact_stale");
    }
    if i.stage == Stage::Apply && i.target_policy.facts_match_live(&p.target.target_id, &facts).is_err() {
        deny(Rule::Pr5, "fact_live_mismatch");
    }
    if i.other_open {
        deny(Rule::Pr14, "remediation_already_open");
    }
    if i.attempts >= cfg.max_attempts
        || p.actions.iter().any(|a| a.verb.spec().scope == Scope::Rebuild) && i.rebuilds >= cfg.max_rebuilds
    {
        deny(Rule::Pr15, "attempt_cap");
    }
    if i.frozen || i.approver_device_implicated || i.stage == Stage::Apply && !i.authority_verified {
        deny(Rule::Pr16, "authority_refused");
    }
    let threat = crate::threat::classify(playbook::family(&p.playbook.id), &facts);
    if threat != p.threat_class
        || p.actions.iter().any(|a| a.verb.spec().scope == Scope::InPlace) && !threat.allows_in_place()
    {
        deny(Rule::Pr17, "rebuild_required");
    }
    let changes = p.actions.iter().filter(|a| a.verb.spec().is_executable_change()).count();
    if changes > cfg.max_actions || p.actions.iter().filter(|a| a.verb.spec().data_loss_class).count() > 1 {
        deny(Rule::Pr9, "action_budget");
    }
    // Derive, do not trust, data-loss/reversibility and target blast radius.
    let loss = p.actions.iter().map(|a| a.verb.spec().data_loss).max().unwrap_or(catalogue::DataLoss::None);
    let reversibility =
        p.actions.iter().map(|a| a.verb.spec().reversibility).max().unwrap_or(catalogue::Reversibility::Full);
    let vmids: Vec<u32> = if has_host_change { p.target.vmid.into_iter().collect() } else { Vec::new() };
    if p.computed.blast_radius.vmids != vmids
        || p.computed.blast_radius.data_loss != loss
        || p.computed.reversibility != reversibility
    {
        deny(Rule::Pr11, "blast_radius_mismatch");
    }
    // Service dependency computation is not yet independently qualified; fail closed on claims.
    if !p.computed.blast_radius.services_affected.is_empty()
        || p.actions.iter().any(|a| {
            (matches!(
                a.verb,
                Verb::DeployReviewedConfig
                    | Verb::RevertConfigFromBaseline
                    | Verb::DisableUnit
                    | Verb::LockLocalAccount
            ) && (a.file_binding.is_none() || i.target_policy.qualify_file_action(a).is_err()))
                || matches!(
                    a.verb,
                    Verb::KillProcess
                        | Verb::ReinstallPackageVerified
                        | Verb::ApplySecurityUpdate
                        | Verb::RestoreFromProtectedBackup
                        | Verb::RebuildFromTemplate
                        | Verb::BlockIndicator
                )
        })
    {
        deny(Rule::Pr11, "verb_external_qualification_required");
    }
    for a in &p.actions {
        if crate::file_binding::check(a, &facts).is_err() {
            deny(Rule::Pr4, "file_binding_mismatch");
        }
        let spec = a.verb.spec();
        if !i.target_policy.permits(&p.target.target_id, spec.class) {
            deny(Rule::Pr2, "verb_class_not_allowed");
        }
        if !spec.apply_modes.contains(&p.apply_mode)
            || a.rehearsable != spec.rehearsable
            || a.postcondition != spec.postcondition
        {
            deny(Rule::Pr1, "action_catalogue_mismatch");
        }
        let typed = match TypedAction::from_params(a.verb, &a.params) {
            Ok(t) => t,
            Err(_) => {
                deny(Rule::Pr1, "action_params");
                continue;
            }
        };
        for b in a.bindings.keys() {
            if !matches!(spec.param(b).map(|p| p.kind), Some(ParamKind::Bound(_))) {
                deny(Rule::Pr4, "unexpected_binding");
            }
        }
        for param in spec.params {
            if let ParamKind::Bound(sources) = param.kind {
                let bound = a.bindings.get(param.name).and_then(|b| facts.get(b.alias).map(|f| (b, f)));
                match bound {
                    Some((binding, f))
                        if sources.contains(&(f.fact_type(), binding.field.as_str()))
                            && f.field(&binding.field).as_ref() == a.params.get(param.name) =>
                    {
                        if spec.destructive && !f.assurance.is_outside_guest() {
                            let corroborated = f.body.object_path().is_some_and(|path| {
                                let views: Vec<_> = facts.crossviews_for(path).collect();
                                !views.is_empty()
                                    && views.iter().all(|v| {
                                        v.consistent
                                            && v.guest_sha256.as_ref() == f.body.object_sha256()
                                            && v.out_of_guest_sha256.as_ref() == f.body.object_sha256()
                                    })
                            });
                            if !corroborated {
                                deny(Rule::Pr4, "destructive_fact_untrusted");
                            }
                        }
                        if let FactBody::FileObject(file) = &f.body
                            && !file.is_regular()
                        {
                            deny(Rule::Pr6, "regular_file_required");
                        }
                        if let FactBody::AuthorizedKey(key) = &f.body {
                            if key.lab_identity
                                || key.account == "root"
                                || crate::paths::is_root_authorized_keys_path(&key.path)
                            {
                                deny(Rule::Pr8, "protected_key");
                            }
                            if let Err(e) = i.target_policy.check_authorized_key_removal(
                                &p.target.target_id,
                                &key.path,
                                &key.fingerprint,
                            ) {
                                deny(Rule::Pr8, e.code());
                            }
                        }
                        if let FactBody::Account(account) = &f.body
                            && (account.uid < 1000 || account.admin)
                        {
                            deny(Rule::Pr8, "protected_account");
                        }
                        if let FactBody::ProcessObject(proc) = &f.body
                            && (proc.pid <= 1
                                || proc.exe_path.contains("spudguard")
                                || proc.exe_path.contains("wazuh")
                                || proc.exe_path.contains("sshd")
                                || crate::paths::is_protected_program(&proc.exe_path))
                        {
                            deny(Rule::Pr8, "protected_process");
                        }
                    }
                    _ => deny(Rule::Pr4, "fact_binding_mismatch"),
                }
            }
        }
        for group in spec.same_fact {
            let mut aliases = group.iter().filter_map(|name| a.bindings.get(*name).map(|b| b.alias));
            let first = aliases.next();
            if first.is_none() || aliases.any(|n| Some(n) != first) {
                deny(Rule::Pr7, "identity_triple_mismatch");
            }
        }
        for name in ["path", "unit_path"] {
            if let Some(path) = a.params.get(name).and_then(|v| v.as_str()) {
                let mode = a.params.get("mode").and_then(|v| v.as_str());
                if crate::paths::check_path(a.verb, path, mode).is_err()
                    || i.target_policy.resolve_path(&p.target.target_id, path).is_err()
                {
                    deny(Rule::Pr6, "path_refused");
                }
            }
        }
        let primary = a.evidence.iter().any(|e| matches!(e,EvidenceRef::Event(id) if i.primary_events.contains(id)));
        let fact =
            a.evidence.iter().any(|e| matches!(e,EvidenceRef::Fact(id) if facts.get(*id).is_some_and(|f|f.implicated)));
        if !primary || !fact || a.bindings.values().any(|b| !a.evidence.contains(&EvidenceRef::Fact(b.alias))) {
            deny(Rule::Pr10, "primary_and_fact_required");
        }
        if spec.is_executable_change() && !spec.rehearsable {
            deny(Rule::Pr13, "verb_unrehearsable");
        }
        out.actions.push(typed);
    }
    if out.reasons.is_empty()
        && let Err(e) = check_file_removal_set(&out.actions)
    {
        let rule = match e.code() {
            "file_removal_set_capacity" => Rule::Pr9,
            "file_removal_path_reused"
            | "file_removal_identity_reused"
            | "action_path_reused"
            | "action_identity_reused" => Rule::Pr7,
            // The remaining helper refusals come from canonical_abs_path.
            _ => Rule::Pr6,
        };
        out.reasons.push((rule, e.code()));
    }
    if !out.reasons.is_empty() {
        out.actions.clear();
    }
    out
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        catalogue::{ApplyMode, VerbClass},
        facts::tests::file_fact,
        playbook::{RuleFamily, RuleRole},
        proposal::*,
        rehearsal::{RehearsalTier, VCheck},
    };
    use spud_proto::types::{AssetClass, CaseId, EvidencePackId, ProposalId, Protection};
    const NOW: i64 = 1_762_092_100;
    struct Local {
        protected: bool,
        changed: bool,
    }
    impl TargetPolicy for Local {
        fn check_target(&self, _: &ProposalTarget) -> Result<(), Rejected> {
            if self.protected { Err(Rejected::new("protected_target")) } else { Ok(()) }
        }
        fn permits(&self, _: &str, _: VerbClass) -> bool {
            true
        }
        fn resolve_path(&self, _: &str, _: &str) -> Result<(), Rejected> {
            Ok(())
        }
        fn facts_match_live(&self, _: &str, _: &FactSet) -> Result<(), Rejected> {
            if self.changed { Err(Rejected::new("changed")) } else { Ok(()) }
        }
        fn preservation_verified(&self, _: &RemediationProposal) -> Result<(), Rejected> {
            Ok(())
        }
        fn rehearsal_verified(&self, _: &RehearsalReceipt) -> Result<(), Rejected> {
            Ok(())
        }
        fn check_authorized_key_removal(&self, _: &str, _: &str, fingerprint: &str) -> Result<(), Rejected> {
            // Fixture inventory only. There is no live inventory adapter yet.
            if fingerprint == format!("SHA256:{}", "A".repeat(43)) {
                Ok(())
            } else if fingerprint == format!("SHA256:{}", "B".repeat(43)) {
                Err(Rejected::new("protected_key"))
            } else {
                Err(Rejected::new("key_inventory_unqualified"))
            }
        }
    }
    pub(crate) fn fixture() -> (RemediationProposal, EventId) {
        let fact = file_fact(1, "/etc/systemd/system/drill.service", true);
        let facts = FactSet::new(vec![fact.clone()]).unwrap();
        let event = EventId::parse(&format!("evt-{}", "a".repeat(64))).unwrap();
        let actions = playbook::candidates(RuleFamily::Persistence, RuleRole::Subject, &facts, event.clone()).unwrap();
        assert_eq!(actions.len(), 1);
        let p = RemediationProposal {
            schema: spud_proto::types::remediation::PROPOSAL_SCHEMA_V2.into(),
            proposal_id: ProposalId::new_v4(),
            case_ids: vec![CaseId::new_v4()],
            hold_id: Some(ManifestId::new_v4()),
            created_at: NOW,
            target: ProposalTarget {
                target_id: "fixture-vm".into(),
                wazuh_agent: None,
                class: AssetClass::PveQemu,
                cluster_or_host: "fixture".into(),
                node: "fixture-node".into(),
                vmid: Some(9901),
                protection_class: Protection::Disposable,
                registry_digest: Sha256Hex::zero(),
            },
            evidence_pack: Some(EvidencePackRef {
                pack_id: EvidencePackId::new_v4(),
                digest: Sha256Hex::zero(),
                sealed_at: NOW,
                anchored: true,
                snapshots: std::collections::BTreeMap::from([("S0".into(), "snap0".into())]),
                backups: std::collections::BTreeMap::from([
                    ("B0".into(), "backup0".into()),
                    ("B_pre".into(), "backuppre".into()),
                ]),
                baseline_assurance: CleanAssurance::ProvablyClean,
                dwell_caveat_acknowledged: false,
            }),
            facts: vec![fact],
            playbook: PlaybookRef {
                id: "pb.persistence.v1".into(),
                trigger_rules: vec!["100766".into()],
                rule_role: RuleRole::Subject,
                digest: Sha256Hex::zero(),
            },
            threat_class: crate::threat::ThreatClass::UserlandInert,
            verdict_advisory: None,
            apply_mode: ApplyMode::OfflineHelper,
            actions,
            human_tasks: Vec::new(),
            not_recommended: Vec::new(),
            computed: Computed {
                blast_radius: BlastRadius {
                    vmids: vec![9901],
                    services_affected: vec![],
                    data_loss: catalogue::DataLoss::None,
                },
                downtime: Downtime::UntilVerified,
                reversibility: catalogue::Reversibility::Full,
                on_apply_failure: ON_APPLY_FAILURE.into(),
            },
            rehearsal: Some(RehearsalRef { tier: RehearsalTier::Rh0, proves: REHEARSAL_PROVES.into() }),
            verification_plan: vec![VCheck::V1, VCheck::V2, VCheck::V6, VCheck::V7, VCheck::V8],
            release_plan: Some(ReleasePlan {
                post_verify_tier: "Q1-hold".into(),
                observe_hours: 24,
                stages: vec!["Q1-hold".into(), "Q0".into()],
                each_stage_signed: true,
            }),
            ai: AiSummary::unavailable(),
            policy: PolicyStamp {
                version: "rp-policy/2".into(),
                digest: Sha256Hex::zero(),
                result: PolicyResultTag::Pending,
                reasons: vec![],
            },
            digest: Sha256Hex::zero(),
        }
        .seal()
        .unwrap();
        (p, event)
    }
    fn input<'a>(
        p: &'a RemediationProposal,
        events: &'a [EventId],
        local: &'a Local,
        target: &'a Sha256Hex,
    ) -> PolicyInput<'a> {
        PolicyInput {
            proposal: p,
            stage: Stage::Plan,
            now: NOW,
            contained_at: NOW - 200,
            hold: p.hold_id.map(|id| (id, LeaseMode::Hold, QuarantineLevel::Q2)),
            target_policy: local,
            primary_events: events,
            target_state_digest: target,
            rehearsal: None,
            capacity_ok: true,
            rollback_ready: true,
            other_open: false,
            attempts: 0,
            rebuilds: 0,
            authority_verified: false,
            approver_device_implicated: false,
            frozen: false,
        }
    }
    pub(crate) fn key_proposal(
        path: &str,
        account: &str,
        fingerprint: char,
        lab_identity: bool,
    ) -> (RemediationProposal, EventId) {
        use crate::facts::{Assurance, AuthorizedKey, Fact, FactAlias, KeyOptionsClass};
        let (mut p, event) = fixture();
        let key = Fact::new(
            FactAlias::new(2).unwrap(),
            "file_restore.b0",
            Assurance::OutOfGuest,
            NOW,
            true,
            FactBody::AuthorizedKey(AuthorizedKey {
                path: path.into(),
                account: account.into(),
                fingerprint: format!("SHA256:{}", fingerprint.to_string().repeat(43)),
                options_class: KeyOptionsClass::None,
                lab_identity,
                line_sha256: Sha256Hex::zero(),
            }),
        )
        .unwrap();
        p.facts.push(key.clone());
        let action = &mut p.actions[0];
        action.verb = Verb::RemoveAuthorizedKey;
        action.params.clear();
        action.bindings.clear();
        for name in ["path", "fingerprint"] {
            action.params.insert(name.into(), key.field(name).unwrap());
            action.bindings.insert(name.into(), Binding::new(key.alias, name).unwrap());
        }
        action.evidence = vec![EvidenceRef::Event(event.clone()), EvidenceRef::Fact(key.alias)];
        action.postcondition = action.verb.spec().postcondition.into();
        (p.seal().unwrap(), event)
    }

    #[test]
    fn legacy_key_proposals_parse_and_remain_human_tasks() {
        let (p, _) = key_proposal("/home/example/.ssh/authorized_keys", "example", 'a', false);
        let bytes = p.canonical_bytes().unwrap();
        let parsed = RemediationProposal::parse(&bytes).unwrap();
        assert_eq!(parsed.digest, p.digest);
        assert!(parsed.actions.iter().all(|a| a.file_binding.is_none()));
        assert_eq!(crate::execution::proposal_human_tasks(&parsed).unwrap(), vec!["human_task_key_inventory"]);
    }
    fn key_rehearsal(p: &RemediationProposal, state: &Sha256Hex) -> RehearsalReceipt {
        RehearsalReceipt {
            proposal_digest: p.digest.clone(),
            target_state_digest: state.clone(),
            tier: RehearsalTier::Rh0,
            checks: vec![VCheck::V1, VCheck::V2, VCheck::V6, VCheck::V7, VCheck::V8],
            expected_diff: Sha256Hex::zero(),
            observed_diff: Sha256Hex::zero(),
            finished_at: NOW,
            clone_nicless: true,
            clone_never_started: true,
            seeded_known_good: false,
        }
    }

    #[test]
    fn er04_apply_protects_root_and_inventory_keys_independently_of_labels() {
        let local = Local { protected: false, changed: false };
        let state = Sha256Hex::zero();
        for (path, account, fingerprint, lab_identity, allowed) in [
            ("/home/alice/.ssh/authorized_keys", "alice", 'A', false, true),
            ("/home/alice/.ssh/authorized_keys2", "alice", 'A', false, true),
            ("/root/.ssh/authorized_keys", "root", 'A', false, false),
            ("/root/.ssh/authorized_keys2", "root", 'A', false, false),
            (&format!("/home/{}/.ssh/authorized_keys", "root"), "root", 'A', false, false),
            ("/home/alice/.ssh/authorized_keys", "alice", 'A', true, false),
            // B is protected in the executor-owned test inventory despite a false fact flag.
            ("/home/alice/.ssh/authorized_keys", "alice", 'B', false, false),
            // C has no qualified inventory result.
            ("/home/alice/.ssh/authorized_keys", "alice", 'C', false, false),
        ] {
            let (p, event) = key_proposal(path, account, fingerprint, lab_identity);
            let primary = [event];
            let receipt = key_rehearsal(&p, &state);
            let mut i = input(&p, &primary, &local, &state);
            i.stage = Stage::Apply;
            i.authority_verified = true;
            i.rehearsal = Some(&receipt);
            let out = evaluate(&PolicyConfig::default(), &i);
            assert_eq!(out.apply_authorized(), allowed, "{path}: {:?}", out.reasons());
            assert_eq!(out.actions().is_empty(), !allowed);
            if !allowed {
                assert!(out.reasons().iter().any(|(rule, _)| *rule == Rule::Pr8));
            }
        }
    }

    #[test]
    fn er04_missing_key_inventory_adapter_refuses_even_with_valid_apply_gates() {
        struct NoKeyInventory;
        impl TargetPolicy for NoKeyInventory {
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
                Ok(())
            }
            fn preservation_verified(&self, _: &RemediationProposal) -> Result<(), Rejected> {
                Ok(())
            }
            fn rehearsal_verified(&self, _: &RehearsalReceipt) -> Result<(), Rejected> {
                Ok(())
            }
        }
        let (p, event) = key_proposal("/home/alice/.ssh/authorized_keys", "alice", 'A', false);
        let local = Local { protected: false, changed: false };
        let primary = [event];
        let state = Sha256Hex::zero();
        let receipt = key_rehearsal(&p, &state);
        let mut i = input(&p, &primary, &local, &state);
        i.target_policy = &NoKeyInventory;
        i.stage = Stage::Apply;
        i.authority_verified = true;
        i.rehearsal = Some(&receipt);
        let out = evaluate(&PolicyConfig::default(), &i);
        assert!(!out.apply_authorized());
        assert!(out.actions().is_empty());
        assert!(out.reasons().contains(&(Rule::Pr8, "key_inventory_unqualified")));
    }

    fn kill_proposal(exe_path: &str) -> (RemediationProposal, EventId) {
        use crate::facts::{Assurance, Fact, FactAlias, ProcessObject};
        let (mut p, event) = fixture();
        let process = Fact::new(
            FactAlias::new(2).unwrap(),
            "file_restore.b0",
            Assurance::OutOfGuest,
            NOW,
            true,
            FactBody::ProcessObject(ProcessObject {
                pid: 4242,
                start_time: 99,
                exe_path: exe_path.into(),
                exe_sha256: Sha256Hex::zero(),
                ppid: 1,
                euid: 0,
                auid: 1000,
                session: 1,
            }),
        )
        .unwrap();
        p.facts.push(process.clone());
        let action = &mut p.actions[0];
        action.verb = Verb::KillProcess;
        action.params.clear();
        action.bindings.clear();
        for name in ["pid", "start_time", "exe_sha256"] {
            action.params.insert(name.into(), process.field(name).unwrap());
            action.bindings.insert(name.into(), Binding::new(process.alias, name).unwrap());
        }
        action.evidence = vec![EvidenceRef::Event(event.clone()), EvidenceRef::Fact(process.alias)];
        action.postcondition = action.verb.spec().postcondition.into();
        (p.seal().unwrap(), event)
    }

    #[test]
    fn pr8_never_ends_a_process_of_the_defence() {
        let local = Local { protected: false, changed: false };
        let state = Sha256Hex::zero();
        for (exe_path, denied) in [
            // By name, wherever it is installed.
            ("/usr/bin/spudd", true),
            ("/usr/local/bin/spud-agent", true),
            ("/usr/local/sbin/spud-flowd", true),
            ("/opt/x/spud-feedsd", true),
            ("/opt/x/spud-netsensord", true),
            ("/opt/x/spudctl", true),
            ("/opt/x/spud-block-apply", true),
            ("/opt/x/sg-apply", true),
            ("/opt/x/sg-approval", true),
            ("/opt/x/sg-approver", true),
            ("/opt/x/sg-guardian", true),
            ("/opt/x/sg-notify", true),
            ("/opt/x/sg-table-load", true),
            ("/opt/x/sg-verify", true),
            // By place: a denied path, whatever the program is called.
            ("/usr/local/libexec/spudguard/sg-apply", true),
            ("/var/ossec/bin/ossec-agentd", true),
            ("/usr/local/bin/sg-new-tool", true),
            // Others' programs stay ordinary targets.
            ("/usr/bin/python3", false),
            ("/usr/bin/sg", false),
            ("/opt/x/sg-map", false),
            ("/opt/x/my-spud", false),
            ("/opt/spud-notes/editor", false),
            ("/dev/shm/miner", false),
        ] {
            let (p, event) = kill_proposal(exe_path);
            let primary = [event];
            let out = evaluate(&PolicyConfig::default(), &input(&p, &primary, &local, &state));
            let pr8 = out.reasons().contains(&(Rule::Pr8, "protected_process"));
            assert_eq!(pr8, denied, "{exe_path}: {:?}", out.reasons());
            // The process fact itself was bound, so PR8 is what decided.
            assert!(!out.reasons().contains(&(Rule::Pr4, "fact_binding_mismatch")), "{exe_path}");
        }
    }

    #[test]
    fn positive_plan_does_not_grant_apply_and_bound_fact_cannot_be_substituted() {
        let (p, event) = fixture();
        let primary = [event];
        let local = Local { protected: false, changed: false };
        let state = Sha256Hex::zero();
        let out = evaluate(&PolicyConfig::default(), &input(&p, &primary, &local, &state));
        assert!(out.valid(), "{:?}", out.reasons());
        assert!(!out.apply_authorized());
        assert_eq!(out.actions().len(), 1);
        let mut forged = p.clone();
        forged.actions[0].params.insert("inode".into(), catalogue::ParamValue::Int(999));
        forged = forged.seal().unwrap();
        let out = evaluate(&PolicyConfig::default(), &input(&forged, &primary, &local, &state));
        assert!(out.reasons().contains(&(Rule::Pr4, "fact_binding_mismatch")));
        assert!(out.actions().is_empty());
    }
    #[test]
    fn protected_targets_missing_hold_stale_facts_and_primary_citations_refuse() {
        let (p, event) = fixture();
        let primary = [event];
        let state = Sha256Hex::zero();
        for mode in 0..5 {
            let local = Local { protected: mode == 0, changed: mode == 4 };
            let mut i = input(&p, &primary, &local, &state);
            match mode {
                1 => i.hold = None,
                2 => i.now += 21601,
                3 => i.primary_events = &[],
                4 => i.stage = Stage::Apply,
                _ => {}
            }
            let out = evaluate(&PolicyConfig::default(), &i);
            assert!(!out.valid());
            assert!(out.actions().is_empty());
        }
    }
    #[test]
    fn apply_requires_independent_authority_and_bound_rehearsal() {
        let (p, event) = fixture();
        let primary = [event];
        let local = Local { protected: false, changed: false };
        let state = Sha256Hex::zero();
        let mut i = input(&p, &primary, &local, &state);
        i.stage = Stage::Apply;
        assert!(!evaluate(&PolicyConfig::default(), &i).valid());
        let receipt = RehearsalReceipt {
            proposal_digest: p.digest.clone(),
            target_state_digest: state.clone(),
            tier: RehearsalTier::Rh0,
            checks: vec![VCheck::V1, VCheck::V2, VCheck::V6, VCheck::V7, VCheck::V8],
            expected_diff: Sha256Hex::zero(),
            observed_diff: Sha256Hex::zero(),
            finished_at: NOW,
            clone_nicless: true,
            clone_never_started: true,
            seeded_known_good: false,
        };
        i.rehearsal = Some(&receipt);
        i.authority_verified = true;
        let out = evaluate(&PolicyConfig::default(), &i);
        assert!(out.valid(), "{:?}", out.reasons());
        assert!(out.apply_authorized());
        let mut changed = receipt.clone();
        changed.observed_diff = spud_proto::digest::sha256_hex(b"unexpected");
        i.rehearsal = Some(&changed);
        assert!(!evaluate(&PolicyConfig::default(), &i).valid());
    }
    // Transaction tests use the same policy fixtures, with an explicit test-only
    // admission boundary. This is not signature qualification.
    struct AdmittedFixture(Option<spud_proto::types::ActionManifest>);
    impl crate::execution::Admission for AdmittedFixture {
        fn admit(&mut self) -> Result<spud_proto::types::ActionManifest, Rejected> {
            self.0.take().ok_or(Rejected::new("approval_missing_or_replayed"))
        }
    }
    fn execution_manifest(p: &RemediationProposal, r: &RehearsalReceipt) -> spud_proto::types::ActionManifest {
        use spud_proto::types::*;
        let mut m = ActionManifest {
            schema: "spudguard.manifest.v2".into(),
            manifest_id: ManifestId::new_v4(),
            kind: ManifestKind::RemediateApply,
            containment_id: Some(LeaseId::new_v4()),
            case_id: p.case_ids[0].clone(),
            recommendation_id: "fixture".into(),
            plan_digest: Sha256Hex::zero(),
            evidence_digest: Sha256Hex::zero(),
            target_id: p.target.target_id.clone(),
            registry_serial: 1,
            registry_digest: p.target.registry_digest.clone(),
            policy_digest: Sha256Hex::zero(),
            level: QuarantineLevel::Q2,
            mode: LeaseMode::Hold,
            seconds: None,
            scope_nodes: vec![p.target.node.clone()],
            layers: vec![Layer::BridgeNft],
            allowances_digest: Sha256Hex::zero(),
            preserve: Default::default(),
            remediation: Some(RemediationBinding {
                proposal_digest: p.digest.clone(),
                rehearsal_receipt_digest: r.digest().unwrap(),
                apply_mode: "offline_helper".into(),
                steps_digest: spud_proto::digest(&p.actions).unwrap(),
                on_failure: "revert_S1_under_hold".into(),
            }),
            signed_at: NOW,
            not_after: NOW + 90,
            confirm_code: String::new(),
        };
        m.confirm_code = m.expected_confirm_code().unwrap();
        m.validate_shape().unwrap();
        m
    }
    #[test]
    fn transaction_approved_apply_policy_refusals_binding_expiry_and_replay() {
        use crate::execution::{self, Host, Object, RecordingHost};
        let (mut p, event) = fixture();
        let old = p.facts[0].clone();
        let mut body = old.body.clone();
        if let FactBody::FileObject(f) = &mut body {
            f.sha256 = spud_proto::digest::sha256_hex(b"fixture");
            f.size = 7;
        }
        let fact =
            crate::facts::Fact::new(old.alias, &old.source, old.assurance, old.collected_at, true, body).unwrap();
        let facts = FactSet::new(vec![fact.clone()]).unwrap();
        p.facts = vec![fact];
        p.actions = playbook::candidates(RuleFamily::Persistence, RuleRole::Subject, &facts, event.clone()).unwrap();
        p = p.seal().unwrap();
        let primary = [event];
        let state = Sha256Hex::zero();
        let r = key_rehearsal(&p, &state);
        let original = Object { device: 42, inode: 4242, mode: 0o100600, uid: 0, gid: 0, bytes: b"fixture".to_vec() };
        for mode in 0..7 {
            let mut host = RecordingHost::default();
            host.files.insert("/etc/systemd/system/drill.service".into(), original.clone());
            let local = Local { protected: mode == 1, changed: false };
            let mut proposal = p.clone();
            if mode == 2 {
                proposal.created_at -= 1;
            } // altered without resealing
            let mut m = execution_manifest(&p, &r);
            if mode == 3 {
                m.signed_at = NOW - 100;
                m.not_after = NOW - 10;
                m.confirm_code = m.expected_confirm_code().unwrap();
            }
            let mut authority = AdmittedFixture(if mode == 4 { None } else { Some(m) });
            let mut i = input(&proposal, &primary, &local, &state);
            i.stage = Stage::Apply;
            i.rehearsal = Some(&r);
            i.authority_verified = true; // cannot bypass Admission
            if mode == 5 {
                host.fail_at = Some(7);
            } // after mutation, before its durable completion
            let result = execution::apply(&mut host, &PolicyConfig::default(), i, &mut authority);
            if mode == 0 || mode == 6 {
                result.unwrap();
                assert!(host.files.is_empty());
                let mut i = input(&p, &primary, &local, &state);
                i.stage = Stage::Apply;
                i.rehearsal = Some(&r);
                assert!(execution::apply(&mut host, &PolicyConfig::default(), i, &mut authority).is_err());
                execution::rollback(&mut host).unwrap();
            } else {
                assert!(result.is_err(), "mode {mode}");
            }
            assert_eq!(host.read("/etc/systemd/system/drill.service").unwrap(), Some(original.clone()));
        }
    }

    fn remove(path: &str, device: u64, inode: u64) -> TypedAction {
        TypedAction::RemoveFile { path: path.into(), sha256: Sha256Hex::zero(), device, inode }
    }
    #[test]
    fn file_removal_set_refuses_reused_paths_before_identities_and_across_verbs() {
        let code = |actions: &[TypedAction]| check_file_removal_set(actions).err().map(|e| e.code());
        // Distinct paths and identities pass.
        assert_eq!(code(&[remove("/etc/cron.d/a", 1, 1), remove("/etc/cron.d/b", 1, 2)]), None);
        // Same canonical path, even with different submitted identities.
        assert_eq!(
            code(&[remove("/etc/cron.d/a", 1, 1), remove("/etc/cron.d/a", 1, 2)]),
            Some("file_removal_path_reused")
        );
        // A hard-link alias: two names, one nominal (device, inode).
        assert_eq!(
            code(&[remove("/etc/cron.d/a", 7, 9), remove("/tmp/alias", 7, 9)]),
            Some("file_removal_identity_reused")
        );
        // Same inode number on another device is a different object.
        assert_eq!(code(&[remove("/etc/cron.d/a", 7, 9), remove("/tmp/alias", 8, 9)]), None);
        // Every path collision is reported ahead of any identity collision.
        assert_eq!(
            code(&[
                remove("/etc/cron.d/a", 7, 9),
                remove("/tmp/alias", 7, 9),
                remove("/etc/cron.d/b", 1, 1),
                remove("/etc/cron.d/b", 1, 2),
            ]),
            Some("file_removal_path_reused")
        );
        // Regression: a removal and a replacement of one path, which the executor
        // refuses as duplicate_object, are refused by the plan too.
        let config =
            TypedAction::DeployReviewedConfig { path: "/etc/cron.d/a".into(), artifact_ref: "fixture-artifact".into() };
        assert_eq!(code(&[remove("/etc/cron.d/a", 1, 1), config]), Some("action_path_reused"));
        let unit = |path: &str, device: u64, inode: u64| TypedAction::DisableUnit {
            name: "fixture.service".into(),
            unit_path: path.into(),
            unit_sha256: Sha256Hex::zero(),
            device,
            inode,
            mode: catalogue::UnitMode::QuarantineFile,
        };
        assert_eq!(
            code(&[remove("/etc/systemd/system/fixture.service", 1, 1), unit("/etc/systemd/system/fixture.service", 1, 2)]),
            Some("action_path_reused")
        );
        assert_eq!(
            code(&[remove("/etc/cron.d/a", 3, 4), unit("/etc/systemd/system/fixture.service", 3, 4)]),
            Some("action_identity_reused")
        );
        // Actions without a path or identity never collide.
        let keep = TypedAction::KeepQuarantined { level: "Q2".into() };
        assert_eq!(code(&[keep.clone(), keep]), None);
        // Capacity and canonical form.
        let many: Vec<_> = (0..9).map(|i| remove(&format!("/etc/cron.d/f{i}"), 1, i)).collect();
        assert_eq!(code(&many), Some("file_removal_set_capacity"));
        for bad in ["", "/", "relative", "/etc/cron.d/../x", "/etc/cron.d//x", "/etc/cron.d/x/", "/etc/cron.d/a\nb"] {
            assert!(code(&[remove(bad, 1, 1)]).is_some(), "{bad:?}");
        }
    }
    #[test]
    fn hardlink_alias_removal_pair_is_refused_under_pr7_and_grants_nothing() {
        let (mut p, event) = fixture();
        // Two independently named facts that report one nominal object.
        let a = file_fact(1, "/etc/systemd/system/drill.service", true);
        let b = file_fact(2, "/etc/cron.d/drill-alias", true);
        let facts = FactSet::new(vec![a.clone(), b.clone()]).unwrap();
        p.facts = vec![a, b];
        p.actions = playbook::candidates(RuleFamily::Persistence, RuleRole::Subject, &facts, event.clone()).unwrap();
        assert_eq!(p.actions.len(), 2);
        let p = p.seal().unwrap();
        let primary = [event];
        let local = Local { protected: false, changed: false };
        let state = Sha256Hex::zero();
        let mut i = input(&p, &primary, &local, &state);
        let out = evaluate(&PolicyConfig::default(), &i);
        assert_eq!(out.reasons(), &[(Rule::Pr7, "file_removal_identity_reused")]);
        assert!(out.actions().is_empty());
        i.stage = Stage::Apply;
        i.authority_verified = true;
        assert!(!evaluate(&PolicyConfig::default(), &i).apply_authorized());
    }
    #[test]
    fn executor_refuses_unpaired_signed_and_typed_actions() {
        let (p, _) = fixture();
        let mut host = crate::execution::RecordingHost::default();
        let err = crate::execution::prepare_proposal(&mut host, &[], &p).unwrap_err();
        assert_eq!(err.code(), "execution_action_mismatch");
        assert!(host.events.is_empty() && host.journal.is_none());
    }
}
