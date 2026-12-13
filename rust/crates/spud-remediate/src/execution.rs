//! Confined remediation transaction. No authority is decoded from a proposal.
//! Recovery always undoes an interrupted transaction; it never grants a new apply.
use crate::{
    catalogue::TypedAction,
    manifest,
    policy::{self, PolicyConfig, PolicyInput, Stage},
};
use serde::{Deserialize, Serialize};
use spud_proto::{Rejected, Sha256Hex, types::ActionManifest};

pub type Result<T> = std::result::Result<T, Rejected>;
fn refuse<T>(code: &'static str) -> Result<T> {
    Err(Rejected::new(code))
}

/// Adapter MUST call the existing spud-response admission pipeline (signature,
/// trusted time, denylist, registry, identity, current hold, durable nonce ledger).
/// It returns the exact admitted manifest. No production permissive adapter exists.
pub trait Admission {
    fn admit(&mut self) -> Result<ActionManifest>;
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub device: u64,
    pub inode: u64,
    pub mode: u32,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    pub bytes: Vec<u8>,
}
impl Object {
    fn matches(&self, sha: &Sha256Hex, device: u64, inode: u64) -> bool {
        self.device == device && self.inode == inode && spud_proto::digest::sha256_hex(&self.bytes) == *sha
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<crate::unit_transaction::UnitPlan>,
    pub path: String,
    pub before: Object,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verb: Option<crate::Verb>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Prepared,
    Applying,
    Applied,
    Undoing,
    RolledBack,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub proposal: Sha256Hex,
    pub root_device: u64,
    pub root_inode: u64,
    pub steps: Vec<Step>,
    pub phase: Phase,
    pub cursor: usize,
}
/// All reads, durable journal writes, mutations and inverse effects cross here.
/// save must atomically replace and fsync file AND containing directory.
/// move_to_vault and restore must fsync both directories; neither may overwrite.
pub trait Host {
    fn unit_prepare(&mut self, _binding: &spud_proto::types::remediation::FileBinding) -> Result<Step> {
        refuse("unit_adapter_required")
    }
    fn unit_change(&mut self, _index: usize, _step: &Step, _undo: bool) -> Result<()> {
        refuse("unit_adapter_required")
    }
    fn unit_verify(&mut self, _index: usize, _step: &Step) -> Result<bool> {
        refuse("unit_adapter_required")
    }
    fn identity(&self) -> Result<(u64, u64)>;
    fn read(&mut self, path: &str) -> Result<Option<Object>>;
    fn read_for(&mut self, _verb: crate::Verb, path: &str) -> Result<Option<Object>> {
        self.read(path)
    }
    fn artifact(&mut self, _digest: &Sha256Hex) -> Result<Vec<u8>> {
        refuse("artifact_context_required")
    }
    fn install(&mut self, _index: usize, _step: &Step) -> Result<()> {
        refuse("replacement_adapter_required")
    }
    fn remove_replacement(&mut self, _step: &Step) -> Result<()> {
        refuse("replacement_adapter_required")
    }
    fn vaulted(&mut self, index: usize) -> Result<Option<Object>>;
    fn move_to_vault(&mut self, index: usize, step: &Step) -> Result<()>;
    fn restore(&mut self, index: usize, step: &Step) -> Result<()>;
    fn load(&mut self) -> Result<Option<Journal>>;
    fn save(&mut self, journal: &Journal) -> Result<()>;
}
/// Returns human tasks before any changes. No partial execution of a mixed plan.
pub fn human_tasks(actions: &[TypedAction]) -> Vec<&'static str> {
    actions
        .iter()
        .filter_map(|a| match a {
            TypedAction::RemoveFile { .. } | TypedAction::KeepQuarantined { .. } => None,
            TypedAction::CollectEvidence { .. } => Some("human_task_probe_adapter"),
            TypedAction::DisableUnit { .. } => Some("human_task_unit_links_and_mask"),
            TypedAction::RemoveAuthorizedKey { .. } => Some("human_task_key_inventory"),
            TypedAction::LockLocalAccount { .. } => Some("human_task_account_database"),
            TypedAction::RevertConfigFromBaseline { .. } | TypedAction::DeployReviewedConfig { .. } => {
                Some("human_task_artifact_custody")
            }
            TypedAction::KillProcess { .. } => Some("human_task_process_irreversible"),
            TypedAction::ReinstallPackageVerified { .. } | TypedAction::ApplySecurityUpdate { .. } => {
                Some("human_task_package_scripts_and_cache")
            }
            TypedAction::BlockIndicator { .. } => Some("human_task_network_adapter"),
            TypedAction::RestoreFromProtectedBackup { .. } | TypedAction::RebuildFromTemplate { .. } => {
                Some("human_task_snapshot_or_rebuild")
            }
        })
        .collect()
}
/// Defence in depth for every host adapter: only a regular file may be prepared for
/// removal or exact replacement. The confined adapter already refuses other types;
/// another adapter (or a fake) must not be able to widen that by returning one.
pub(crate) fn require_regular(object: &Object) -> Result<()> {
    if object.mode & 0o170000 == 0o100000 { Ok(()) } else { refuse("regular_file_required") }
}
fn prepare(host: &mut dyn Host, actions: &[TypedAction], digest: Sha256Hex) -> Result<Journal> {
    if actions.len() > 5 {
        return refuse("execution_action_budget");
    }
    if !human_tasks(actions).is_empty() {
        return refuse("human_task_required");
    }
    if host.load()?.is_some() {
        return refuse("journal_already_exists");
    }
    let mut steps = Vec::new();
    for a in actions {
        if let TypedAction::RemoveFile { path, sha256, device, inode } = a {
            crate::paths::check_path(crate::Verb::RemoveFile, path, None)?;
            let before = host.read(path)?.ok_or(Rejected::new("precondition_missing"))?;
            require_regular(&before)?;
            if before.bytes.len() > 65536 {
                return refuse("evidence_capacity");
            }
            if !before.matches(sha256, *device, *inode) {
                return refuse("precondition_changed");
            }
            if steps.iter().any(|s: &Step| s.path == *path || (s.before.device == *device && s.before.inode == *inode))
            {
                return refuse("duplicate_object");
            }
            steps.push(Step { unit: None, path: path.clone(), before, after: None, verb: None });
        }
    }
    let (root_device, root_inode) = host.identity()?;
    Ok(Journal { proposal: digest, root_device, root_inode, steps, phase: Phase::Prepared, cursor: 0 })
}
/// Human tasks in a signed proposal. Exact replacements still require policy admission.
pub fn proposal_human_tasks(p: &crate::RemediationProposal) -> Result<Vec<&'static str>> {
    let facts = p.fact_set()?;
    let mut tasks = Vec::new();
    for action in &p.actions {
        crate::file_binding::check(action, &facts)?;
        if matches!(
            action.file_binding,
            Some(
                spud_proto::types::remediation::FileBinding::RemoveAuthorizedKey { .. }
                    | spud_proto::types::remediation::FileBinding::Config { .. }
                    | spud_proto::types::remediation::FileBinding::DisableUnit { .. }
                    | spud_proto::types::remediation::FileBinding::LockLocalAccount { .. }
            )
        ) {
            continue;
        }
        tasks.extend(human_tasks(&[TypedAction::from_params(action.verb, &action.params)?]));
    }
    Ok(tasks)
}
pub(crate) fn prepare_proposal(host: &mut dyn Host, actions: &[TypedAction], p: &crate::RemediationProposal) -> Result<Journal> {
    // The pairing below must never silently drop a signed action or a typed one.
    if actions.len() != p.actions.len() {
        return refuse("execution_action_mismatch");
    }
    if host.load()?.is_some() {
        return refuse("journal_already_exists");
    }
    let mut steps = Vec::new();
    for (a, signed) in actions.iter().zip(&p.actions) {
        if let Some(binding) = &signed.file_binding {
            crate::file_binding::check(signed, &p.fact_set()?)?;
            let mut step = crate::file_binding::prepare(host, binding)?;
            if let TypedAction::DisableUnit { device, inode, .. } = a
                && (step.before.device, step.before.inode) != (*device, *inode)
            {
                return refuse("precondition_changed");
            }
            step.verb = Some(signed.verb);
            steps.push(step);
        } else {
            let j = prepare(host, std::slice::from_ref(a), p.digest.clone())?;
            steps.extend(j.steps);
        }
    }
    if steps.len() > 5 {
        return refuse("execution_action_budget");
    }
    for (i, step) in steps.iter().enumerate() {
        if steps.iter().take(i).any(|s| {
            s.path == step.path || (s.before.device, s.before.inode) == (step.before.device, step.before.inode)
        }) {
            return refuse("duplicate_object");
        }
    }
    let (root_device, root_inode) = host.identity()?;
    Ok(Journal { proposal: p.digest.clone(), root_device, root_inode, steps, phase: Phase::Prepared, cursor: 0 })
}
fn current(host: &mut dyn Host, step: &Step) -> Result<Option<Object>> {
    host.read_for(step.verb.unwrap_or(crate::Verb::RemoveFile), &step.path)
}
fn is_after(object: &Object, step: &Step) -> bool {
    step.after.as_ref() == Some(&object.bytes)
        && object.mode == step.before.mode
        && object.uid == step.before.uid
        && object.gid == step.before.gid
}
fn post(host: &mut dyn Host, index: usize, step: &Step) -> Result<bool> {
    if step.unit.is_some() {
        return host.unit_verify(index, step);
    }
    let target = current(host, step)?;
    Ok(match (&step.after, target) {
        (None, None) => true,
        (Some(_), Some(o)) => is_after(&o, step),
        _ => false,
    } && host.vaulted(index)?.as_ref() == Some(&step.before))
}
/// Operator dry-run: reruns plan policy and checks real preconditions, writes nothing.
pub fn dry_run(host: &mut dyn Host, cfg: &PolicyConfig, input: &PolicyInput<'_>) -> Result<Vec<&'static str>> {
    let out = policy::evaluate(cfg, input);
    if !out.valid() {
        return refuse("execution_policy_refused");
    }
    let tasks = proposal_human_tasks(input.proposal)?;
    if tasks.is_empty() {
        prepare_proposal(host, out.actions(), input.proposal)?;
    }
    Ok(tasks)
}
/// Approved operator entry point. The caller's authority_verified bit is ignored.
pub fn apply(
    host: &mut dyn Host,
    cfg: &PolicyConfig,
    mut input: PolicyInput<'_>,
    authority: &mut dyn Admission,
) -> Result<()> {
    input.authority_verified = false;
    if input.stage != Stage::Apply {
        return refuse("apply_stage_required");
    }
    let admitted = authority.admit()?;
    let rehearsal = input.rehearsal.ok_or(Rejected::new("rehearsal_required"))?;
    manifest::check(&admitted, input.proposal, rehearsal, input.target_state_digest, input.now)?;
    // Check expiry locally as well as in admission. A retained admission is not authority.
    if input.now >= admitted.not_after || admitted.signed_at.saturating_sub(input.now) > 30 {
        return refuse("approval_expired_or_changed");
    }
    input.authority_verified = true;
    let out = policy::evaluate(cfg, &input);
    if !out.apply_authorized() {
        return refuse("execution_policy_refused");
    }
    let mut journal = prepare_proposal(host, out.actions(), input.proposal)?;
    // Entire preimage evidence set is durable before the first target mutation.
    host.save(&journal)?;
    let result = run(host, &mut journal);
    if result.is_err() {
        rollback(host)?;
    }
    result
}
pub(crate) fn run(host: &mut dyn Host, j: &mut Journal) -> Result<()> {
    for (index, step) in j.steps.iter().enumerate() {
        j.phase = Phase::Applying;
        j.cursor = index;
        host.save(j)?;
        if current(host, step)?.as_ref() != Some(&step.before) {
            return refuse("precondition_changed");
        }
        if step.unit.is_some() {
            host.unit_change(index, step, false)?;
        } else {
            host.move_to_vault(index, step)?;
            if step.after.is_some() {
                host.install(index, step)?;
            }
        }
        if !post(host, index, step)? {
            return refuse("postcondition_failed");
        }
        j.cursor = index + 1;
        host.save(j)?;
    }
    j.phase = Phase::Applied;
    host.save(j)
}
/// Verify an applied transaction from the adapter's outside view. A failed
/// postcondition triggers undo under the original transaction; no release occurs.
pub fn verify(host: &mut dyn Host) -> Result<()> {
    let j = host.load()?.ok_or(Rejected::new("journal_missing"))?;
    if j.phase != Phase::Applied || host.identity()? != (j.root_device, j.root_inode) {
        return refuse("verification_state");
    }
    let result = (|| {
        for (index, step) in j.steps.iter().enumerate() {
            if !post(host, index, step)? {
                return refuse("postcondition_failed");
            }
        }
        Ok(())
    })();
    if result.is_err() {
        rollback(host)?;
    }
    result
}
/// Restart entry point: completed apply remains applied; every incomplete
/// transaction converges to rolled back. This never reuses admission to apply.
pub fn recover(host: &mut dyn Host) -> Result<()> {
    match host.load()? {
        None => Ok(()),
        Some(j) if j.phase == Phase::Applied => verify(host),
        Some(_) => rollback(host),
    }
}
/// Recovery/operator undo. Idempotent, including mutation completed but not journalled.
/// A conflicting new object is never overwritten. Evidence and terminal journal remain.
pub fn rollback(host: &mut dyn Host) -> Result<()> {
    let mut j = host.load()?.ok_or(Rejected::new("journal_missing"))?;
    if host.identity()? != (j.root_device, j.root_inode) {
        return refuse("journal_root_mismatch");
    }
    if j.phase == Phase::RolledBack {
        return Ok(());
    }
    j.phase = Phase::Undoing;
    host.save(&j)?;
    for (index, step) in j.steps.iter().enumerate().rev() {
        j.cursor = index;
        host.save(&j)?;
        if step.unit.is_some() {
            host.unit_change(index, step, true)?;
            continue;
        }
        match (current(host, step)?, host.vaulted(index)?) {
            (Some(current), None) if current == step.before => {}
            (None, Some(saved)) if saved == step.before => host.restore(index, step)?,
            (Some(o), Some(saved)) if saved == step.before && is_after(&o, step) => {
                host.remove_replacement(step)?;
                host.restore(index, step)?;
            }
            _ => return refuse("rollback_conflict"),
        }
        if current(host, step)?.as_ref() != Some(&step.before) || host.vaulted(index)?.is_some() {
            return refuse("rollback_postcondition_failed");
        }
        host.save(&j)?;
    }
    j.phase = Phase::RolledBack;
    host.save(&j)
}

/// Recording fake. Failure points surround every durable journal write and effect.
#[derive(Default)]
pub struct RecordingHost {
    pub files: std::collections::BTreeMap<String, Object>,
    pub vault: std::collections::BTreeMap<usize, Object>,
    pub journal: Option<Journal>,
    pub events: Vec<&'static str>,
    pub fail_at: Option<usize>,
    pub points: usize,
    pub skip_move_at: Option<usize>,
}
impl RecordingHost {
    fn point(&mut self, event: &'static str) -> Result<()> {
        self.events.push(event);
        self.points += 1;
        if self.fail_at == Some(self.points) {
            self.fail_at = None;
            return refuse("injected_failure");
        }
        Ok(())
    }
}
impl Host for RecordingHost {
    fn identity(&self) -> Result<(u64, u64)> {
        Ok((1, 1))
    }
    fn read(&mut self, path: &str) -> Result<Option<Object>> {
        Ok(self.files.get(path).cloned())
    }
    fn vaulted(&mut self, i: usize) -> Result<Option<Object>> {
        Ok(self.vault.get(&i).cloned())
    }
    fn load(&mut self) -> Result<Option<Journal>> {
        Ok(self.journal.clone())
    }
    fn save(&mut self, j: &Journal) -> Result<()> {
        self.point("before_journal")?;
        self.journal = Some(j.clone());
        self.point("after_journal")
    }
    fn install(&mut self, _i: usize, s: &Step) -> Result<()> {
        self.point("before_install")?;
        let mut o = s.before.clone();
        o.inode += 100;
        o.bytes = s.after.clone().ok_or(Rejected::new("journal_shape"))?;
        self.files.insert(s.path.clone(), o);
        self.point("after_install")
    }
    fn remove_replacement(&mut self, s: &Step) -> Result<()> {
        self.point("before_remove_replacement")?;
        self.files.remove(&s.path);
        self.point("after_remove_replacement")
    }
    fn move_to_vault(&mut self, i: usize, s: &Step) -> Result<()> {
        self.point("before_apply")?;
        if self.journal.is_none() {
            return refuse("evidence_missing");
        }
        if self.skip_move_at == Some(i) {
            return self.point("after_apply");
        }
        let file = self.files.remove(&s.path).ok_or(Rejected::new("precondition_missing"))?;
        self.vault.insert(i, file);
        self.point("after_apply")
    }
    fn restore(&mut self, i: usize, s: &Step) -> Result<()> {
        self.point("before_restore")?;
        let file = self.vault.remove(&i).ok_or(Rejected::new("vault_missing"))?;
        self.files.insert(s.path.clone(), file);
        self.point("after_restore")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (RecordingHost, Vec<TypedAction>) {
        let mut h = RecordingHost::default();
        let mut actions = Vec::new();
        for i in 1..=3 {
            let path = format!("/etc/cron.d/fixture-{i}");
            let object = Object { device: 1, inode: i, mode: 0o100600, uid: 0, gid: 0, bytes: vec![42] };
            actions.push(TypedAction::RemoveFile {
                path: path.clone(),
                sha256: spud_proto::digest::sha256_hex(&object.bytes),
                device: 1,
                inode: i,
            });
            h.files.insert(path, object);
        }
        (h, actions)
    }
    #[test]
    fn every_apply_and_undo_boundary_recovers_uncertain_effects() {
        for point in 1..=22 {
            let (mut h, actions) = fixture();
            let original = h.files.clone();
            let mut j = prepare(&mut h, &actions, Sha256Hex::zero()).unwrap();
            h.fail_at = Some(point);
            assert!(h.save(&j).and_then(|()| run(&mut h, &mut j)).is_err(), "point {point}");
            if h.journal.is_some() {
                rollback(&mut h).unwrap();
                rollback(&mut h).unwrap();
            }
            assert_eq!(h.files, original);
            assert!(h.vault.is_empty());
        }
        // Undo has two entry, six per step and two terminal boundaries.
        for point in 1..=22 {
            let (mut h, actions) = fixture();
            let original = h.files.clone();
            let mut j = prepare(&mut h, &actions, Sha256Hex::zero()).unwrap();
            h.save(&j).unwrap();
            run(&mut h, &mut j).unwrap();
            h.points = 0;
            h.fail_at = Some(point);
            assert!(rollback(&mut h).is_err(), "point {point}");
            rollback(&mut h).unwrap();
            assert_eq!(h.files, original);
            assert!(h.vault.is_empty());
        }
    }
    #[test]
    fn evidence_precedes_effect_replay_and_conflict_refuse() {
        let (mut h, actions) = fixture();
        let mut j = prepare(&mut h, &actions, Sha256Hex::zero()).unwrap();
        h.save(&j).unwrap();
        run(&mut h, &mut j).unwrap();
        assert_eq!(h.journal.as_ref().unwrap().phase, Phase::Applied);
        assert!(h.files.is_empty());
        assert!(prepare(&mut h, &actions, Sha256Hex::zero()).is_err());
        assert!(
            h.events.iter().position(|e| *e == "after_journal") < h.events.iter().position(|e| *e == "before_apply")
        );
        h.files.insert(j.steps[0].path.clone(), Object { bytes: vec![99], ..j.steps[0].before.clone() });
        assert_eq!(rollback(&mut h).unwrap_err().code(), "rollback_conflict");
        assert_eq!(h.files.get(&j.steps[0].path).unwrap().bytes, vec![99]);
    }
    #[test]
    fn unsupported_effects_are_human_tasks_and_preconditions_are_exact() {
        let (mut h, mut actions) = fixture();
        actions.push(TypedAction::KillProcess { pid: 99, start_time: 1, exe_sha256: Sha256Hex::zero() });
        assert_eq!(prepare(&mut h, &actions, Sha256Hex::zero()).unwrap_err().code(), "human_task_required");
        actions.pop();
        h.files.values_mut().next().unwrap().bytes.push(9);
        assert_eq!(prepare(&mut h, &actions, Sha256Hex::zero()).unwrap_err().code(), "precondition_changed");
        assert!(h.events.is_empty());
    }
    #[test]
    fn failed_postcondition_undoes_completed_steps_in_reverse() {
        let (mut h, actions) = fixture();
        let original = h.files.clone();
        let mut j = prepare(&mut h, &actions, Sha256Hex::zero()).unwrap();
        h.save(&j).unwrap();
        h.skip_move_at = Some(1);
        assert_eq!(run(&mut h, &mut j).unwrap_err().code(), "postcondition_failed");
        recover(&mut h).unwrap();
        assert_eq!(h.files, original);
        assert!(h.vault.is_empty());
        assert_eq!(h.journal.unwrap().phase, Phase::RolledBack);
    }
    #[test]
    fn recovery_keeps_verified_completed_apply_and_refuses_protected_paths() {
        let (mut h, actions) = fixture();
        let mut j = prepare(&mut h, &actions, Sha256Hex::zero()).unwrap();
        h.save(&j).unwrap();
        run(&mut h, &mut j).unwrap();
        recover(&mut h).unwrap();
        verify(&mut h).unwrap();
        assert_eq!(h.journal.as_ref().unwrap().phase, Phase::Applied);
        let (mut h, _) = fixture();
        let actions = vec![TypedAction::RemoveFile {
            path: "/etc/spudguard/authority".into(),
            sha256: Sha256Hex::zero(),
            device: 1,
            inode: 1,
        }];
        assert!(prepare(&mut h, &actions, Sha256Hex::zero()).is_err());
        assert!(h.events.is_empty());
    }

    #[test]
    fn nonregular_live_objects_are_refused_whatever_the_adapter_returns() {
        // FIFO, symlink, directory, socket, character and block device.
        for kind in [0o010000, 0o120000, 0o040000, 0o140000, 0o020000, 0o060000] {
            let (mut h, actions) = fixture();
            let original = h.files.clone();
            h.files.values_mut().for_each(|o| o.mode = kind | 0o600);
            let err = prepare(&mut h, &actions, Sha256Hex::zero()).unwrap_err();
            assert_eq!(err.code(), "regular_file_required", "mode {kind:o}");
            assert!(h.events.is_empty() && h.journal.is_none());
            assert_eq!(h.files.len(), original.len());
        }
        assert!(require_regular(&Object { device: 1, inode: 1, mode: 0o100000, uid: 0, gid: 0, bytes: vec![] }).is_ok());
    }
    #[test]
    fn repeated_paths_and_hardlink_aliases_refuse_before_any_effect() {
        let (mut h, actions) = fixture();
        let first = actions[0].clone();
        let repeated = vec![first.clone(), first.clone()];
        assert_eq!(prepare(&mut h, &repeated, Sha256Hex::zero()).unwrap_err().code(), "duplicate_object");
        // A second name for the same nominal object (a hard link as an adapter sees it).
        let alias = "/etc/cron.d/fixture-alias";
        let object = h.files["/etc/cron.d/fixture-1"].clone();
        h.files.insert(alias.into(), object.clone());
        let TypedAction::RemoveFile { sha256, device, inode, .. } = first.clone() else { unreachable!() };
        let aliased = vec![first, TypedAction::RemoveFile { path: alias.into(), sha256, device, inode }];
        assert_eq!(prepare(&mut h, &aliased, Sha256Hex::zero()).unwrap_err().code(), "duplicate_object");
        assert!(h.events.is_empty() && h.journal.is_none());
        assert_eq!(h.files[alias], object);
    }
    #[test]
    fn denied_empty_oversized_and_control_character_paths_refuse_before_reading() {
        let long_component = format!("/tmp/{}", "a".repeat(256));
        let oversized = format!("/tmp{}", "/a".repeat(2047));
        for path in [
            "",
            "/",
            "relative/x",
            "/etc/cron.d/../shadow",
            "/etc/cron.d//x",
            "/etc/cron.d/x/",
            "/etc/cron.d/a\nb",
            "/etc/cron.d/a\u{1b}b",
            "/etc/cron.d/a\0b",
            "/etc/cron.d/a b",
            long_component.as_str(),
            oversized.as_str(),
            "/etc/spudguard/x",
            "/var/ossec/etc/x",
            "/usr/local/bin/spudguard-x",
            "/etc/shadow-",
            "/etc/passwd",
            "/etc/ssh/sshd_config",
            "/root/x",
            "/home/example/.ssh",
            "/home/example/.ssh/authorized_keys",
            "/home/example/.ssh/id_fixture",
            "/etc/fixture.conf",
        ] {
            let mut h = RecordingHost::default();
            // A present regular object proves the refusal is the path rule, not absence.
            h.files.insert(path.into(), Object { device: 1, inode: 1, mode: 0o100600, uid: 0, gid: 0, bytes: vec![] });
            let action = TypedAction::RemoveFile {
                path: path.into(),
                sha256: spud_proto::digest::sha256_hex(&[]),
                device: 1,
                inode: 1,
            };
            let err = prepare(&mut h, &[action], Sha256Hex::zero()).unwrap_err();
            assert!(
                matches!(
                    err.code(),
                    "invalid_path" | "non_canonical_path" | "protected_path" | "path_not_in_allowed_roots"
                ),
                "{path:?}: {}",
                err.code()
            );
            assert!(h.events.is_empty() && h.journal.is_none());
        }
    }
}
