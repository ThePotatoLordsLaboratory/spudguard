//! Startup ownership reconciliation. This module never submits effects or re-arms.
//! Intent without completion is ambiguous and is cleanup-only, never active authority.
use crate::recovery::CleanupPlan;
use spud_proto::{Rejected, Sha256Hex};
use spud_response::intent::{Intent, IntentAction};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, PartialEq, Eq)]
pub enum Disposition {
    /// No intent owns the saved plan. It cannot authorize activation.
    Orphan,
    /// Durable effect intent exists, but no durable completion is available.
    CleanupOnly,
    /// A release/rollback was recorded; retry removal even before the old deadline.
    Release,
}
#[derive(Debug)]
pub struct Ownership {
    pub lease_id: Option<spud_proto::types::LeaseId>,
    pub plan_digest: Sha256Hex,
    pub disposition: Disposition,
}
/// Validate all plan/intent relationships, including renew lineage and member ownership.
/// Current v2 plans plus intents lack completion records, so no ACTIVE state is inferred.
pub fn startup(intents: &[Intent], plans: &[CleanupPlan]) -> Result<Vec<Ownership>, Rejected> {
    startup_retired(intents, plans, &BTreeSet::new())
}
/// Validate durable cleanup tombstones before retiring historical ownership.
/// Every plan and intent is still decoded and checked, including retired ones.
pub(crate) fn startup_at(
    root: &std::path::Path,
    intents: &[Intent],
    plans: &[CleanupPlan],
) -> Result<Vec<Ownership>, Rejected> {
    let mut retired = BTreeSet::new();
    for plan in plans {
        if retired_at(root, &plan.manifest_digest)? {
            retired.insert(plan.manifest_digest.clone());
        }
    }
    startup_retired(intents, plans, &retired)
}
const TOMBSTONE: &[u8] = b"spudguard.cleanup-tombstone.v1\n";
/// Whether this plan has a cleanup tombstone. Only a plain absent name means no:
/// a link (dangling or not) or any other damage is a fault, never "not retired". The one
/// exception is the beginning of a tombstone, which a crash leaves.
pub(crate) fn retired_at(root: &std::path::Path, digest: &Sha256Hex) -> Result<bool, Rejected> {
    let path = root.join(format!("{digest}.released"));
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(Rejected::new("tombstone_integrity")),
        Ok(_) => {}
    }
    match crate::privfile::read_private_file_bounded(&path, 64) {
        Ok(body) if body == TOMBSTONE => Ok(true),
        // A crash while it was first written left it short. Nothing follows a tombstone before
        // it is durable, so the plan is not retired yet; `retire` finishes it.
        Ok(body) if TOMBSTONE.starts_with(&body) => Ok(false),
        _ => Err(Rejected::new("tombstone_integrity")),
    }
}
/// Durably retire a plan whose members are gone (or are about to be removed).
pub(crate) fn retire(root: &std::path::Path, digest: &Sha256Hex) -> Result<(), Rejected> {
    let path = root.join(format!("{digest}.released"));
    match crate::privfile::create_private_file_excl(&path, TOMBSTONE) {
        Ok(()) => Ok(()),
        Err(crate::ExecError::Io { source, .. }) if source.kind() == std::io::ErrorKind::AlreadyExists => {
            if retired_at(root, digest)? { Ok(()) } else { finish(&path) }
        }
        Err(_) => Err(Rejected::new("tombstone_write_failed")),
    }
}
/// Finish a tombstone that a crash left short. The caller holds the writer lock and has just
/// found a private regular file with the beginning of one.
fn finish(path: &std::path::Path) -> Result<(), Rejected> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
        .open(path)
        .and_then(|mut f| f.write_all(TOMBSTONE).and_then(|()| f.sync_all()))
        .map_err(|_| Rejected::new("tombstone_write_failed"))?;
    crate::privfile::sync_parent(path).map_err(|_| Rejected::new("tombstone_write_failed"))
}
fn startup_retired(
    intents: &[Intent],
    plans: &[CleanupPlan],
    retired: &BTreeSet<Sha256Hex>,
) -> Result<Vec<Ownership>, Rejected> {
    if intents.len() > crate::capacity::INTENTS || plans.len() > crate::capacity::PLANS {
        return Err(Rejected::new("recovery_capacity"));
    }
    let mut by_digest = BTreeMap::new();
    for p in plans {
        if by_digest.insert(p.manifest_digest.clone(), p).is_some() {
            return Err(Rejected::new("recovery_binding"));
        }
    }
    let mut lineage: BTreeMap<_, (&str, &CleanupPlan, bool)> = BTreeMap::new();
    let mut owned = BTreeMap::new();
    let mut used = BTreeSet::new();
    for (index, i) in intents.iter().enumerate() {
        if i.seq != index as u64 + 1 {
            return Err(Rejected::new("intent_sequence"));
        }
        if i.mode != spud_proto::types::LeaseMode::Lease || !crate::bridge::LEVELS.contains(&i.level) {
            return Err(Rejected::new("bridge_profile_unsupported"));
        }
        match i.action {
            IntentAction::Apply | IntentAction::Change => {
                let digest = i.manifest_digest.as_ref().ok_or(Rejected::new("recovery_plan_missing"))?;
                let plan = *by_digest.get(digest).ok_or(Rejected::new("recovery_plan_missing"))?;
                if !used.insert(digest.clone()) {
                    return Err(Rejected::new("recovery_duplicate_effect"));
                }
                if i.action == IntentAction::Apply {
                    if lineage.contains_key(&i.lease_id) {
                        return Err(Rejected::new("recovery_duplicate_apply"));
                    }
                    // Console cleanup has no synthetic signed Release intent.
                    // Its durable last-plan tombstone fences that lineage instead.
                    owned.retain(|_, owner| {
                        !lineage.get(owner).is_some_and(|(_, previous, _)| retired.contains(&previous.manifest_digest))
                    });
                    for m in &plan.members {
                        let key = (
                            m.container,
                            spud_proto::canonical(&m.key).map_err(|_| Rejected::new("recovery_binding"))?,
                        );
                        if owned.insert(key, i.lease_id).is_some() {
                            return Err(Rejected::new("recovery_member_overlap"));
                        }
                    }
                } else {
                    let (target, original, released) =
                        lineage.get(&i.lease_id).ok_or(Rejected::new("recovery_change_without_apply"))?;
                    if *released || *target != i.target_id || !same_members(original, plan) {
                        return Err(Rejected::new("recovery_change_ownership"));
                    }
                }
                lineage.insert(i.lease_id, (&i.target_id, plan, false));
            }
            IntentAction::Release | IntentAction::Rollback | IntentAction::BreakGlass => {
                let row = lineage.get_mut(&i.lease_id).ok_or(Rejected::new("recovery_release_without_apply"))?;
                if row.0 != i.target_id {
                    return Err(Rejected::new("recovery_release_ownership"));
                }
                row.2 = true;
                owned.retain(|_, owner| *owner != i.lease_id);
            }
        }
    }
    let mut result = Vec::new();
    for plan in plans {
        let owner = lineage.iter().find(|(_, (_, p, _))| p.manifest_digest == plan.manifest_digest);
        // Earlier renewal plans remain owned cleanup authority too.
        let old_owner = intents.iter().find(|i| i.manifest_digest.as_ref() == Some(&plan.manifest_digest));
        let lease_id = owner.map(|(id, _)| *id).or_else(|| old_owner.map(|i| i.lease_id));
        let disposition = match lease_id.and_then(|id| lineage.get(&id)) {
            Some((_, _, true)) => Disposition::Release,
            Some(_) => Disposition::CleanupOnly,
            None => Disposition::Orphan,
        };
        result.push(Ownership { lease_id, plan_digest: plan.manifest_digest.clone(), disposition });
    }
    Ok(result)
}
pub(crate) fn same_members(a: &CleanupPlan, b: &CleanupPlan) -> bool {
    a.members.len() == b.members.len()
        && a.members.iter().all(|x| b.members.iter().any(|y| x.container == y.container && x.key == y.key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use spud_proto::types::{LeaseId, LeaseMode, QuarantineLevel};
    fn plan(seed: &[u8]) -> CleanupPlan {
        CleanupPlan {
            manifest_digest: spud_proto::digest::sha256_hex(seed),
            members: vec![crate::nft::Member {
                container: "q_out",
                key: spud_proto::Value::from("tap100i0"),
                verdict: None,
            }],
        }
    }
    fn intent(seq: u64, action: IntentAction, plan: &CleanupPlan, id: LeaseId) -> Intent {
        Intent {
            schema: spud_response::intent::INTENT_SCHEMA_V1.into(),
            seq,
            action,
            lease_id: id,
            manifest_digest: Some(plan.manifest_digest.clone()),
            target_id: "fixture".into(),
            level: QuarantineLevel::Q2,
            mode: LeaseMode::Lease,
            desired_digest: plan.manifest_digest.clone(),
            expires_at: Some(1120),
            authority_deadline: None,
            created_at: 1000,
        }
    }
    #[test]
    fn orphan_ambiguous_renewal_and_release_never_rearm() {
        spud_response::denylist::enable_test_site();
        let a = plan(b"a");
        let b = plan(b"b");
        let id = LeaseId::new_v4();
        assert_eq!(startup(&[], &[plan(b"a")]).unwrap()[0].disposition, Disposition::Orphan);
        let apply = intent(1, IntentAction::Apply, &a, id);
        let renew = intent(2, IntentAction::Change, &b, id);
        let out = startup(&[apply.clone(), renew.clone()], &[plan(b"a"), plan(b"b")]).unwrap();
        assert!(out.iter().all(|o| o.disposition == Disposition::CleanupOnly));
        let release = intent(3, IntentAction::Release, &b, id);
        let out = startup(&[apply, renew, release], &[a, b]).unwrap();
        assert!(out.iter().all(|o| o.disposition == Disposition::Release));
    }
    #[test]
    fn released_members_can_be_owned_by_a_second_lease() {
        spud_response::denylist::enable_test_site();
        let a = plan(b"first");
        let b = plan(b"second");
        let id = LeaseId::new_v4();
        let apply = intent(1, IntentAction::Apply, &a, id);
        let release = intent(2, IntentAction::Release, &a, id);
        let next = intent(3, IntentAction::Apply, &b, LeaseId::new_v4());
        assert!(startup(&[apply, release, next], &[a, b]).is_ok());
    }
    #[test]
    fn only_last_plan_tombstone_retires_console_cleaned_lineage() {
        let a = plan(b"a");
        let b = plan(b"b");
        let c = plan(b"c");
        let id = LeaseId::new_v4();
        let intents = [
            intent(1, IntentAction::Apply, &a, id),
            intent(2, IntentAction::Change, &b, id),
            intent(3, IntentAction::Apply, &c, LeaseId::new_v4()),
        ];
        let plans = [a, b, c];
        assert!(startup_retired(&intents, &plans, &BTreeSet::new()).is_err());
        assert!(startup_retired(&intents, &plans, &BTreeSet::from([plans[0].manifest_digest.clone()])).is_err());
        assert!(startup_retired(&intents, &plans, &BTreeSet::from([plans[1].manifest_digest.clone()])).is_ok());
        assert!(startup_retired(&intents, &plans[..2], &BTreeSet::from([plans[1].manifest_digest.clone()])).is_err());
    }
    #[test]
    fn missing_plan_wrong_lineage_and_overlapping_owners_refuse() {
        spud_response::denylist::enable_test_site();
        let a = plan(b"a");
        let b = plan(b"b");
        let id = LeaseId::new_v4();
        let apply = intent(1, IntentAction::Apply, &a, id);
        assert!(startup(std::slice::from_ref(&apply), &[]).is_err());
        let renew = intent(2, IntentAction::Change, &b, LeaseId::new_v4());
        assert!(startup(&[apply.clone(), renew], &[plan(b"a"), plan(b"b")]).is_err());
        let other = intent(2, IntentAction::Apply, &b, LeaseId::new_v4());
        assert!(startup(&[apply, other], &[a, b]).is_err());
    }
}
