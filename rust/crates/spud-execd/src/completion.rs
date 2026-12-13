//! Durable completion markers for intents (`{seq}.done` in the state root).
//!
//! An intent without a trustworthy completion marker is an admission fence: the
//! executor cannot prove what the containment state is, so it refuses new work.
//! A marker is only ever written after readback proves its claim.
use crate::{bridge::NftRunner, durable::CapsJournal, journal::IntentJournal, recovery::WriterLock};
use spud_proto::{Rejected, Sha256Hex};
use spud_response::{
    containment::{Containment, ContainmentState},
    intent::{Intent, IntentAction},
};
use std::path::Path;

/// The effect this intent asked for was read back in place.
pub const EFFECT_VERIFIED: &[u8] = b"effect verified\n";
/// The effect this intent asked for was read back as gone.
pub const VERIFIED_ABSENT: &[u8] = b"verified absent\n";

/// The first intent whose completion cannot be proven, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uncertain {
    pub seq: u64,
    /// `missing` or `unreadable` (torn, wrong owner/mode, or unexpected text).
    pub reason: &'static str,
}
impl Uncertain {
    /// A plain description for a root terminal or the guardian log. It names
    /// only state-root-relative files, never their contents.
    pub fn describe(&self) -> String {
        format!(
            "intent {seq} (intents/{seq}.intent) has no trustworthy completion record ({seq}.done {reason}); \
             the executor cannot prove whether that change is in place, so it refuses new containment; \
             the evidence is kept in the state folder for owner review",
            seq = self.seq,
            reason = self.reason
        )
    }
}

fn marker(root: &Path, seq: u64) -> std::path::PathBuf {
    root.join(format!("{seq}.done"))
}

/// The first intent without a trustworthy completion, in sequence order.
/// Unreadable evidence counts as uncertain, never as complete.
pub fn first_uncertain(root: &Path, entries: &[Intent]) -> Option<Uncertain> {
    entries.iter().find_map(|i| {
        let path = marker(root, i.seq);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Some(Uncertain { seq: i.seq, reason: "missing" });
            }
            _ => {}
        }
        match crate::privfile::read_private_file_bounded(&path, 64) {
            Ok(body) if body == EFFECT_VERIFIED || body == VERIFIED_ABSENT => None,
            _ => Some(Uncertain { seq: i.seq, reason: "unreadable" }),
        }
    })
}

/// Settle an activation or renewal whose effect was rolled back.
///
/// Writes completions only when all of these hold, and otherwise refuses and
/// leaves the fence in place:
/// - the engine reports `ReleasedVerified` (undo clean and Rollback intent durable);
/// - the journal reread from disk ends with exactly this operation's effect intent at
///   `seq` (bound to `effect_digest`) and its Rollback intent at `seq + 1`, for the same
///   lease and target;
/// - neither completion exists yet;
/// - a fresh readback, independent of the engine's, shows the members absent.
///
/// Durable write order, so that a crash between any two writes leaves the node
/// fenced (some completion missing) or clean, never wrongly clean:
/// 1. caps `end` snapshot for the lease (the node is still fenced);
/// 2. `{seq+1}.done` for the Rollback intent (still fenced: `{seq}.done` missing);
/// 3. `{seq}.done` for the effect intent; only this last write lifts the fence.
#[allow(clippy::too_many_arguments)] // Each dependency is executor-local and named at the call site.
pub fn settle_rollback(
    root: &Path,
    caps: &mut CapsJournal,
    c: &Containment,
    effect_digest: &Sha256Hex,
    seq: u64,
    runner: &mut dyn NftRunner,
    batch: &crate::bridge::Batch,
    now: i64,
    lock: &WriterLock,
) -> Result<(), Rejected> {
    if c.state != ContainmentState::ReleasedVerified {
        return Err(Rejected::new("rollback_unverified"));
    }
    let next = seq.checked_add(1).ok_or(Rejected::new("rollback_unverified"))?;
    let entries = IntentJournal::open(&root.join("intents"))?.entries()?;
    let [.., effect, rollback] = entries.as_slice() else {
        return Err(Rejected::new("rollback_unverified"));
    };
    // A renewal's Change intent names the renewal manifest; its Rollback (and an
    // activation's two intents) name the lineage's last completed manifest.
    let lineage = c.manifests.last();
    let effect_ok = match effect.action {
        IntentAction::Apply => effect.manifest_digest.as_ref() == lineage && Some(effect_digest) == lineage,
        IntentAction::Change => effect.manifest_digest.as_ref() == Some(effect_digest),
        _ => false,
    };
    if !effect_ok
        || effect.seq != seq
        || rollback.seq != next
        || rollback.action != IntentAction::Rollback
        || effect.lease_id != c.lease_id
        || rollback.lease_id != c.lease_id
        || rollback.manifest_digest.as_ref() != lineage
        || effect.target_id != c.target_id
        || rollback.target_id != c.target_id
    {
        return Err(Rejected::new("rollback_unverified"));
    }
    if first_uncertain(root, std::slice::from_ref(effect)).map(|u| u.reason) != Some("missing")
        || first_uncertain(root, std::slice::from_ref(rollback)).map(|u| u.reason) != Some("missing")
    {
        return Err(Rejected::new("rollback_unverified"));
    }
    if !runner.absent(batch).unwrap_or(false) {
        return Err(Rejected::new("rollback_unverified"));
    }
    caps.ended(&c.lease_id, now, lock)?;
    #[cfg(debug_assertions)]
    crate::failure::point("rollback-settle-caps-ended");
    write(&marker(root, next))?;
    #[cfg(debug_assertions)]
    crate::failure::point("rollback-settle-rollback-done");
    write(&marker(root, seq))
}

/// Record a verified-absent completion for `seq` after a guardian release.
pub(crate) fn record_absent(root: &Path, seq: u64) -> Result<(), Rejected> {
    write(&marker(root, seq))
}

fn write(path: &Path) -> Result<(), Rejected> {
    crate::privfile::create_private_file_excl(path, VERIFIED_ABSENT).map_err(|_| Rejected::new("dispatch_write_uncertain"))
}
