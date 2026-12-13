//! Detector learning state on disk: load at start, periodic atomic saves, quarantine of bad files.
//!
//! The file holds device addresses the detector learned; it is never logged and no field from the
//! snapshot appears in the health record beyond load/save metadata.

use crate::detector::{DetectorState, MAX_LEARNED};
use crate::error::FlowError;
use crate::model::parse_mac;
use serde::{Deserialize, Serialize};
use spud_proto::digest::sha256_hex;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// On-disk format name. It never changes; the version below does.
pub const STATE_FORMAT: &str = "spudguard.flow-detector-state";
/// Supported `version` field; future writers may bump it, readers must keep accepting this.
pub const STATE_VERSION: u32 = 1;
/// Largest state file read or written.
pub const MAX_STATE_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Set-aside copies of refused state files kept beside the state file (the newest; older go).
pub const MAX_REJECTED_KEPT: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateLoaded {
    /// No `state` path configured, or no file present at start.
    None,
    /// A valid file was restored.
    Loaded,
    /// A file was present but refused; the service started fresh.
    Rejected,
}

impl StateLoaded {
    pub fn label(self) -> &'static str {
        match self {
            StateLoaded::None => "none",
            StateLoaded::Loaded => "loaded",
            StateLoaded::Rejected => "rejected",
        }
    }
}

/// Outcome of attempting to load persisted detector state.
#[derive(Clone, Debug)]
pub struct StateLoadOutcome {
    pub loaded: StateLoaded,
    pub reject_reason: Option<&'static str>,
    /// The restored state when `loaded`. When refused only as `state_too_old`, the file's valid
    /// learned lists (its learning start times are not used); otherwise `None` when refused.
    pub snapshot: Option<DetectorState>,
    pub saved_at_unix: Option<u64>,
    pub bytes: Option<u64>,
}

impl StateLoadOutcome {
    pub fn fresh() -> Self {
        StateLoadOutcome { loaded: StateLoaded::None, reject_reason: None, snapshot: None, saved_at_unix: None, bytes: None }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFileV1 {
    format: String,
    version: u32,
    saved_at_unix: u64,
    digest: String,
    snapshot: DetectorState,
}

/// Refuse snapshots that violate detector bounds or carry unusable addresses.
pub fn snapshot_accepts(st: &DetectorState) -> bool {
    if !st.started.is_finite() || !st.device_started.is_finite() {
        return false;
    }
    if st.known_macs.len() > MAX_LEARNED || st.admin_paths.len() > MAX_LEARNED {
        return false;
    }
    if !st.known_macs.iter().all(|m| parse_mac(m).is_some()) {
        return false;
    }
    st.admin_paths.iter().all(|(s, d, _)| s.parse::<IpAddr>().is_ok() && d.parse::<IpAddr>().is_ok())
}

/// Same-second copies tried before a quarantine gives up (`<name>.rejected.<secs>-<n>`).
const MAX_SAME_SECOND: u32 = 100;
/// Directory entries looked at when pruning old copies.
const MAX_PRUNE_SCAN: usize = 10_000;

fn rejected_path(path: &Path, now_unix: u64, n: u32) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    if n == 0 {
        name.push(format!(".rejected.{now_unix}"));
    } else {
        name.push(format!(".rejected.{now_unix}-{n}"));
    }
    PathBuf::from(name)
}

/// The order of a set-aside copy named after `base`: `(secs, n)` for `<base>.rejected.<secs>[-<n>]`,
/// `(0, 0)` for an older build's `<base>.rejected`, `None` for any other name.
fn rejected_order(name: &str, base: &str) -> Option<(u64, u32)> {
    let rest = name.strip_prefix(base)?.strip_prefix(".rejected")?;
    if rest.is_empty() {
        return Some((0, 0));
    }
    let rest = rest.strip_prefix('.')?;
    let (secs, n) = match rest.split_once('-') {
        Some((secs, n)) => (secs, Some(n)),
        None => (rest, None),
    };
    let digits = |t: &str| !t.is_empty() && t.len() <= 20 && t.bytes().all(|b| b.is_ascii_digit());
    if !digits(secs) || !n.is_none_or(digits) {
        return None;
    }
    Some((secs.parse().ok()?, n.map_or(Some(0), |n| n.parse().ok())?))
}

/// Remove the oldest set-aside copies of `path` beyond [`MAX_REJECTED_KEPT`], never `keep`.
fn prune_rejected(path: &Path, keep: &Path) {
    let Some(base) = path.file_name().and_then(|n| n.to_str()) else { return };
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut found: Vec<((u64, u32), PathBuf)> = entries
        .take(MAX_PRUNE_SCAN)
        .filter_map(|e| {
            let e = e.ok()?;
            let order = rejected_order(e.file_name().to_str()?, base)?;
            Some((order, e.path()))
        })
        .filter(|(_, p)| p.as_path() != keep)
        .collect();
    found.sort();
    let extra = found.len().saturating_sub(MAX_REJECTED_KEPT.saturating_sub(1));
    for (_, old) in found.into_iter().take(extra) {
        let _ = std::fs::remove_file(old);
    }
}

/// Rename a bad file aside as `<name>.rejected.<now_unix>` (`-1`, `-2`, … for more in one second),
/// then remove the oldest such copies so at most [`MAX_REJECTED_KEPT`] stay, the new one always
/// among them. An older build's single `<name>.rejected` counts as the oldest copy. Other names are
/// never touched.
pub fn quarantine_rejected(path: &Path, now_unix: u64) -> Result<(), FlowError> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let dest = (0..MAX_SAME_SECOND)
        .map(|n| rejected_path(path, now_unix, n))
        .find(|p| std::fs::symlink_metadata(p).is_err())
        .ok_or(FlowError::Output("state_quarantine_failed"))?;
    std::fs::rename(path, &dest).map_err(|_| FlowError::Output("state_quarantine_failed"))?;
    prune_rejected(path, &dest);
    Ok(())
}

/// Try to load detector state from `path`. Any failure starts fresh and quarantines when a file existed.
pub fn load_state(path: &Path, max_age_secs: u64, now_unix: u64) -> StateLoadOutcome {
    let Ok(bytes) =
        spud_store::fs::read_private_file_bounded(path, MAX_STATE_FILE_BYTES, spud_store::fs::ModeRule::OwnerOnly)
    else {
        // Only "no such name" is a first start. Anything under the name that cannot be read (a
        // dangling symbolic link included) is refused, never taken as "no file": that would start a
        // full silent learning period, and leave a name every later save refuses.
        let absent = std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
        if !absent {
            let reason = if std::fs::symlink_metadata(path)
                .ok()
                .is_some_and(|m| m.len() > MAX_STATE_FILE_BYTES)
            {
                Some("state_oversized")
            } else {
                Some("state_read_failed")
            };
            let _ = quarantine_rejected(path, now_unix);
            return StateLoadOutcome {
                loaded: StateLoaded::Rejected,
                reject_reason: reason,
                snapshot: None,
                saved_at_unix: None,
                bytes: None,
            };
        }
        return StateLoadOutcome::fresh();
    };
    if bytes.is_empty() {
        let _ = quarantine_rejected(path, now_unix);
        return StateLoadOutcome {
            loaded: StateLoaded::Rejected,
            reject_reason: Some("state_damaged"),
            snapshot: None,
            saved_at_unix: None,
            bytes: Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
        };
    }
    let file: StateFileV1 = match spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::with_max_bytes(MAX_STATE_FILE_BYTES as usize)) {
        Ok(v) => v,
        Err(_) => {
            let _ = quarantine_rejected(path, now_unix);
            return StateLoadOutcome {
                loaded: StateLoaded::Rejected,
                reject_reason: Some("state_damaged"),
                snapshot: None,
                saved_at_unix: None,
                bytes: Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
            };
        }
    };
    if file.format != STATE_FORMAT {
        let _ = quarantine_rejected(path, now_unix);
        return StateLoadOutcome {
            loaded: StateLoaded::Rejected,
            reject_reason: Some("state_damaged"),
            snapshot: None,
            saved_at_unix: None,
            bytes: Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
        };
    }
    if file.version != STATE_VERSION {
        let _ = quarantine_rejected(path, now_unix);
        return StateLoadOutcome {
            loaded: StateLoaded::Rejected,
            reject_reason: Some("state_unknown_version"),
            snapshot: None,
            saved_at_unix: None,
            bytes: Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
        };
    }
    let body = match spud_proto::canonical::to_vec_serialize(&file.snapshot) {
        Ok(b) => b,
        Err(_) => {
            let _ = quarantine_rejected(path, now_unix);
            return StateLoadOutcome {
                loaded: StateLoaded::Rejected,
                reject_reason: Some("state_damaged"),
                snapshot: None,
                saved_at_unix: None,
                bytes: Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
            };
        }
    };
    let digest = sha256_hex(&body);
    if digest.as_str() != file.digest {
        let _ = quarantine_rejected(path, now_unix);
        return StateLoadOutcome {
            loaded: StateLoaded::Rejected,
            reject_reason: Some("state_digest_mismatch"),
            snapshot: None,
            saved_at_unix: None,
            bytes: Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
        };
    }
    if !snapshot_accepts(&file.snapshot) {
        let _ = quarantine_rejected(path, now_unix);
        return StateLoadOutcome {
            loaded: StateLoaded::Rejected,
            reject_reason: Some("state_invalid"),
            snapshot: None,
            saved_at_unix: Some(file.saved_at_unix),
            bytes: Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
        };
    }
    if now_unix.saturating_sub(file.saved_at_unix) > max_age_secs {
        // Valid but old. The file is still set aside and the load still counts as refused, but the
        // learned devices and paths do not depend on the age, so they come back with it (the
        // caller keeps only those; the learning periods follow the bounded relearning).
        let _ = quarantine_rejected(path, now_unix);
        return StateLoadOutcome {
            loaded: StateLoaded::Rejected,
            reject_reason: Some("state_too_old"),
            snapshot: Some(file.snapshot),
            saved_at_unix: Some(file.saved_at_unix),
            bytes: Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
        };
    }
    StateLoadOutcome {
        loaded: StateLoaded::Loaded,
        reject_reason: None,
        snapshot: Some(file.snapshot),
        saved_at_unix: Some(file.saved_at_unix),
        bytes: Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
    }
}

/// Write `snapshot` atomically. `saved_at_unix` is stored in the envelope and used for age checks.
pub fn save_state(path: &Path, snapshot: &DetectorState, saved_at_unix: u64) -> Result<u64, FlowError> {
    let body = spud_proto::canonical::to_vec_serialize(snapshot).map_err(|_| FlowError::Encode("state_encode_failed"))?;
    let digest = sha256_hex(&body);
    let file = StateFileV1 {
        format: STATE_FORMAT.to_owned(),
        version: STATE_VERSION,
        saved_at_unix,
        digest: digest.as_str().to_owned(),
        snapshot: snapshot.clone(),
    };
    let bytes = serde_json::to_vec(&file).map_err(|_| FlowError::Encode("state_encode_failed"))?;
    if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(FlowError::Output("state_too_large"));
    }
    spud_store::fs::write_private_file_atomic(path, &bytes).map_err(|_| FlowError::Output("state_write_failed"))?;
    Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
}
