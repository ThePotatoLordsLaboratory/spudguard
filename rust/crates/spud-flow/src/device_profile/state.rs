//! The device-profile state file: a versioned envelope with a SHA-256 digest of the canonical
//! snapshot, written atomically (private temporary file, `fsync`, rename, directory `fsync`) and
//! read owner-only with a size cap. A missing file starts fresh; a damaged, foreign, oversized or
//! out-of-bounds file is refused and the run starts fresh. [`read`] never changes anything on
//! disk; [`set_aside`] moves a refused file to `<name>.rejected.<secs>` (the newest few kept) only
//! inside a private directory of this account and only for a single-link regular file or link
//! owned by that account ([`crate::paths::quarantine_private`]). [`load`] is the two together.
//!
//! Members added later (`HourSample::inside_new`, `DeviceProfile::inside_peer_full_hours`) are
//! left out while 0, so a file saved before them loads with its digest intact. The other way does
//! not hold: an older build refuses a file holding a member or a reason code it does not know and
//! starts fresh, so keep a copy of the file before an upgrade that may be rolled back.
//!
//! Memory: a full state (512 devices, every table at its cap) is about 10.4 MiB of JSON. The file
//! is checked by [`spud_proto::strict::validate`] (the same limits, accepting and refusing what
//! the strict parser does) and decoded by `serde_json` straight into the typed state, and the
//! digest is computed by `canonical_digest` as the canonical bytes are produced; neither step
//! builds a [`spud_proto::Value`] tree or a second copy of the encoding. The only large buffers are
//! the file's bytes while it is decoded and the bytes written by [`save`].
//!
//! Decoding parity with the former `spud_proto::from_slice` (strict parse, then decode of the
//! tree): every document reaching `serde_json` has passed the strict check (no floats, no
//! duplicate keys, no lone surrogates, UTF-8 without a BOM, the same budgets), and every struct
//! of the state refuses unknown fields. `serde_json` refuses one shape the tree decoder takes,
//! never written by [`save`]: the integer `-0` (read by `serde_json` as a float). A struct given
//! as an array with extra trailing elements was a second such shape until spud-proto `21858409`
//! made the tree decoder refuse unread array members too; both refuse it now. It accepts nothing
//! the tree decoder refused.
#![forbid(unsafe_code)]

mod canonical_hash;
#[cfg(test)]
mod tests;

use super::{ProfileState, state_accepts};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// On-disk format name.
pub const PROFILE_STATE_FORMAT: &str = "spudguard.device-profiles-state";
/// Version written and read.
pub const PROFILE_STATE_VERSION: u32 = 1;
/// Largest state file read or written.
pub const MAX_PROFILE_STATE_BYTES: u64 = 24 * 1024 * 1024;

const LIMITS: spud_proto::strict::Limits = spud_proto::strict::Limits {
    max_bytes: MAX_PROFILE_STATE_BYTES as usize,
    max_depth: 16,
    max_string_bytes: 4_096,
    max_container_items: 4_096,
    max_total_values: 4_000_000,
    allow_floats: false,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    version: u32,
    #[serde(rename = "saved_at_unix")]
    _saved_at_unix: u64,
    digest: String,
    snapshot: ProfileState,
}

/// The same envelope, borrowing the state to write (no copy of it is made).
#[derive(Serialize)]
struct EnvelopeRef<'a> {
    format: &'static str,
    version: u32,
    saved_at_unix: u64,
    digest: String,
    snapshot: &'a ProfileState,
}

/// How a load went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// `none`, `loaded` or `rejected`.
    pub state: &'static str,
    /// Why a file was refused.
    pub reason: Option<&'static str>,
    /// The state, when loaded.
    pub snapshot: Option<ProfileState>,
}

fn refused(reason: &'static str) -> Loaded {
    Loaded { state: "rejected", reason: Some(reason), snapshot: None }
}

/// Read the state at `path` without changing anything on disk. Never fails: a refused file is
/// named (`state: "rejected"`) and left where it is for [`set_aside`].
pub fn read(path: &Path) -> Loaded {
    let bytes = match spud_store::fs::read_private_file_bounded(path, MAX_PROFILE_STATE_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
        Ok(b) => b,
        Err(spud_store::StoreError::Missing) => return Loaded { state: "none", reason: None, snapshot: None },
        Err(e) => {
            if std::fs::symlink_metadata(path).is_err() {
                return Loaded { state: "none", reason: None, snapshot: None };
            }
            return refused(match e {
                spud_store::StoreError::TooLarge => "state_oversized",
                _ => "state_read_failed",
            });
        }
    };
    // Strict check first (no tree is built), then the typed decode of the same bytes.
    let parsed = match spud_proto::strict::validate(&bytes, &LIMITS) {
        Ok(()) => serde_json::from_slice::<Envelope>(&bytes).ok(),
        Err(_) => None,
    };
    // The raw bytes (up to 24 MiB) are not needed once decoded.
    drop(bytes);
    let Some(env) = parsed else { return refused("state_damaged") };
    if env.format != PROFILE_STATE_FORMAT {
        return refused("state_damaged");
    }
    if env.version != PROFILE_STATE_VERSION {
        return refused("state_unknown_version");
    }
    let Ok(digest) = canonical_digest(&env.snapshot) else { return refused("state_damaged") };
    if digest.as_str() != env.digest {
        return refused("state_digest_mismatch");
    }
    if let Err(reason) = state_accepts(&env.snapshot) {
        return refused(reason);
    }
    Loaded { state: "loaded", reason: None, snapshot: Some(env.snapshot) }
}

/// Set a refused state file aside (see the module notes); a missing file is not an error.
pub fn set_aside(path: &Path, now_unix: u64) -> Result<(), &'static str> {
    crate::paths::quarantine_private(path, now_unix).map_err(|_| "state_quarantine_failed")
}

/// [`read`], then [`set_aside`] when the file was refused. A refusal to set aside leaves the file
/// in place; the result still says `rejected`.
pub fn load(path: &Path, now_unix: u64) -> Loaded {
    let loaded = read(path);
    if loaded.state == "rejected" {
        let _ = set_aside(path, now_unix);
    }
    loaded
}

/// Write `state` atomically. Returns the bytes written.
pub fn save(path: &Path, state: &ProfileState, saved_at_unix: u64) -> Result<u64, &'static str> {
    state_accepts(state)?;
    let digest = canonical_digest(state).map_err(|_| "state_encode_failed")?.as_str().to_owned();
    let env = EnvelopeRef { format: PROFILE_STATE_FORMAT, version: PROFILE_STATE_VERSION, saved_at_unix, digest, snapshot: state };
    let bytes = serde_json::to_vec(&env).map_err(|_| "state_encode_failed")?;
    if bytes.len() as u64 > MAX_PROFILE_STATE_BYTES {
        return Err("state_too_large");
    }
    spud_store::fs::write_private_file_atomic(path, &bytes).map_err(|_| "state_write_failed")?;
    Ok(bytes.len() as u64)
}

/// SHA-256 (hex) of the canonical v1 JSON of `state`: the same value as
/// `sha256_hex(&spud_proto::canonical::to_vec_serialize(state)?)`, computed without building
/// either the value tree or the encoding (the `canonical_hash` module; proved equal in the tests).
pub(crate) fn canonical_digest(state: &ProfileState) -> Result<spud_proto::digest::Sha256Hex, &'static str> {
    canonical_hash::canonical_sha256(state).map_err(|_| "state_encode_failed")
}
