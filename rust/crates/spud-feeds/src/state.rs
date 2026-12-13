//! The durable state file: where each recorded input continues, and how far each receiver
//! stream has reserved sequence numbers.
//!
//! Written whole, atomically (`spud_store::fs::write_private_file_atomic`: temporary, fsync,
//! rename, directory fsync), `0600` in the private state directory, and only after the events it
//! covers are synced. A file that is present but cannot be read or does not parse stops the
//! program (`state_file_invalid`) rather than starting over: starting over would write every
//! recorded line again under the same numbers (harmless duplicates) but would also reuse
//! datagram sequence numbers, so the operator decides (move the file aside to start fresh).

use crate::input::Position;
use serde::{Deserialize, Serialize};
use spud_store::fs::ModeRule;
use std::collections::BTreeMap;
use std::path::Path;

pub const STATE_FORMAT: &str = "spudguard.feeds-state";
pub const STATE_VERSION: u32 = 1;
pub const MAX_STATE_BYTES: u64 = 64 * 1024;
/// Sequence numbers reserved at a time for a datagram stream. A crash skips at most this many.
pub const RESERVE_BLOCK: i64 = 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub format: String,
    pub version: u32,
    /// Recorded inputs by name (`unifi:NAME`, `truenas:NAME`, `dns:NAME`).
    pub inputs: BTreeMap<String, Position>,
    /// Datagram streams by stream id: the highest sequence number reserved.
    pub reserved: BTreeMap<String, i64>,
}

impl State {
    pub fn fresh() -> Self {
        State { format: STATE_FORMAT.into(), version: STATE_VERSION, ..State::default() }
    }

    /// Load the state file; absent is a fresh state, anything unreadable is refused.
    pub fn load(path: &Path) -> Result<Self, &'static str> {
        let bytes = match spud_store::fs::read_private_file_bounded(path, MAX_STATE_BYTES, ModeRule::OwnerOnly) {
            Ok(b) => b,
            Err(spud_store::StoreError::Missing) => return Ok(Self::fresh()),
            Err(_) => return Err("state_file_invalid"),
        };
        let state: State = serde_json::from_slice(&bytes).map_err(|_| "state_file_invalid")?;
        if state.format != STATE_FORMAT || state.version != STATE_VERSION || state.inputs.len() > 64 || state.reserved.len() > 8
        {
            return Err("state_file_invalid");
        }
        if state.reserved.values().any(|v| *v < 0) {
            return Err("state_file_invalid");
        }
        Ok(state)
    }

    pub fn save(&self, path: &Path) -> Result<(), &'static str> {
        let bytes = serde_json::to_vec(self).map_err(|_| "state_save_failed")?;
        spud_store::fs::write_private_file_atomic(path, &bytes).map_err(|_| "state_save_failed")
    }
}

/// The datagram input's two times, kept across a restart in `udp-times.json` beside `state.json`
/// (same directory, same atomic `0600` write). A file of its own, not members of [`State`]: an
/// older build refuses unknown members in `state.json`, so a rollback would then refuse to start.
pub const TIMES_FILE: &str = "udp-times.json";
pub const TIMES_FORMAT: &str = "spudguard.feeds-udp-times";
pub const TIMES_VERSION: u32 = 1;
pub const MAX_TIMES_BYTES: u64 = 4096;

/// Seconds since 1970 of the last accepted datagram and the last written event, for one stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpTimes {
    pub last_datagram_at: Option<u64>,
    pub last_event_written_at: Option<u64>,
}

/// What loading the saved times found: the times to start from and what was dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadedTimes {
    pub times: UdpTimes,
    /// Saved times after the present: dropped, not trusted.
    pub in_future: u64,
    /// A file present but unreadable, of another format or stream (1), or each member that is not
    /// a whole number of seconds (null and absent are "unknown", not invalid).
    pub invalid: u64,
}

impl UdpTimes {
    /// Load the saved times of `stream`. Never refuses: absent is unknown; anything else wrong is
    /// unknown and counted. `now` is seconds since 1970.
    pub fn load(path: &Path, stream: &str, now: u64) -> LoadedTimes {
        let mut out = LoadedTimes::default();
        let bytes = match spud_store::fs::read_private_file_bounded(path, MAX_TIMES_BYTES, ModeRule::OwnerOnly) {
            Ok(b) => b,
            Err(spud_store::StoreError::Missing) => return out,
            Err(_) => {
                out.invalid = 1;
                return out;
            }
        };
        let value: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => {
                out.invalid = 1;
                return out;
            }
        };
        let ok = value.get("format").and_then(serde_json::Value::as_str) == Some(TIMES_FORMAT)
            && value.get("version").and_then(serde_json::Value::as_u64) == Some(u64::from(TIMES_VERSION))
            && value.get("stream").and_then(serde_json::Value::as_str) == Some(stream);
        if !ok {
            out.invalid = 1;
            return out;
        }
        let mut member = |key: &str| -> Option<u64> {
            match value.get(key) {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(t) if t <= now => Some(t),
                    Some(_) => {
                        out.in_future += 1;
                        None
                    }
                    None => {
                        out.invalid += 1;
                        None
                    }
                },
            }
        };
        let times = UdpTimes { last_datagram_at: member("last_datagram_at"), last_event_written_at: member("last_event_written_at") };
        out.times = times;
        out
    }

    pub fn save(&self, path: &Path, stream: &str) -> Result<(), &'static str> {
        let body = serde_json::json!({
            "format": TIMES_FORMAT,
            "version": TIMES_VERSION,
            "stream": stream,
            "last_datagram_at": self.last_datagram_at,
            "last_event_written_at": self.last_event_written_at,
        });
        let bytes = serde_json::to_vec(&body).map_err(|_| "times_save_failed")?;
        spud_store::fs::write_private_file_atomic(path, &bytes).map_err(|_| "times_save_failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn round_trip_and_refusal() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("state.json");
        assert_eq!(State::load(&path).unwrap(), State::fresh());
        let mut s = State::fresh();
        s.inputs.insert("unifi:a".into(), Position { dev: 1, ino: 2, offset: 3, discarding: false, lines: 4 });
        s.reserved.insert("b".repeat(32), 1024);
        s.save(&path).unwrap();
        assert_eq!(State::load(&path).unwrap(), s);
        std::fs::write(&path, b"{\"format\":\"x\"}").unwrap();
        assert_eq!(State::load(&path).unwrap_err(), "state_file_invalid");
    }
}
