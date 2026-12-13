//! Opt-in alert for a touched canary, beside the rule engine: `sg-internal-canary-v1`.
//!
//! A canary is a decoy the owner planted: a file nothing legitimate opens, or a port nothing
//! legitimate connects to. The sensor reports a touch as a typed fact, and the manager's
//! ingest gives it the decoder [`CANARY_DECODER`] only after checking every member of it
//! (anything malformed, and every benign touch, stays evidence and has no such record).
//!
//! **What it is.** [`CanaryDetector`] is a separate value the caller chooses to keep, like
//! [`crate::agentic::AgenticCorrelator`]. It is not one of the typed rules or of
//! [`crate::RULES`]: no rule list, policy digest or saved state knows it exists. A finding is
//! evidence only: it names no action.
//!
//! **What alerts.** A record of that decoder whose `data.canary` says `benign_excluded` is
//! `"false"` and whose `kind` is `honeyfile_touch` or `decoy_port_connect`, with the members
//! each kind must have ([`canary_touch`]). Anything else is silent, so a benign touch or a
//! shape this build does not know never alerts even if it reached this far.
//!
//! **Limits.** One alert per machine, canary and peer (the connecting address) or actor (the
//! program and its user ids) in [`COOLDOWN_SECONDS`], and [`FINDINGS_PER_MINUTE`] alerts of
//! each kind in a minute of the manager's clock: many connections to a decoy port cannot use
//! up the alerts of a touched file. What a limit holds back is counted in [`CanaryCounters`],
//! and the record itself is kept as evidence either way. One held back by the minute's limit
//! starts no cooldown, so the next touch may alert.
//!
//! **Kept.** At most [`MAX_TRACKED`] digests with a time each: no path, program, address or
//! text of a record. Nothing is saved: after a restart a touch that goes on alerts once more.
use crate::{Error, Level};
use spud_proto::{Map, Value};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Stable rule code.
pub const CANARY_RULE: &str = "sg-internal-canary-v1";
/// The `decoder.name` the manager's ingest gives a canary record.
pub const CANARY_DECODER: &str = "spud-canary";
/// Plain words for the finding.
pub const CANARY_DESCRIPTION: &str = "A planted decoy (a canary file or port) was touched on the machine.";
pub const CANARY_GROUPS: &[&str] = &["canary"];
/// Seconds within which the same canary and the same peer or actor do not alert again.
pub const COOLDOWN_SECONDS: u64 = 300;
/// Alerts of each kind in one minute of the manager's clock.
pub const FINDINGS_PER_MINUTE: u32 = 16;
/// Cooldowns remembered; the oldest gives way.
pub const MAX_TRACKED: usize = 1024;

const MAX_ID_BYTES: usize = 48;
const MAX_ACTOR_BYTES: usize = 256;
const TOUCHES: [&str; 7] = ["open", "attrib", "other", "modify", "rename", "replaced", "unlink"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanaryKind {
    /// A planted file was opened, changed or removed.
    HoneyfileTouch,
    /// Something connected to a port no service uses.
    DecoyPortConnect,
}
impl CanaryKind {
    pub fn code(self) -> &'static str {
        match self {
            Self::HoneyfileTouch => "honeyfile_touch",
            Self::DecoyPortConnect => "decoy_port_connect",
        }
    }
    fn index(self) -> usize {
        self as usize
    }
}

/// One touch that is not benign, read from a projected record by [`canary_touch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanaryTouch<'a> {
    pub kind: CanaryKind,
    /// The owner's id of the canary: short, letters, digits, `_` and `-`.
    pub canary_id: &'a str,
    /// What the cooldown tells peers and actors apart by, in a fixed order.
    who: Vec<&'a str>,
}

/// One alert. Evidence only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanaryFinding {
    pub kind: CanaryKind,
    /// Always [`CANARY_RULE`].
    pub code: &'static str,
    /// Always [`Level::High`].
    pub level: Level,
    pub description: &'static str,
    pub groups: &'static [&'static str],
    pub canary_id: String,
    pub asset: String,
    pub seconds: u64,
}

/// Lifetime counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CanaryCounters {
    pub findings: u64,
    /// Touches that did not alert because the same one did a moment before.
    pub cooled_down: u64,
    /// Touches that did not alert because of [`FINDINGS_PER_MINUTE`].
    pub rate_limited: u64,
    /// Cooldowns forgotten for another one.
    pub evictions: u64,
}

fn plain_id(text: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The touch a projected record reports, or `None` when it is benign, is not a canary record
/// or is not exactly of the shape the ingest writes. Pure: no state, no clock.
pub fn canary_touch(record: &Value) -> Option<CanaryTouch<'_>> {
    if record.get("decoder")?.get("name")?.as_str()? != CANARY_DECODER {
        return None;
    }
    let data = record.get("data")?;
    let fact: &Map = data.get("canary")?.as_object()?;
    let text = |key: &str| fact.get(key).and_then(Value::as_str);
    // Absent is not "false": only a record that says so is not benign.
    if text("benign_excluded")? != "false" {
        return None;
    }
    let canary_id = text("canary_id").filter(|id| plain_id(id))?;
    let (kind, who) = match text("kind")? {
        "decoy_port_connect" => {
            let peer = data.get("srcip")?.as_str()?;
            let ip: IpAddr = peer.parse().ok()?;
            if ip.is_unspecified() || ip.is_multicast() {
                return None;
            }
            (CanaryKind::DecoyPortConnect, vec![peer])
        }
        "honeyfile_touch" => {
            if !TOUCHES.contains(&text("touch")?) || !matches!(text("observer")?, "audit" | "inotify") {
                return None;
            }
            // Absent when nobody is named (inotify). The process id is left out: it is new on
            // every run and would make every run a new actor.
            let who: Vec<&str> =
                ["exe", "command", "uid", "euid", "auid"].iter().map(|k| text(k).unwrap_or("")).collect();
            (CanaryKind::HoneyfileTouch, who)
        }
        _ => return None,
    };
    who.iter().all(|w| w.len() <= MAX_ACTOR_BYTES).then_some(CanaryTouch { kind, canary_id, who })
}

/// A 128-bit digest of the parts, each with its length so no two lists meet.
pub(crate) fn digest(parts: &[&str]) -> u128 {
    let mut bytes = Vec::new();
    for part in parts {
        bytes.extend_from_slice(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        bytes.extend_from_slice(part.as_bytes());
    }
    let hex = spud_proto::digest::sha256_hex(&bytes);
    u128::from_str_radix(hex.as_str().get(..32).unwrap_or("0"), 16).unwrap_or(0)
}

/// See the module documentation.
#[derive(Clone, Debug, Default)]
pub struct CanaryDetector {
    /// Time of the last alert by digest of machine, kind, canary and peer or actor.
    alerted: BTreeMap<u128, u64>,
    /// Per kind: start of the current minute of the manager's clock, and alerts in it.
    minutes: [(u64, u32); 2],
    pub counters: CanaryCounters,
}
impl CanaryDetector {
    pub fn new() -> Self {
        Self::default()
    }
    /// Cooldowns remembered now.
    pub fn tracked(&self) -> usize {
        self.alerted.len()
    }

    /// Take one projected record of the machine `asset` (its authenticated id, never a field of
    /// the record). `event_seconds` is the record's time and `now` the manager's clock; a record
    /// from the future is judged at `now`. Returns the alert, usually nothing.
    pub fn observe(
        &mut self,
        asset: &str,
        record: &Value,
        event_seconds: u64,
        now: u64,
    ) -> Result<Option<CanaryFinding>, Error> {
        let Some(touch) = canary_touch(record) else { return Ok(None) };
        if asset.is_empty() || asset.len() > 128 {
            return Err(Error::Boundary);
        }
        if now > i64::MAX as u64 {
            return Err(Error::Event);
        }
        let at = event_seconds.min(now);
        let mut parts = vec![asset, touch.kind.code(), touch.canary_id];
        parts.extend(&touch.who);
        let key = digest(&parts);
        let last = self.alerted.get(&key).copied();
        if last.is_some_and(|t| t.abs_diff(at) < COOLDOWN_SECONDS) {
            self.counters.cooled_down = self.counters.cooled_down.saturating_add(1);
            return Ok(None);
        }
        let Some((start, count)) = self.minutes.get_mut(touch.kind.index()) else { return Ok(None) };
        if now < *start || now - *start >= 60 {
            (*start, *count) = (now, 0);
        }
        if *count >= FINDINGS_PER_MINUTE {
            self.counters.rate_limited = self.counters.rate_limited.saturating_add(1);
            return Ok(None);
        }
        *count += 1;
        if last.is_none()
            && self.alerted.len() >= MAX_TRACKED
            && let Some(oldest) = self.alerted.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k)
        {
            self.alerted.remove(&oldest);
            self.counters.evictions = self.counters.evictions.saturating_add(1);
        }
        self.alerted.insert(key, at);
        self.counters.findings = self.counters.findings.saturating_add(1);
        Ok(Some(CanaryFinding {
            kind: touch.kind,
            code: CANARY_RULE,
            level: Level::High,
            description: CANARY_DESCRIPTION,
            groups: CANARY_GROUPS,
            canary_id: touch.canary_id.to_owned(),
            asset: asset.to_owned(),
            seconds: at,
        }))
    }
}
