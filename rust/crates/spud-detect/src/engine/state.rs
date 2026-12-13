//! Pure, I/O-free engine state export/import and first-seen seeding.
//!
//! The engine never touches storage. The parent (`spudd`) persists an [`EngineSnapshot`]
//! through `spud-store` and hands it back to [`RuleEngine::restore`]. Restore treats the
//! snapshot as untrusted: shape and size are validated before anything is applied, every
//! record is re-admitted through the same partitioned admission as a live match (identical
//! per-tuple, per-consumer and global limits), the charged size is recomputed rather than
//! trusted, a record's expiry is bounded by its consuming rule's longest counting window, and
//! every drop caused by a limit is counted as a visible loss.
//!
//! **Versions.** [`STATE_SCHEMA`] (v1) is what a compatibility engine writes, byte for
//! byte as before. An event-time engine writes [`STATE_SCHEMA_V2`]: v1 plus an
//! `event_time` member (window, per-asset clocks, counters; held events are not saved).
//! Restore accepts both: a v1 snapshot loads into either kind of engine (into an
//! event-time engine it starts with no asset clocks, which is the migration path); a v2
//! snapshot loads only into an event-time engine. A v1 body never carries `event_time`.
//! The two counts `released_early` and `order_lost` are never written into a saved state, so a
//! state is always what older builds wrote and going back to an older build stays possible;
//! they restart at zero with the process (each record's own mark is the caller's to keep). A
//! state that carries them is still read. The asset clocks do not carry the
//! early-release note (it only matters for events that arrive soon after), and the burst
//! hold is a setting of the engine, not of the saved state.
//!
//! **Streams.** A snapshot still keeps one clock per asset: with only the unnamed stream
//! (`submit`) exactly that stream's clock, otherwise the newest admitted and newest released
//! time over the asset's streams, which is the clock an older build would have kept itself.
//! The named streams' clocks, the stream of each history record, the extra cooldown stamps
//! and the counts `merge_expired` and `late_by_stream` are never written, so an older build
//! reads the state. On restore the saved clock becomes the unnamed stream's, named streams
//! start without a clock, and restored history belongs to no stream (it is kept until every
//! active stream of its asset has passed it). Restore expires an asset's history on that
//! asset's saved clock (its released time, never later than the manager's clock `now`), so a
//! machine whose clock runs behind the manager's keeps its lead-up across a restart; without
//! a saved clock (v1) it uses `now`. The saved clock is the asset's newest stream, so a
//! stream further behind its asset's newest stream than a rule's window still loses the
//! history it had at the restart.
use super::{
    EVENT_ASSETS, EventTimeCounters, FIRST_SEEN_BYTES, FIRST_SEEN_CAP, HISTORY_BYTES, HISTORY_CAP, HISTORY_KEY_BYTES,
    HISTORY_KEYS_PER_RULE, HISTORY_KEYS_PER_RULE_ALL_ASSETS, HISTORY_TOTAL_CAP, History, Predicate, RULE_EVENT_BYTES,
    RuleEngine, STREAMS_PER_ASSET,
    event_time::{AssetClock, EventClock, Lane},
};
use crate::Error;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema label stored with every snapshot; a different label is never trusted.
pub const STATE_SCHEMA: &str = "spudguard.detect-state.v1";
/// Schema label of a snapshot written by an event-time engine.
pub const STATE_SCHEMA_V2: &str = "spudguard.detect-state.v2";
/// Every label [`RuleEngine::restore`] accepts.
pub const STATE_SCHEMAS: [&str; 2] = [STATE_SCHEMA, STATE_SCHEMA_V2];
/// Longest accepted first-seen component, in bytes (the event itself is capped at 16 KiB).
const COMPONENT_MAX: usize = RULE_EVENT_BYTES;

/// One retained positive match, keyed by consuming rule. Message text and whole events
/// are never part of history, only the same/different fields a correlation consumes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryRecord {
    pub owner: u32,
    pub expires: u64,
    pub sid: u32,
    pub time: u64,
    pub marked: u8,
    pub asset: String,
    pub fields: BTreeMap<String, String>,
    pub groups: Vec<String>,
}

/// Everything the engine must remember across a restart. Source ordering is preserved
/// (the history vector is processing-time ordered; first-seen is FIFO, oldest first).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineSnapshot {
    pub schema: String,
    /// First-seen tuples, each component lowercase hex (components are raw bytes).
    pub first_seen: Vec<Vec<String>>,
    pub history: Vec<HistoryRecord>,
    /// Rule-wide cooldown markers `(rule id, last fired second)`.
    pub cooldowns: Vec<(u32, u64)>,
    /// Lifetime loss counters survive restarts: a restart never resets a recorded loss.
    pub coverage_gaps: u64,
    pub first_seen_evictions: u64,
    pub history_evictions: Vec<(u32, u64)>,
    /// v2 only: the event-time clocks. Absent in v1 and on compatibility engines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_time: Option<EventTimeSnapshot>,
}

/// Event-time state carried by a v2 snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventTimeSnapshot {
    /// The window the writer ran with (informational; the restoring engine keeps its own).
    pub window: u64,
    /// Per asset: newest admitted event time and newest evaluated event time.
    pub assets: Vec<AssetClockRecord>,
    pub late_events: u64,
    pub forced_releases: u64,
    pub asset_evictions: u64,
    pub ahead_events: u64,
    /// Never written: an older build refuses a state with a member it does not know, and then
    /// starts cold and loses what it had seen. Read when present.
    #[serde(default, skip_serializing)]
    pub released_early: u64,
    /// As `released_early`.
    #[serde(default, skip_serializing)]
    pub order_lost: u64,
    /// As `released_early`.
    #[serde(default, skip_serializing)]
    pub merge_expired: u64,
    /// As `released_early`.
    #[serde(default, skip_serializing)]
    pub late_by_stream: [u64; STREAMS_PER_ASSET],
}

/// One asset's clock in a v2 snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetClockRecord {
    pub asset: String,
    pub newest: u64,
    pub released: Option<u64>,
}

/// What [`RuleEngine::restore`] kept and dropped. Drops caused by a limit are also counted
/// in the engine's `coverage_gaps`/`history_evictions`; expiry is not a loss.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RestoreReport {
    pub first_seen_restored: usize,
    pub first_seen_dropped: usize,
    pub history_restored: usize,
    /// Window ended while the process was down (on the asset's saved event-time clock when
    /// the snapshot has one, else on the restore clock).
    pub history_expired: usize,
    /// Unknown consumer/seed/group (rule set changed) or malformed record.
    pub history_rejected: usize,
    /// Records lost to a key, rule or global limit while restoring: refused, or given up
    /// (with their key) for a later record of the snapshot. Counted as losses as well.
    pub history_over_limit: usize,
    /// Record or cooldown stamped after `now` (clock moved backwards): pulled back to `now`.
    pub clock_clamped: usize,
    pub cooldowns_restored: usize,
    /// Event-time asset clocks restored (v2 only).
    pub asset_clocks_restored: usize,
}

/// Result of seeding one known first-seen tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedOutcome {
    Added { evicted: u64 },
    AlreadyKnown,
    /// Not an FTS decoder, or a component of the tuple is missing/empty.
    Ineligible,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        for nibble in [b >> 4, b & 15] {
            out.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
        }
    }
    out
}
fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}
fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let raw = text.as_bytes();
    if !raw.len().is_multiple_of(2) || raw.len() > COMPONENT_MAX * 2 {
        return None;
    }
    raw.as_chunks::<2>().0.iter().map(|[hi, lo]| Some((nibble(*hi)? << 4) | nibble(*lo)?)).collect()
}

impl RuleEngine {
    /// Copy the durable state out. Cost is proportional to retained state (bounded at
    /// roughly 3 MiB charged); callers batch it, never call it per event.
    pub fn snapshot(&self) -> EngineSnapshot {
        EngineSnapshot {
            schema: if self.event.is_some() { STATE_SCHEMA_V2 } else { STATE_SCHEMA }.to_owned(),
            first_seen: self
                .first_seen
                .iter()
                .map(|tuple| tuple.iter().map(|part| hex_encode(part)).collect())
                .collect(),
            history: self
                .history
                .iter()
                .map(|h| HistoryRecord {
                    owner: h.owner,
                    expires: h.expires,
                    sid: h.sid,
                    time: h.time,
                    marked: h.marked,
                    asset: h.asset.clone(),
                    fields: h.fields.clone(),
                    groups: h.groups.iter().map(|g| (*g).to_owned()).collect(),
                })
                .collect(),
            cooldowns: self.ignored.iter().map(|(id, at)| (*id, *at)).collect(),
            coverage_gaps: self.coverage_gaps,
            first_seen_evictions: self.first_seen_evictions,
            history_evictions: self.history_evictions.iter().map(|(id, n)| (*id, *n)).collect(),
            event_time: self.event.as_ref().map(|clock| {
                let mut assets: Vec<_> = clock.assets.clone();
                // Least recently active first, so restore order keeps recency.
                assets.sort_by_key(|a| a.active);
                EventTimeSnapshot {
                    window: clock.window,
                    // One clock per asset, as an older build keeps it: with only the unnamed
                    // stream exactly that clock, otherwise the newest over all streams.
                    assets: assets
                        .into_iter()
                        .map(|a| {
                            let (newest, released) = a.combined();
                            AssetClockRecord { asset: a.asset, newest, released }
                        })
                        .collect(),
                    late_events: clock.counters.late_events,
                    forced_releases: clock.counters.forced_releases,
                    asset_evictions: clock.counters.asset_evictions,
                    ahead_events: clock.counters.ahead_events,
                    released_early: clock.counters.released_early,
                    order_lost: clock.counters.order_lost,
                    // Never written, so a snapshot equals what it saves; read when present.
                    merge_expired: 0,
                    late_by_stream: [0; STREAMS_PER_ASSET],
                }
            }),
        }
    }

    /// Last processing second accepted by [`RuleEngine::evaluate`].
    pub fn last_processing_seconds(&self) -> Option<u64> {
        self.now
    }

    /// True when no event, restore or seed has touched this engine.
    pub fn is_pristine(&self) -> bool {
        self.now.is_none()
            && self.history.is_empty()
            && self.first_seen.is_empty()
            && self.ignored.is_empty()
            && self.coverage_gaps == 0
            && self.event.as_ref().is_none_or(EventClock::is_pristine)
    }

    fn static_group(&self, name: &str) -> Option<&'static str> {
        self.rules.iter().flat_map(|r| &r.predicates).find_map(|p| match p {
            Predicate::Group(g) | Predicate::CurrentGroup(g) if *g == name => Some(*g),
            Predicate::GroupFrequency { group, .. } if *group == name => Some(*group),
            _ => None,
        })
    }

    /// Same-field keys that define a retention tuple for `owner` (frequency plus group
    /// correlations), exactly the keys `retain_match` partitions by.
    pub(super) fn owner_same_keys(&self, owner: u32) -> Option<Vec<&'static str>> {
        let rule = self.rules.iter().find(|r| r.id == owner)?;
        let mut same: Vec<&'static str> = Vec::new();
        if let Some(f) = &rule.frequency {
            same.extend(&f.same);
        }
        for p in &rule.predicates {
            if let Predicate::GroupFrequency { same: keys, .. } | Predicate::IfMatched { same: keys, .. } = p {
                same.extend(keys);
            }
        }
        same.sort_unstable();
        same.dedup();
        Some(same)
    }

    /// Load a snapshot into a pristine engine. `now` is the current processing second
    /// (injected; never read from a clock). Malformed structure returns an error and
    /// leaves the engine untouched, so the caller treats it as a reported cold start.
    /// Over-limit content is trimmed with the same loss accounting as live admission.
    pub fn restore(&mut self, snapshot: &EngineSnapshot, now: u64) -> Result<RestoreReport, Error> {
        let v2 = snapshot.schema == STATE_SCHEMA_V2;
        if !self.is_pristine() || !STATE_SCHEMAS.contains(&snapshot.schema.as_str()) || now > i64::MAX as u64 {
            return Err(Error::InvalidLimits);
        }
        // v1 never carries event time; v2 always does and needs an event-time engine.
        if v2 != snapshot.event_time.is_some() || (v2 && self.event.is_none()) {
            return Err(Error::InvalidLimits);
        }
        let mut clocks: Vec<AssetClock> = Vec::new();
        if let Some(et) = &snapshot.event_time {
            if et.assets.len() > EVENT_ASSETS {
                return Err(Error::Capacity);
            }
            for (i, a) in et.assets.iter().enumerate() {
                if a.asset.is_empty()
                    || a.asset.len() > 128
                    || a.newest > i64::MAX as u64
                    || a.released.is_some_and(|r| r > a.newest)
                    || clocks.iter().any(|c| c.asset == a.asset)
                {
                    return Err(Error::Event);
                }
                let active = u64::try_from(i).unwrap_or(u64::MAX).saturating_add(1);
                // The saved clock is the unnamed stream's: exactly what `submit` continues
                // from. Named streams start without a clock (see the module documentation).
                let mut lanes: [Option<Lane>; STREAMS_PER_ASSET] = Default::default();
                if let Some(slot) = lanes.first_mut() {
                    *slot = Some(Lane { newest: a.newest, released: a.released, ..Lane::default() });
                }
                clocks.push(AssetClock { asset: a.asset.clone(), active, lanes });
            }
        }
        // Validate everything that can be validated before mutating anything.
        if snapshot.first_seen.len() > FIRST_SEEN_CAP * 4
            || snapshot.history.len() > HISTORY_TOTAL_CAP * 4
            || snapshot.cooldowns.len() > self.rules.len()
            || snapshot.history_evictions.len() > self.rules.len().saturating_mul(2)
        {
            return Err(Error::Capacity);
        }
        let mut tuples: Vec<Vec<Vec<u8>>> = Vec::with_capacity(snapshot.first_seen.len());
        for tuple in &snapshot.first_seen {
            if !matches!(tuple.len(), 1 | 3) {
                return Err(Error::Event);
            }
            let decoded: Option<Vec<Vec<u8>>> = tuple.iter().map(|part| hex_decode(part)).collect();
            let decoded = decoded.ok_or(Error::Event)?;
            if decoded.iter().any(Vec::is_empty) {
                return Err(Error::Event);
            }
            tuples.push(decoded);
        }
        let mut report = RestoreReport::default();
        // Counters first; they only ever go up (a restart never erases a recorded loss).
        self.coverage_gaps = snapshot.coverage_gaps;
        self.first_seen_evictions = snapshot.first_seen_evictions;
        for (id, n) in &snapshot.history_evictions {
            self.history_evictions.insert(*id, *n);
        }
        // First-seen: duplicates dropped, FIFO order kept, caps enforced (oldest drop first).
        for tuple in tuples {
            if self.first_seen.contains(&tuple) {
                report.first_seen_dropped += 1;
                continue;
            }
            let before = self.first_seen_evictions;
            let bytes: usize = tuple.iter().map(Vec::len).sum();
            if bytes > FIRST_SEEN_BYTES {
                report.first_seen_dropped += 1;
                continue;
            }
            self.admit_first_seen(tuple);
            report.first_seen_dropped += usize::try_from(self.first_seen_evictions - before).unwrap_or(usize::MAX);
        }
        report.first_seen_restored = self.first_seen.len();
        // Event time: an asset's records expire on its own saved clock, as they would have
        // without the restart (history of an asset is dropped only once its own clock has
        // passed it), never later than `now`. Without a saved clock (v1, or a compatibility
        // engine), on `now` as before. A machine whose clock runs behind the manager's thus
        // keeps its lead-up across a restart.
        let window = self.event.as_ref().map_or(0, |c| c.window);
        let expiry_floor = |asset: &str| {
            clocks
                .iter()
                .find(|c| c.asset == asset)
                .and_then(|c| c.lanes.first().cloned().flatten())
                .map_or(now, |l| l.released.unwrap_or(l.newest.saturating_sub(window)).min(now))
        };
        // History: re-admitted in order through the live admission path.
        for rec in &snapshot.history {
            let Some(same) = self.owner_same_keys(rec.owner) else {
                report.history_rejected += 1;
                continue;
            };
            let groups: Option<Vec<&'static str>> = rec.groups.iter().map(|g| self.static_group(g)).collect();
            let field_bytes = rec.fields.iter().try_fold(rec.asset.len(), |n, (k, v)| {
                n.checked_add(k.len())?.checked_add(v.len())
            });
            let valid = groups.is_some()
                && self.rules.iter().any(|r| r.id == rec.sid)
                && rec.marked <= 15
                && !rec.asset.is_empty()
                && rec.asset.len() <= 128
                && rec.fields.len() <= 32
                && rec.fields.keys().all(|k| k.len() <= 128)
                && field_bytes.is_some_and(|n| n <= RULE_EVENT_BYTES)
                && same.iter().all(|k| rec.fields.contains_key(*k))
                && rec.time <= rec.expires;
            let (Some(groups), true) = (groups, valid) else {
                report.history_rejected += 1;
                continue;
            };
            // Live admission keeps a record at most its consuming rule's longest counting window,
            // so a saved expiry beyond that is never trusted: such a record
            // would never expire and, counted as full progress, outrank every live key.
            let expires = rec.expires.min(rec.time.saturating_add(self.owner_window(rec.owner)));
            if expires < expiry_floor(&rec.asset) {
                report.history_expired += 1;
                continue;
            }
            let (mut time, mut expires) = (rec.time, expires);
            if time > now {
                // Wall clock moved backwards across the restart. Keep the lead-up but never
                // let a record sit in the future of the clock that will judge it.
                expires = now.saturating_add(expires - time);
                time = now;
                report.clock_clamped += 1;
            }
            let admitted = History::new(
                rec.owner,
                expires,
                rec.asset.clone(),
                rec.fields.clone(),
                rec.sid,
                time,
                rec.marked,
                super::LANE_UNKNOWN,
                groups,
            );
            // Every record this admission lost (the refused one, or records of a key given up
            // for it) is over a limit; the restored count is recomputed below.
            let gaps = self.coverage_gaps;
            self.admit_history(rec.owner, &same, admitted, false);
            let lost = self.coverage_gaps.saturating_sub(gaps);
            report.history_over_limit += usize::try_from(lost).unwrap_or(usize::MAX);
        }
        // `admit_history` may evict an already restored record of the same tuple: the
        // restored count is what is actually retained.
        report.history_restored = self.history.len();
        for (id, last) in &snapshot.cooldowns {
            let Some(window) = self.rules.iter().find(|r| r.id == *id).map(|r| r.ignore_seconds).filter(|w| *w > 0)
            else {
                continue;
            };
            let mut last = *last;
            if last > now {
                last = now;
                report.clock_clamped += 1;
            }
            if now - last < window {
                self.ignored.insert(*id, last);
                report.cooldowns_restored += 1;
            }
        }
        if let (Some(et), Some(clock)) = (&snapshot.event_time, self.event.as_mut()) {
            // Clocks after `now` are pulled back like history: a clock in the future would
            // make every honest record of that asset late.
            for c in clocks.iter_mut().flat_map(|c| c.lanes.iter_mut().flatten()) {
                if c.newest > now {
                    c.newest = now;
                    c.released = c.released.map(|r| r.min(now));
                    report.clock_clamped += 1;
                }
            }
            report.asset_clocks_restored = clocks.len();
            let counters = EventTimeCounters {
                late_events: et.late_events,
                forced_releases: et.forced_releases,
                asset_evictions: et.asset_evictions,
                ahead_events: et.ahead_events,
                released_early: et.released_early,
                order_lost: et.order_lost,
                merge_expired: et.merge_expired,
                late_by_stream: et.late_by_stream,
            };
            clock.restore_assets(clocks, counters);
        }
        Ok(report)
    }

    /// Mark one known tuple as already seen so the first run after a migration does not
    /// raise a false "first time" alert. `fields` uses the rule-field names
    /// (`decoder`, `srcuser`, `location`, `extra_data`); `fts.eligible` is implied. The
    /// FIFO cap applies: seeding more tuples than the cap evicts the oldest and counts it.
    pub fn seed_first_seen(&mut self, fields: &BTreeMap<&str, &str>) -> Result<SeedOutcome, Error> {
        let bytes = fields.iter().try_fold(0usize, |n, (k, v)| n.checked_add(k.len())?.checked_add(v.len()));
        if fields.len() > 32 || bytes.is_none_or(|n| n > RULE_EVENT_BYTES) {
            return Err(Error::Boundary);
        }
        let mut eligible = fields.clone();
        eligible.insert("fts.eligible", "true");
        let Some(key) = self.fts_key_fields(&eligible) else {
            return Ok(SeedOutcome::Ineligible);
        };
        if self.first_seen.contains(&key) {
            return Ok(SeedOutcome::AlreadyKnown);
        }
        Ok(SeedOutcome::Added { evicted: self.admit_first_seen(key) })
    }

    /// Counts for reports: charged first-seen bytes (bounded by `FIRST_SEEN_BYTES`).
    pub fn first_seen_bytes(&self) -> usize {
        self.first_seen_bytes
    }

    /// The per-consumer bound a restored engine still honours, for assertions and reports.
    pub const fn limits() -> StateLimits {
        StateLimits {
            history_cap: HISTORY_CAP,
            history_keys_per_rule: HISTORY_KEYS_PER_RULE,
            history_keys_per_rule_all_assets: HISTORY_KEYS_PER_RULE_ALL_ASSETS,
            history_total_cap: HISTORY_TOTAL_CAP,
            history_bytes: HISTORY_BYTES,
            history_key_bytes: HISTORY_KEY_BYTES,
            first_seen_cap: FIRST_SEEN_CAP,
            first_seen_bytes: FIRST_SEEN_BYTES,
        }
    }
}

/// The engine's retention limits, unchanged by persistence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateLimits {
    pub history_cap: usize,
    /// Keys of one rule for one machine.
    pub history_keys_per_rule: usize,
    /// Keys of one rule over all machines.
    pub history_keys_per_rule_all_assets: usize,
    pub history_total_cap: usize,
    pub history_bytes: usize,
    pub history_key_bytes: usize,
    pub first_seen_cap: usize,
    pub first_seen_bytes: usize,
}
