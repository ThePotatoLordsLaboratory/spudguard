//! The blast-radius circuit breaker for containment that nobody approved first.
//!
//! One wrong detector, a storm of alerts or a broken firewall rule must not fence machine
//! after machine. This module counts what was done without the owner, stops at hard ceilings,
//! and after repeated failures stays stopped until a person resets it. It runs nothing and
//! changes no firewall. [`crate::breaker_gate`] puts it in front of the executors, for a machine
//! whose owner switched it on.
//!
//! **Release is never blocked.** [`CircuitBreakerStore::check`] answers a
//! [`ActionIntentKind::ReleaseOrRollback`] before it looks at anything: not the state file, not
//! the limits, not the clock. [`CircuitBreakerStore::open`] cannot fail, so a damaged state file
//! cannot stop a program that only wants to release.
//!
//! **How to use it**, for one containment:
//! 1. [`CircuitBreakerStore::try_reserve`], *before* the effect: go on only on
//!    [`BreakerDecision::Allow`]. It judges and charges under one lock. The charge is then on
//!    disk, so a crash cannot lose it, and of two programs that ask at once the one over the
//!    ceiling stops here. A refusal charges nothing and trips nothing. (`check` gives the same
//!    answer without charging, for a display; alone it is not enough to act on.)
//! 2. Act, then `record_containment_outcome` with how it went. That settles the `Started` entry
//!    and is not charged twice. A removal that could not be confirmed is an entry of its own and
//!    settles nothing. A `Started` nobody settles (the program was killed, or its outcome could
//!    not be written) stays charged and refuses every containment, in this program and any
//!    later one, until an operator has looked and reset the breaker: what it did is not known. So
//!    does one that another program is at work on, until that ends.
//! 3. When the containment has ended and that was confirmed, record
//!    [`ContainmentOutcome::Released`]. It marks the entry and changes no count: what was done
//!    today stays charged. It does not settle a `Started`.
//!
//! **What trips it:** too many failed applies or readbacks in a row, any removal that could not
//! be confirmed, the day's ceiling reached, or an hourly ceiling exceeded by containments that
//! were done without a reservation. Only
//! [`CircuitBreakerStore::operator_reset`] closes it again. That call does not authenticate
//! anybody: the caller must have done so. A reset refunds nothing: what was used today stays used.
//!
//! **Clocks.** An entry stops counting only when a trusted clock shows that it is older than the
//! window. Under an untrusted clock every entry held counts. The store also does not believe a
//! clock that is behind an entry already dated (it went back, or it had jumped ahead), whatever
//! the caller says. An entry made under a clock not believed is *undated*: it counts until a
//! believed clock is seen, and is then dated to that moment, the latest it can have happened. No
//! entry is ever removed because of its age. Limit: a clock that jumps ahead *and* is vouched for
//! cannot be told from time passing.
//!
//! **The file.** `breaker.json`, mode 0600, in a 0700 directory of the same owner; canonical
//! JSON in the crate's digest envelope; replaced by a synced temporary file and a rename, under
//! a lock. Anything else (missing, a symlink, another mode or owner, a torn or edited body) is
//! refused for new containment and never overwritten: it is evidence. A missing file is refused
//! too, as deleting it would otherwise undo a trip; [`CircuitBreakerStore::initialize`] is for
//! the installer, not for every start. The digest finds damage, not a forger who can already
//! write as the service account.
use crate::{privfile, recovery::WriterLock};
use spud_proto::{Rejected, Value, map_of};
use spud_response::auto::ActionClass;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Schema of the state body.
pub const STATE_SCHEMA: &str = "spudguard.breaker.v1";
/// Schema of [`BreakerSummary::to_value`].
pub const SUMMARY_SCHEMA: &str = "spudguard.breaker-summary.v1";
/// Name of the state file in its directory.
pub const STATE_FILE: &str = "breaker.json";
/// Most entries kept. Far above every daily ceiling, so dropping the oldest cannot free a place.
pub const MAX_HISTORY: usize = 256;
/// Longest operator note, in characters.
pub const MAX_NOTE_CHARS: usize = 200;
/// Longest target name.
pub const MAX_TARGET_BYTES: usize = 128;

const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;
/// 2020 to 2100. A clock outside this is wrong, whatever anybody says about it.
const PLAUSIBLE: std::ops::RangeInclusive<i64> = 1_577_836_800..=4_102_444_800;

/// An outcome given to this handle is not on disk.
const UNRECORDED: &str = "breaker_outcome_unrecorded";
/// A containment that started, and how it ended is not on disk.
const UNSETTLED: &str = "breaker_unsettled_action";

fn refuse<T>(code: &'static str) -> Result<T, Rejected> {
    Err(Rejected::new(code))
}

// ---- Limits ----

/// The ceilings. Each has a compiled upper bound that no configuration can pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerLimits {
    /// Guests isolated or restricted in one hour.
    pub max_isolations_per_hour: u32,
    /// Addresses blocked in one hour.
    pub max_blocks_per_hour: u32,
    /// Containments of every kind in 24 hours, on all machines. Reaching it trips the breaker.
    pub max_fleet_actions_per_day: u32,
    /// Failed applies or readbacks in a row that trip the breaker.
    pub max_consecutive_apply_failures: u32,
    /// Must be true. It is a field so that a configuration which tries to switch it off is refused.
    pub trip_on_any_unconfirmed_rollback: bool,
}

impl Default for BreakerLimits {
    fn default() -> Self {
        BreakerLimits {
            max_isolations_per_hour: 1,
            max_blocks_per_hour: 4,
            max_fleet_actions_per_day: 6,
            max_consecutive_apply_failures: 2,
            trip_on_any_unconfirmed_rollback: true,
        }
    }
}

impl BreakerLimits {
    /// The highest ceilings accepted.
    pub const CEILING: BreakerLimits = BreakerLimits {
        max_isolations_per_hour: 4,
        max_blocks_per_hour: 12,
        max_fleet_actions_per_day: 24,
        max_consecutive_apply_failures: 5,
        trip_on_any_unconfirmed_rollback: true,
    };

    /// Refuse a zero or a number above [`BreakerLimits::CEILING`].
    pub fn validate(&self) -> Result<(), Rejected> {
        let c = Self::CEILING;
        let ok = (1..=c.max_isolations_per_hour).contains(&self.max_isolations_per_hour)
            && (1..=c.max_blocks_per_hour).contains(&self.max_blocks_per_hour)
            && (1..=c.max_fleet_actions_per_day).contains(&self.max_fleet_actions_per_day)
            && (1..=c.max_consecutive_apply_failures).contains(&self.max_consecutive_apply_failures)
            && self.trip_on_any_unconfirmed_rollback;
        if ok { Ok(()) } else { refuse("breaker_limits_invalid") }
    }
}

// ---- What is asked and what is answered ----

/// What a containment does, for the hourly ceilings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainmentClass {
    /// A guest isolated or restricted.
    HostIsolation,
    /// An address blocked.
    AddressBlock,
}

impl ContainmentClass {
    const ALL: [Self; 2] = [Self::HostIsolation, Self::AddressBlock];

    /// The containment an automatic action is. `None` for one that contains nothing.
    pub fn of(class: ActionClass) -> Option<Self> {
        match class {
            ActionClass::IsolateGuest | ActionClass::RestrictGuest => Some(Self::HostIsolation),
            ActionClass::BlockAddress => Some(Self::AddressBlock),
            ActionClass::CollectEvidence | ActionClass::ExactUndoFix => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::HostIsolation => "host_isolation",
            Self::AddressBlock => "address_block",
        }
    }
}

/// What the caller wants to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionIntentKind {
    /// Contain something without the owner having approved it.
    AutonomousContainment { action_class: ContainmentClass, target_id: String },
    /// Take a containment away: release, expiry or rollback. Always allowed.
    ReleaseOrRollback { target_id: String },
}

/// How a containment went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainmentOutcome {
    /// About to act. Recorded before the effect; later settled by `Applied`, `ApplyFailed` or
    /// `ReadbackFailed`.
    Started,
    /// In force and read back.
    Applied,
    /// Could not be applied; confirmed that nothing is left.
    ApplyFailed,
    /// Applied but not as asked when read back; confirmed that nothing is left.
    ReadbackFailed,
    /// A removal (rollback, release or expiry) that could not be confirmed. Trips at once.
    RollbackUnconfirmed,
    /// A containment that has ended, confirmed gone. Recorded after the removal, in any state of
    /// the breaker; it refunds nothing, trips nothing and resets nothing.
    Released,
    /// A `Started` nobody settled, once an operator has looked and reset the breaker. Written by
    /// that reset alone.
    Unsettled,
}

impl ContainmentOutcome {
    const ALL: [Self; 7] = [
        Self::Started,
        Self::Applied,
        Self::ApplyFailed,
        Self::ReadbackFailed,
        Self::RollbackUnconfirmed,
        Self::Released,
        Self::Unsettled,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Applied => "applied",
            Self::ApplyFailed => "apply_failed",
            Self::ReadbackFailed => "readback_failed",
            Self::RollbackUnconfirmed => "rollback_unconfirmed",
            Self::Released => "released",
            Self::Unsettled => "unsettled",
        }
    }
}

/// Why the breaker tripped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TripReason {
    ConsecutiveFailures,
    RollbackUnconfirmed,
    FleetDailyCeiling,
    HourlyIsolationBreach,
    HourlyBlockBreach,
}

impl TripReason {
    const ALL: [Self; 5] = [
        Self::ConsecutiveFailures,
        Self::RollbackUnconfirmed,
        Self::FleetDailyCeiling,
        Self::HourlyIsolationBreach,
        Self::HourlyBlockBreach,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Self::ConsecutiveFailures => "consecutive_failures",
            Self::RollbackUnconfirmed => "rollback_unconfirmed",
            Self::FleetDailyCeiling => "fleet_daily_ceiling",
            Self::HourlyIsolationBreach => "hourly_isolation_breach",
            Self::HourlyBlockBreach => "hourly_block_breach",
        }
    }
}

/// The breaker now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerState {
    /// Containment without approval may go ahead, within the ceilings.
    Closed,
    /// Every containment needs a person until one resets the breaker.
    Tripped { reason: TripReason, tripped_at_unix: i64, clock_trusted: bool },
    /// The state cannot be used, or a containment in it is not settled
    /// (`breaker_unsettled_action`). Nothing new is contained; release goes on.
    CorruptState { code: &'static str },
}

/// Why a containment was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    /// Tripped: a person must look and reset.
    HumanApprovalRequired { trip: TripReason },
    /// The state cannot be used; the code says why.
    StateUnusable { code: &'static str },
    InvalidTarget,
    HourlyIsolationCap,
    HourlyBlockCap,
    FleetDailyCap,
}

impl DenyReason {
    /// Stable code for logs.
    pub fn code(self) -> &'static str {
        match self {
            Self::HumanApprovalRequired { .. } => "human_approval_required",
            Self::StateUnusable { code } => code,
            Self::InvalidTarget => "breaker_target_invalid",
            Self::HourlyIsolationCap => "breaker_hourly_isolation_cap",
            Self::HourlyBlockCap => "breaker_hourly_block_cap",
            Self::FleetDailyCap => "breaker_fleet_daily_cap",
        }
    }
}

/// The answer to [`CircuitBreakerStore::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum BreakerDecision {
    Allow,
    Deny { reason: DenyReason },
}

/// Counters kept for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerCounters {
    pub consecutive_failures: u64,
    pub total_trips: u64,
    pub unconfirmed_rollbacks: u64,
    pub reset_count: u64,
    pub history_entries: usize,
}

/// Health for the console and the manager. Names no target and carries no operator text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerSummary {
    pub state: BreakerState,
    pub limits: BreakerLimits,
    /// `None` when the state cannot be read: unknown, which is not zero.
    pub counters: Option<BreakerCounters>,
}

impl BreakerSummary {
    /// As bounded JSON.
    pub fn to_value(&self) -> Value {
        let (state, code, at, trusted) = match self.state {
            BreakerState::Closed => ("closed", Value::Null, Value::Null, Value::Null),
            BreakerState::Tripped { reason, tripped_at_unix, clock_trusted } => {
                ("tripped", reason.code().into(), tripped_at_unix.into(), clock_trusted.into())
            }
            BreakerState::CorruptState { code } => ("corrupt", code.into(), Value::Null, Value::Null),
        };
        let counters = self.counters.map_or(Value::Null, |c| {
            Value::Object(map_of([
                ("consecutive_failures", Value::from(c.consecutive_failures)),
                ("history_entries", c.history_entries.into()),
                ("reset_count", c.reset_count.into()),
                ("total_trips", c.total_trips.into()),
                ("unconfirmed_rollbacks", c.unconfirmed_rollbacks.into()),
            ]))
        });
        let l = self.limits;
        let limits = Value::Object(map_of([
            ("max_blocks_per_hour", Value::from(u64::from(l.max_blocks_per_hour))),
            ("max_consecutive_apply_failures", u64::from(l.max_consecutive_apply_failures).into()),
            ("max_fleet_actions_per_day", u64::from(l.max_fleet_actions_per_day).into()),
            ("max_isolations_per_hour", u64::from(l.max_isolations_per_hour).into()),
            ("trip_on_any_unconfirmed_rollback", l.trip_on_any_unconfirmed_rollback.into()),
        ]));
        Value::Object(map_of([
            ("schema", Value::from(SUMMARY_SCHEMA)),
            ("state", state.into()),
            ("code", code),
            ("tripped_at_unix", at),
            ("tripped_clock_trusted", trusted),
            ("human_approval_required", (self.state != BreakerState::Closed).into()),
            ("release_allowed", true.into()),
            ("counters", counters),
            ("limits", limits),
        ]))
    }
}

// ---- The stored state ----

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    class: ContainmentClass,
    target: String,
    outcome: ContainmentOutcome,
    at: i64,
    /// Whether `at` came from a clock that was believed.
    dated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Trip {
    reason: TripReason,
    at: i64,
    clock_trusted: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Doc {
    revision: u64,
    trip: Option<Trip>,
    consecutive_failures: u64,
    total_trips: u64,
    unconfirmed_rollbacks: u64,
    reset_count: u64,
    /// When, and what the operator wrote.
    last_reset: Option<(i64, String)>,
    /// In the order recorded.
    history: Vec<Entry>,
}

fn corrupt() -> Rejected {
    Rejected::new("breaker_state_corrupt")
}

impl Doc {
    fn encode(&self) -> Result<Vec<u8>, Rejected> {
        let trip = self.trip.as_ref().map_or(Value::Null, |t| {
            Value::Object(map_of([
                ("at", Value::from(t.at)),
                ("clock_trusted", t.clock_trusted.into()),
                ("reason", t.reason.code().into()),
            ]))
        });
        let last_reset = self.last_reset.as_ref().map_or(Value::Null, |(at, note)| {
            Value::Object(map_of([("at", Value::from(*at)), ("note", note.as_str().into())]))
        });
        let history: Vec<Value> = self
            .history
            .iter()
            .map(|e| {
                Value::Object(map_of([
                    ("at", Value::from(e.at)),
                    ("class", e.class.code().into()),
                    ("dated", e.dated.into()),
                    ("outcome", e.outcome.code().into()),
                    ("target", e.target.as_str().into()),
                ]))
            })
            .collect();
        spud_response::intent::encode_state(&Value::Object(map_of([
            ("schema", Value::from(STATE_SCHEMA)),
            ("revision", self.revision.into()),
            ("trip", trip),
            ("consecutive_failures", self.consecutive_failures.into()),
            ("total_trips", self.total_trips.into()),
            ("unconfirmed_rollbacks", self.unconfirmed_rollbacks.into()),
            ("reset_count", self.reset_count.into()),
            ("last_reset", last_reset),
            ("history", history.into()),
        ])))
    }

    fn decode(raw: &[u8]) -> Result<Self, Rejected> {
        let body = spud_response::intent::decode_state(raw).map_err(|_| corrupt())?;
        let uint = |k: &str| body.get(k).and_then(Value::as_u64).ok_or_else(corrupt);
        let int = |v: &Value, k: &str| v.get(k).and_then(Value::as_i64).ok_or_else(corrupt);
        let flag = |v: &Value, k: &str| v.get(k).and_then(Value::as_bool).ok_or_else(corrupt);
        let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned).ok_or_else(corrupt);
        let trip = match body.get("trip") {
            Some(Value::Null) => None,
            Some(t) => {
                let code = text(t, "reason")?;
                Some(Trip {
                    reason: TripReason::ALL.into_iter().find(|r| r.code() == code).ok_or_else(corrupt)?,
                    at: int(t, "at")?,
                    clock_trusted: flag(t, "clock_trusted")?,
                })
            }
            None => return Err(corrupt()),
        };
        let last_reset = match body.get("last_reset") {
            Some(Value::Null) => None,
            Some(r) => Some((int(r, "at")?, text(r, "note")?)),
            None => return Err(corrupt()),
        };
        let mut history = Vec::new();
        for e in body.get("history").and_then(Value::as_array).ok_or_else(corrupt)? {
            let (class, outcome) = (text(e, "class")?, text(e, "outcome")?);
            history.push(Entry {
                class: ContainmentClass::ALL.into_iter().find(|c| c.code() == class).ok_or_else(corrupt)?,
                target: text(e, "target")?,
                outcome: ContainmentOutcome::ALL.into_iter().find(|o| o.code() == outcome).ok_or_else(corrupt)?,
                at: int(e, "at")?,
                dated: flag(e, "dated")?,
            });
        }
        let doc = Doc {
            revision: uint("revision")?,
            trip,
            consecutive_failures: uint("consecutive_failures")?,
            total_trips: uint("total_trips")?,
            unconfirmed_rollbacks: uint("unconfirmed_rollbacks")?,
            reset_count: uint("reset_count")?,
            last_reset,
            history,
        };
        // The counters must agree with each other: a trip was counted, a reset left its note.
        let coherent = doc.history.len() <= MAX_HISTORY
            && (doc.trip.is_none() || doc.total_trips > 0)
            && doc.last_reset.is_some() == (doc.reset_count > 0);
        // Exactly the bytes this module writes: no unknown field, no other spelling.
        if !coherent || doc.encode()? != raw {
            return Err(corrupt());
        }
        Ok(doc)
    }

    /// Whether `now` may date or age anything: vouched for, possible, and not behind what this
    /// file already dated.
    fn believes(&self, now: i64, clock_trusted: bool) -> bool {
        clock_trusted && PLAUSIBLE.contains(&now) && self.history.iter().all(|e| !e.dated || e.at <= now)
    }

    /// Entries (of one class, or all) not shown to be older than `window` seconds.
    fn used(&self, class: Option<ContainmentClass>, window: i64, now: i64, clock_trusted: bool) -> usize {
        let believed = self.believes(now, clock_trusted);
        self.history
            .iter()
            .filter(|e| class.is_none_or(|c| e.class == c))
            .filter(|e| !(believed && e.dated && now.saturating_sub(e.at) >= window))
            .count()
    }

    /// Date every undated entry to `now`. The caller has checked [`Doc::believes`].
    fn date_entries(&mut self, now: i64) {
        for e in self.history.iter_mut().filter(|e| !e.dated) {
            (e.at, e.dated) = (now, true);
        }
    }

    /// Why one more containment may not start now. `None` when it may.
    fn refusal(
        &self,
        limits: &BreakerLimits,
        class: ContainmentClass,
        target: &str,
        now: i64,
        clock_trusted: bool,
    ) -> Option<DenyReason> {
        if let Some(t) = &self.trip {
            return Some(DenyReason::HumanApprovalRequired { trip: t.reason });
        }
        // Counted under a higher limit than this handle's: a trip that was not seen as one.
        if self.consecutive_failures >= u64::from(limits.max_consecutive_apply_failures) {
            return Some(DenyReason::HumanApprovalRequired { trip: TripReason::ConsecutiveFailures });
        }
        // Before the ceilings: those pass with time, and this does not.
        if self.unsettled() {
            return Some(DenyReason::StateUnusable { code: UNSETTLED });
        }
        if spud_proto::types::text::token(target, MAX_TARGET_BYTES).is_err() {
            return Some(DenyReason::InvalidTarget);
        }
        let (hour_max, hour_cap) = match class {
            ContainmentClass::HostIsolation => (limits.max_isolations_per_hour, DenyReason::HourlyIsolationCap),
            ContainmentClass::AddressBlock => (limits.max_blocks_per_hour, DenyReason::HourlyBlockCap),
        };
        if self.used(Some(class), HOUR, now, clock_trusted) >= hour_max as usize {
            return Some(hour_cap);
        }
        if self.used(None, DAY, now, clock_trusted) >= limits.max_fleet_actions_per_day as usize {
            return Some(DenyReason::FleetDailyCap);
        }
        None
    }

    /// Whether a containment started whose end was never recorded.
    fn unsettled(&self) -> bool {
        self.history.iter().any(|e| e.outcome == ContainmentOutcome::Started)
    }

    /// Mark what was in force, or may have been, on this target as ended. Each entry keeps its
    /// time and its charge. Whether anything changed: a release of something this breaker never
    /// saw start is no entry. A `Started` stays one: that the guardian cleared what a killed
    /// program left does not say why it was killed.
    fn released(&mut self, class: ContainmentClass, target: &str) -> bool {
        let mut changed = false;
        for e in self.history.iter_mut().filter(|e| e.class == class && e.target == target) {
            if matches!(e.outcome, ContainmentOutcome::Applied | ContainmentOutcome::Unsettled) {
                e.outcome = ContainmentOutcome::Released;
                changed = true;
            }
        }
        changed
    }

    /// For `Started`, the caller has found no [`Doc::refusal`] under the same lock.
    fn record(
        &mut self,
        limits: &BreakerLimits,
        class: ContainmentClass,
        target: String,
        outcome: ContainmentOutcome,
        now: i64,
        clock_trusted: bool,
    ) {
        let dated = self.believes(now, clock_trusted);
        if dated {
            self.date_entries(now);
        }
        let mut entry = Entry { class, target, outcome, at: now, dated };
        // Only the end of an apply. An unconfirmed removal is about an earlier containment, and
        // must not take the entry of one that is still being applied to the same target.
        let settles = matches!(
            outcome,
            ContainmentOutcome::Applied | ContainmentOutcome::ApplyFailed | ContainmentOutcome::ReadbackFailed
        );
        let started = self.history.iter_mut().rev().find(|e| {
            settles && e.outcome == ContainmentOutcome::Started && e.class == class && e.target == entry.target
        });
        match started {
            Some(e) => {
                // A believed start is better than an end under a clock that is not believed.
                if e.dated && !dated {
                    (entry.at, entry.dated) = (e.at, true);
                }
                *e = entry;
            }
            None => {
                if self.history.len() >= MAX_HISTORY {
                    // Not one that is yet to be settled: it refuses everything until then.
                    let settled = |e: &Entry| e.outcome != ContainmentOutcome::Started;
                    self.history.remove(self.history.iter().position(settled).unwrap_or(0));
                }
                self.history.push(entry);
            }
        }
        match outcome {
            // An end is marked by `released`, and an operator's reset by itself.
            ContainmentOutcome::Started | ContainmentOutcome::Released | ContainmentOutcome::Unsettled => {}
            ContainmentOutcome::Applied => self.consecutive_failures = 0,
            ContainmentOutcome::ApplyFailed | ContainmentOutcome::ReadbackFailed => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            }
            ContainmentOutcome::RollbackUnconfirmed => {
                self.unconfirmed_rollbacks = self.unconfirmed_rollbacks.saturating_add(1);
            }
        }
        // A start was within every ceiling. The last one permitted today may start; once it has
        // ended a person must look.
        if outcome != ContainmentOutcome::Started
            && self.trip.is_none()
            && let Some(reason) = self.trip_reason(limits, outcome, now, clock_trusted)
        {
            self.total_trips = self.total_trips.saturating_add(1);
            self.trip = Some(Trip { reason, at: now, clock_trusted: dated });
        }
    }

    fn trip_reason(
        &self,
        limits: &BreakerLimits,
        outcome: ContainmentOutcome,
        now: i64,
        clock_trusted: bool,
    ) -> Option<TripReason> {
        let hour = |class| self.used(Some(class), HOUR, now, clock_trusted);
        if outcome == ContainmentOutcome::RollbackUnconfirmed {
            Some(TripReason::RollbackUnconfirmed)
        } else if self.consecutive_failures >= u64::from(limits.max_consecutive_apply_failures) {
            Some(TripReason::ConsecutiveFailures)
        } else if hour(ContainmentClass::HostIsolation) > limits.max_isolations_per_hour as usize {
            Some(TripReason::HourlyIsolationBreach)
        } else if hour(ContainmentClass::AddressBlock) > limits.max_blocks_per_hour as usize {
            Some(TripReason::HourlyBlockBreach)
        } else if self.used(None, DAY, now, clock_trusted) >= limits.max_fleet_actions_per_day as usize {
            Some(TripReason::FleetDailyCeiling)
        } else {
            None
        }
    }

    fn state(&self) -> BreakerState {
        match &self.trip {
            Some(t) => BreakerState::Tripped {
                reason: t.reason,
                tripped_at_unix: t.at,
                clock_trusted: t.clock_trusted,
            },
            None if self.unsettled() => BreakerState::CorruptState { code: UNSETTLED },
            None => BreakerState::Closed,
        }
    }
}

/// The state file itself: regular, one link, exactly 0600, the directory's owner.
fn file_custody(is_file: bool, links: u64, mode: u32, uid: u32, owner: u32) -> bool {
    is_file && links == 1 && mode & 0o7777 == 0o600 && uid == owner
}

/// Open the state file, never through a symlink.
fn open_state(path: &Path) -> Result<File, Rejected> {
    use nix::libc::{EACCES, ELOOP, ENXIO};
    privfile::open_nofollow(path).map_err(|e| {
        Rejected::new(match e {
            crate::ExecError::Io { code: "file_read", source } => match source.raw_os_error() {
                _ if source.kind() == std::io::ErrorKind::NotFound => "breaker_state_missing",
                // A symlink, a mode without our read bit, a socket.
                Some(ELOOP | EACCES | ENXIO) => "breaker_state_custody",
                _ => "breaker_state_unreadable",
            },
            _ => "breaker_state_unreadable",
        })
    })
}

/// The bytes of the opened state file. Its custody is that of this descriptor: what its name
/// points at may have changed since.
fn read_opened(file: File, owner: u32) -> Result<Vec<u8>, Rejected> {
    const MAX: usize = spud_response::intent::MAX_STATE_BYTES;
    let unreadable = || Rejected::new("breaker_state_unreadable");
    let m = file.metadata().map_err(|_| unreadable())?;
    if !file_custody(m.is_file(), m.nlink(), m.mode(), m.uid(), owner) {
        return refuse("breaker_state_custody");
    }
    let mut raw = Vec::new();
    file.take(MAX as u64 + 1).read_to_end(&mut raw).map_err(|_| unreadable())?;
    if raw.len() > MAX { Err(unreadable()) } else { Ok(raw) }
}

// ---- The store ----

/// The breaker's state on disk. Every call reads the file again, so a trip by another program,
/// or damage, is seen at once.
#[derive(Debug)]
pub struct CircuitBreakerStore {
    dir: PathBuf,
    limits: BreakerLimits,
    /// Newest revision this handle has seen, read or written: an older file put back is refused.
    floor: AtomicU64,
    /// An outcome could not be written. What it would have tripped is not known.
    unrecorded: bool,
}

impl CircuitBreakerStore {
    fn at(dir: &Path, limits: BreakerLimits) -> Self {
        CircuitBreakerStore { dir: dir.into(), limits, floor: AtomicU64::new(0), unrecorded: false }
    }

    /// Never fails: what is wrong shows in [`CircuitBreakerStore::state`] and refuses new
    /// containment, and release goes on.
    pub fn open(dir: &Path, limits: BreakerLimits) -> Self {
        let store = Self::at(dir, limits);
        // Sets the floor. What is wrong is found again by the first call that needs the file.
        let _ = store.read();
        store
    }

    /// Installer step: write the first state into an existing private directory. Refused if any
    /// state is there, sound or not.
    pub fn initialize(dir: &Path, limits: BreakerLimits) -> Result<Self, Rejected> {
        limits.validate()?;
        let store = Self::at(dir, limits);
        store.dir_owner()?;
        let _lock = store.lock()?;
        match std::fs::symlink_metadata(store.path()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return refuse("breaker_state_exists"),
            Err(_) => return refuse("breaker_state_custody"),
        }
        store.write(&Doc::default())?;
        Ok(store)
    }

    /// Whether this may go ahead now. Release and rollback always may. It charges nothing, so
    /// before a containment call [`CircuitBreakerStore::try_reserve`].
    pub fn check(&self, intent: &ActionIntentKind, now_unix: i64, clock_trusted: bool) -> BreakerDecision {
        let (class, target) = match intent {
            // First, before anything that could refuse: a fenced machine is never trapped.
            ActionIntentKind::ReleaseOrRollback { .. } => return BreakerDecision::Allow,
            ActionIntentKind::AutonomousContainment { action_class, target_id } => (*action_class, target_id),
        };
        let refusal = match self.usable() {
            Ok(doc) => doc.refusal(&self.limits, class, target, now_unix, clock_trusted),
            Err(e) => Some(DenyReason::StateUnusable { code: e.code() }),
        };
        refusal.map_or(BreakerDecision::Allow, |reason| BreakerDecision::Deny { reason })
    }

    /// Judge one containment and, if it may go ahead, charge it, under one lock: the `Started`
    /// entry is on disk before this answers [`BreakerDecision::Allow`]. A refusal by the breaker
    /// or a ceiling changes nothing. If the file could not be read or written, this handle
    /// refuses new containment from then on, as after a lost outcome.
    pub fn try_reserve(
        &mut self,
        action_class: ContainmentClass,
        target_id: &str,
        now_unix: i64,
        clock_trusted: bool,
    ) -> BreakerDecision {
        let deny = |reason| BreakerDecision::Deny { reason };
        if self.unrecorded {
            return deny(DenyReason::StateUnusable { code: UNRECORDED });
        }
        let limits = self.limits;
        let mut refusal = None;
        let result = self.update(|doc| {
            refusal = doc.refusal(&limits, action_class, target_id, now_unix, clock_trusted);
            if refusal.is_none() {
                let started = ContainmentOutcome::Started;
                doc.record(&limits, action_class, target_id.to_owned(), started, now_unix, clock_trusted);
            }
            refusal.is_none()
        });
        match result {
            Ok(_) => refusal.map_or(BreakerDecision::Allow, deny),
            Err(e) => {
                self.unrecorded = true;
                deny(DenyReason::StateUnusable { code: e.code() })
            }
        }
    }

    /// Charge and judge one containment; on disk before it returns.
    ///
    /// [`ContainmentOutcome::Started`] is [`CircuitBreakerStore::try_reserve`]: `Closed` if it
    /// was reserved, and otherwise an error with the code of the refusal.
    ///
    /// [`ContainmentOutcome::Unsettled`] is only for [`CircuitBreakerStore::operator_reset`].
    ///
    /// For every other outcome an error means that it was not recorded: this handle then refuses
    /// new containment, and answers here that its state cannot be used, until an operator resets
    /// it or the program starts again. Later outcomes are still written. It never means that a
    /// release must wait. If it was the outcome of a reservation, the `Started` that stays on
    /// disk refuses it in every program, until the reset.
    pub fn record_containment_outcome(
        &mut self,
        action_class: ContainmentClass,
        target_id: &str,
        outcome: ContainmentOutcome,
        now_unix: i64,
        clock_trusted: bool,
    ) -> Result<BreakerState, Rejected> {
        if outcome == ContainmentOutcome::Unsettled {
            return refuse("breaker_outcome_invalid");
        }
        if outcome == ContainmentOutcome::Started {
            return match self.try_reserve(action_class, target_id, now_unix, clock_trusted) {
                BreakerDecision::Allow => Ok(BreakerState::Closed),
                BreakerDecision::Deny { reason } => refuse(reason.code()),
            };
        }
        // An outcome is never dropped for its name: one that is no plain name is kept as a digest.
        let target = spud_proto::types::text::token(target_id, MAX_TARGET_BYTES).map_or_else(
            |_| format!("sha256:{}", spud_proto::digest::sha256_hex(target_id.as_bytes()).as_str()),
            str::to_owned,
        );
        let limits = self.limits;
        let result = self.update(|doc| {
            if outcome == ContainmentOutcome::Released {
                return doc.released(action_class, &target);
            }
            doc.record(&limits, action_class, target, outcome, now_unix, clock_trusted);
            true
        });
        match result {
            // This one is on disk, but an earlier one is not.
            Ok(_) if self.unrecorded => Ok(BreakerState::CorruptState { code: UNRECORDED }),
            Ok(doc) => Ok(doc.state()),
            Err(e) => {
                self.unrecorded = true;
                Err(e)
            }
        }
    }

    /// Whether it is already tripped and the last thing known of this target is a removal that
    /// could not be confirmed. A guardian that retries every second need not say so again; after
    /// a reset it does, and trips it again.
    pub(crate) fn knows_unconfirmed(&self, action_class: ContainmentClass, target_id: &str) -> bool {
        self.usable().is_ok_and(|doc| {
            doc.trip.is_some()
                && doc
                    .history
                    .iter()
                    .rev()
                    .find(|e| e.class == action_class && e.target == target_id)
                    .is_some_and(|e| e.outcome == ContainmentOutcome::RollbackUnconfirmed)
        })
    }

    /// Close the breaker again: the only way. The caller has authenticated the operator. Entries
    /// dated later than the operator's clock become undated, and those nobody settled
    /// [`ContainmentOutcome::Unsettled`]; nothing is refunded.
    pub fn operator_reset(&mut self, operator_note: &str, now_unix: i64) -> Result<(), Rejected> {
        let note = operator_note.trim();
        if note.is_empty() || note.chars().count() > MAX_NOTE_CHARS || note.chars().any(char::is_control) {
            return refuse("breaker_reset_note_invalid");
        }
        self.update(|doc| {
            doc.trip = None;
            doc.consecutive_failures = 0;
            doc.reset_count = doc.reset_count.saturating_add(1);
            doc.last_reset = Some((now_unix, note.to_owned()));
            for e in doc.history.iter_mut() {
                e.dated &= e.at <= now_unix;
                if e.outcome == ContainmentOutcome::Started {
                    e.outcome = ContainmentOutcome::Unsettled;
                }
            }
            true
        })?;
        self.unrecorded = false;
        Ok(())
    }

    /// Date the undated entries once a trusted clock is back, so that they can age. Recording an
    /// outcome does this too; without it, undated entries that fill a ceiling would stay for good.
    pub fn settle_clock(&mut self, now_unix: i64, clock_trusted: bool) -> Result<(), Rejected> {
        let doc = self.read()?;
        if doc.history.iter().any(|e| !e.dated) && doc.believes(now_unix, clock_trusted) {
            self.update(|doc| {
                let believed = doc.believes(now_unix, clock_trusted);
                if believed {
                    doc.date_entries(now_unix);
                }
                believed
            })?;
        }
        Ok(())
    }

    /// The breaker now.
    pub fn state(&self) -> BreakerState {
        self.usable().map_or_else(|e| BreakerState::CorruptState { code: e.code() }, |d| d.state())
    }

    /// Health for the console and the manager.
    pub fn status_summary(&self) -> BreakerSummary {
        let doc = self.usable();
        BreakerSummary {
            state: doc.as_ref().map_or_else(|e| BreakerState::CorruptState { code: e.code() }, Doc::state),
            limits: self.limits,
            counters: doc.ok().map(|d| BreakerCounters {
                consecutive_failures: d.consecutive_failures,
                total_trips: d.total_trips,
                unconfirmed_rollbacks: d.unconfirmed_rollbacks,
                reset_count: d.reset_count,
                history_entries: d.history.len(),
            }),
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.join(STATE_FILE)
    }

    /// The owner of the directory, if it is private.
    fn dir_owner(&self) -> Result<u32, Rejected> {
        match std::fs::symlink_metadata(&self.dir) {
            Ok(m) if m.is_dir() && m.mode() & 0o7777 == 0o700 && crate::service_identity::owner_allowed(m.uid()) => {
                Ok(m.uid())
            }
            _ => refuse("breaker_dir_custody"),
        }
    }

    fn lock(&self) -> Result<WriterLock, Rejected> {
        WriterLock::acquire_waiting(&self.dir.join("breaker.lock"))
    }

    /// The state on disk, if it can be trusted.
    fn read(&self) -> Result<Doc, Rejected> {
        self.limits.validate()?;
        // Taken before the file is opened: another thread may raise it while this one reads.
        let floor = self.floor.load(Ordering::Acquire);
        let owner = self.dir_owner()?;
        let doc = Doc::decode(&read_opened(open_state(&self.path())?, owner)?)?;
        if doc.revision < floor {
            return refuse("breaker_state_rolled_back");
        }
        self.floor.fetch_max(doc.revision, Ordering::AcqRel);
        Ok(doc)
    }

    /// As `read`, and every outcome this handle was given is in it.
    fn usable(&self) -> Result<Doc, Rejected> {
        if self.unrecorded {
            return refuse(UNRECORDED);
        }
        self.read()
    }

    /// Read, change and write under the lock. `change` answers whether to write.
    fn update(&mut self, change: impl FnOnce(&mut Doc) -> bool) -> Result<Doc, Rejected> {
        self.dir_owner()?;
        let _lock = self.lock()?;
        let mut doc = self.read()?;
        if !change(&mut doc) {
            return Ok(doc);
        }
        doc.revision = doc.revision.checked_add(1).ok_or_else(corrupt)?;
        self.write(&doc)?;
        self.floor.fetch_max(doc.revision, Ordering::AcqRel);
        Ok(doc)
    }

    /// Replace the state file. Called under the lock.
    fn write(&self, doc: &Doc) -> Result<(), Rejected> {
        let uncertain = || Rejected::new("breaker_write_uncertain");
        let path = self.path();
        let pending = self.dir.join("breaker.pending");
        let raw = doc.encode()?;
        // A crash may have left one; it was never state. A symlink is removed, not followed.
        match std::fs::remove_file(&pending) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(uncertain()),
        }
        privfile::create_private_file_excl(&pending, &raw).map_err(|_| uncertain())?;
        std::fs::rename(&pending, &path).map_err(|_| uncertain())?;
        privfile::sync_parent(&path).map_err(|_| uncertain())
    }
}

#[cfg(test)]
#[path = "circuit_breaker_tests.rs"]
mod tests;
