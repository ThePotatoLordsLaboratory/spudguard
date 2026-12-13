//! Supervisor wiring for the inventory collector (package and listener
//! metadata from an operator-approved export file). Exists only for configured
//! `inventory_deb`, `inventory_rpm` or `listeners` sources; nothing runs a
//! package manager, reads `/proc`, opens a container runtime socket or
//! enumerates sockets. Records stay `injected_unqualified`.
//!
//! Bounds (from [`crate::inventory`] and `spud_wire::inventory`): one supervisor
//! turn handles at most 128 rows / 64 KiB of export; a census is capped at
//! 32,768 package rows or 4,096 listener rows and 16 MiB of input; listener
//! snapshots run at most every five minutes. Every fragment is durably admitted
//! to the spool before the next is produced, in batches of at most 64, and a
//! census's Complete is admitted before the local baseline advances. A census
//! interrupted by a refused admission or a restart is abandoned (its prefix
//! never carries Complete) and the next census is a full one.
use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, EventSink, Route, Source},
    fsutil,
    inventory::{Availability, Census, Collector, Profile, Progress},
    state,
};
use spud_proto::Map;
use spud_wire::{
    error::WireError,
    inventory::{Change, Context, InventoryEvent},
};
use std::{
    io::{BufRead, BufReader},
    path::PathBuf,
};

/// Spool admission batch (the spool refuses larger batches).
const ADMIT_BATCH: usize = 64;

type Input = Box<dyn BufRead>;

/// Static identity for one configured inventory source.
#[derive(Clone, Debug)]
pub struct InventorySpec {
    pub id: String,
    /// `deb`, `rpm` or `listeners`.
    pub ecosystem: &'static str,
    pub path: PathBuf,
    pub expected_uid: u32,
    pub device: spud_wire::ids::DeviceId,
    pub policy_digest: String,
    /// Explicit boot label, or `unknown`.
    pub boot_id: String,
    /// Explicit kernel-namespace / container label from the approved export, or `unknown`.
    pub namespace: String,
}

/// Outcome of one bounded step.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Census still in progress; poll again soon.
    InProgress,
    /// Census completed and its Complete record was admitted.
    Complete,
    /// Not due (listener five-minute limit); nothing emitted.
    NotDue,
}

pub struct InventoryRunner {
    spec: InventorySpec,
    collector: Collector,
    active: Option<Census<'static, Input>>,
    started: bool,
}

/// Build digest of this agent build (crate name and version; not a binary hash).
pub fn build_digest() -> String {
    spud_proto::digest::sha256_hex(concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION")).as_bytes())
        .to_string()
}

impl InventoryRunner {
    pub fn new(spec: InventorySpec) -> Self {
        let mut collector = Collector::default();
        // Explicit enable: this runner exists only for a configured source.
        collector.profile = Profile::InjectedReplay;
        Self { spec, collector, active: None, started: false }
    }
    /// True while a census is partially delivered.
    pub fn active(&self) -> bool {
        self.active.is_some()
    }
    fn open(&self) -> (Input, Availability) {
        match fsutil::open_regular_path(&self.spec.path) {
            Ok((file, stat)) => {
                // An approved export is owned by the expected identity and not
                // writable by anyone else; otherwise it is a failed source.
                if stat.uid != self.spec.expected_uid || stat.perm() & 0o022 != 0 {
                    return (Box::new(std::io::empty()), Availability::Failed);
                }
                (Box::new(BufReader::with_capacity(8192, file)), Availability::CompleteExport)
            }
            Err(fsutil::OpenError::Os(nix::errno::Errno::ENOENT)) => (Box::new(std::io::empty()), Availability::Absent),
            Err(_) => (Box::new(std::io::empty()), Availability::Failed),
        }
    }
    fn begin(&mut self, db: &spud_store::Db, now: i64) -> Result<bool, AgentError> {
        let seq = state::sequence(db, &format!("inventory:{}", self.spec.id))?
            .checked_add(1)
            .ok_or_else(|| reject("sequence_overflow"))?;
        let context = Context {
            device_id: self.spec.device,
            boot_id: self.spec.boot_id.clone(),
            stream: self.spec.id.clone(),
            policy_digest: self.spec.policy_digest.clone(),
            build_digest: build_digest(),
            census_id: format!("c{seq}"),
            // Release is not inferred from host files; unknown stays unknown.
            release: "unknown".into(),
            arch: std::env::consts::ARCH.into(),
            ecosystem: self.spec.ecosystem.into(),
            namespace: self.spec.namespace.clone(),
        };
        let (input, availability) = self.open();
        let first = !self.started;
        let now_u = u64::try_from(now).map_err(|_| reject("clock_reversed"))?;
        match self.collector.begin_owned(context, input, availability, now_u, first) {
            Ok(census) => {
                state::set_sequence(db, &format!("inventory:{}", self.spec.id), seq)?;
                self.started = true;
                self.active = Some(census);
                Ok(true)
            }
            Err(WireError::Rejected("inventory_not_due")) => Ok(false),
            Err(e) => Err(reject(e.code())),
        }
    }
    /// One bounded turn: start a census if none is active, then poll it once.
    /// Errors leave no partial baseline: the census is abandoned.
    pub fn step(&mut self, db: &spud_store::Db, sink: &mut dyn EventSink, now: i64) -> Result<Step, AgentError> {
        if self.active.is_none() && !self.begin(db, now)? {
            return Ok(Step::NotDue);
        }
        let Some(mut census) = self.active.take() else {
            return Err(reject("inventory_state"));
        };
        let mut pending: Vec<AgentEvent> = Vec::new();
        let mut unknown = false;
        let mut admit = |pending: &mut Vec<AgentEvent>| -> Result<(), WireError> {
            if pending.is_empty() {
                return Ok(());
            }
            sink.admit(pending).map_err(|e| WireError::Store(e.code()))?;
            pending.clear();
            Ok(())
        };
        let polled = census.poll(|e: InventoryEvent, observed: i64| {
            let terminal = matches!(e.change, Change::Complete { .. } | Change::Unknown { .. });
            unknown |= matches!(e.change, Change::Unknown { .. });
            pending.push(to_event(&e, observed).map_err(|_| WireError::Rejected("inventory_encoding"))?);
            // Terminal records are durably admitted before the census can
            // commit its baseline; others in bounded batches.
            if terminal || pending.len() >= ADMIT_BATCH {
                admit(&mut pending)?;
            }
            Ok(())
        });
        let flushed = polled.and_then(|p| admit(&mut pending).map(|()| p));
        match flushed {
            Ok(Progress::More) => {
                self.active = Some(census);
                Ok(Step::InProgress)
            }
            Ok(Progress::Complete) => {
                self.collector.reclaim(census);
                state::bump(db, "inventory_census_complete", 1)?;
                Ok(Step::Complete)
            }
            Ok(Progress::Unknown) => {
                self.collector.reclaim(census);
                state::bump(db, "inventory_census_unknown", 1)?;
                // Recorded to the manager as Unknown; reported locally as a
                // failed source so health shows it and backoff applies.
                Err(reject(if unknown { "inventory_unknown" } else { "inventory_state" }))
            }
            Err(e) => {
                // Abandon: no Complete was admitted, so the baseline is unchanged.
                self.collector.reclaim(census);
                state::bump(db, "inventory_census_abandoned", 1)?;
                Err(reject(match e {
                    WireError::Store(code) => code,
                    other => other.code(),
                }))
            }
        }
    }
}

fn to_event(e: &InventoryEvent, observed: i64) -> Result<AgentEvent, AgentError> {
    let value = spud_proto::to_value(e).map_err(|_| reject("inventory_encoding"))?;
    let data = Map::from([("inventory".into(), value)]);
    AgentEvent::build(Source::Inventory, Route::RetainOnly, observed, data)
}

/// Reader type kept nameable for callers that hold a runner in a map.
pub type Runners = std::collections::BTreeMap<String, InventoryRunner>;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn build_digest_is_hex() {
        assert!(spud_proto::Sha256Hex::parse(&build_digest()).is_ok());
    }
}
