//! Process-wide work counters: connections, TLS handshakes, sessions, batches and disk syncs.
//!
//! Each program counts its own work here, so measurements do not depend on tracing system
//! calls. The counters are a fixed array of atomics (no allocation, no lock, never reset) and
//! are read with [`snapshot`]. They are advisory: nothing decides anything from them.
//!
//! Syncs are counted where they are issued, not traced:
//! - every SQLite commit that changed something counts once in [`Meter::DbCommits`]. In WAL
//!   mode (`synchronous=FULL`) that is the one sync of the log; each automatic checkpoint (every
//!   1000 log pages) adds two file syncs. In rollback-journal mode (the queue files) the journal
//!   is synced twice and the database once, so each such commit also adds two file syncs;
//! - every atomic file replacement (temporary, fsync, rename, directory fsync) counts as one
//!   rewrite and two syncs ([`Meter::FileRewrites`]);
//! - every other explicit `fsync` (an appended export line, a directory after a rotation)
//!   counts as one ([`Meter::FileSyncs`]).
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

/// What is counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Meter {
    /// TCP connections made (agent) or accepted (gateway).
    Connections,
    /// Completed TLS handshakes.
    Handshakes,
    /// HELLO exchanges that opened a telemetry session.
    Sessions,
    /// DATA batches acknowledged after a durable commit.
    Batches,
    /// SQLite commits that wrote (and synced) the log.
    DbCommits,
    /// Atomic file replacements.
    FileRewrites,
    /// Other explicit file or directory syncs.
    FileSyncs,
}

const COUNT: usize = 7;
static COUNTS: [AtomicU64; COUNT] = [const { AtomicU64::new(0) }; COUNT];

impl Meter {
    const fn index(self) -> usize {
        match self {
            Meter::Connections => 0,
            Meter::Handshakes => 1,
            Meter::Sessions => 2,
            Meter::Batches => 3,
            Meter::DbCommits => 4,
            Meter::FileRewrites => 5,
            Meter::FileSyncs => 6,
        }
    }
}

/// Add `n` to a counter.
pub fn add(meter: Meter, n: u64) {
    if let Some(c) = COUNTS.get(meter.index()) {
        c.fetch_add(n, Ordering::Relaxed);
    }
}

/// Add one.
pub fn bump(meter: Meter) {
    add(meter, 1);
}

fn get(meter: Meter) -> u64 {
    COUNTS.get(meter.index()).map_or(0, |c| c.load(Ordering::Relaxed))
}

/// The counters at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub connections: u64,
    pub handshakes: u64,
    pub sessions: u64,
    pub batches: u64,
    pub db_commits: u64,
    pub file_rewrites: u64,
    pub file_syncs: u64,
    /// `db_commits + 2 * file_rewrites + file_syncs`.
    pub syncs: u64,
}

/// Read every counter.
pub fn snapshot() -> Snapshot {
    let db_commits = get(Meter::DbCommits);
    let file_rewrites = get(Meter::FileRewrites);
    let file_syncs = get(Meter::FileSyncs);
    Snapshot {
        connections: get(Meter::Connections),
        handshakes: get(Meter::Handshakes),
        sessions: get(Meter::Sessions),
        batches: get(Meter::Batches),
        db_commits,
        file_rewrites,
        file_syncs,
        syncs: db_commits.saturating_add(file_rewrites.saturating_mul(2)).saturating_add(file_syncs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_add_and_syncs_sum() {
        let before = snapshot();
        bump(Meter::DbCommits);
        add(Meter::FileRewrites, 2);
        bump(Meter::FileSyncs);
        bump(Meter::Handshakes);
        let after = snapshot();
        assert!(after.db_commits > before.db_commits);
        assert!(after.syncs >= before.syncs + 6);
        assert!(after.handshakes > before.handshakes);
    }
}
