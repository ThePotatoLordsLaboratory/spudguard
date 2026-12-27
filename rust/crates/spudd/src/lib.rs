//! Bounded manager. Following files opens no socket. The gateway binds only when
//! [`gateway_listen::start`] or [`gateway_listen::run`] is called.
#![forbid(unsafe_code)]
// The health record's `serde_json::json!` objects are deep; the doc-test build needs more than
// the default 128 to expand them.
#![recursion_limit = "256"]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

pub(crate) mod action_store;
pub mod actions;
pub mod adapters;
pub mod agent_age;
pub mod agent_decide;
pub mod agent_feed;
pub mod agent_native;
pub mod agent_watch;
pub mod opt_in;
pub mod opt_in_intel;
pub mod opt_in_line1_guard;
pub mod opt_in_playbooks;
pub mod opt_in_posture;
pub mod opt_in_signals;
pub mod blackbox_clear;
pub mod block_drill;
pub mod blackbox_pull;
pub mod announce;
pub mod announce_away;
pub mod announce_settings;
pub mod announce_restart;
pub mod brief_days;
pub mod brief_digest;
pub mod checks;
pub mod row_looks;
pub mod closing;
pub mod closing_caps;
mod phone_review;
pub mod cold_index;
pub mod daily_brief;
pub mod day_counts;
pub mod console_adapter;
pub mod detect_state;
pub mod dns_context;
pub mod durable;
pub mod escalation_alert;
pub mod exchange;
pub mod feeds;
pub mod fixture;
pub mod flow_alerts;
pub mod flow_reply;
pub mod fold;
pub mod freshness;
pub mod follow;
pub mod gateway;
pub mod gateway_export;
pub mod gateway_listen;
pub mod host_watch;
pub mod live;
mod fxbot;
pub mod model_digest;
pub mod live_action;
pub mod net_context;
pub mod otlp_feed;
pub mod console_changes;
pub mod owner_checks;
pub mod owner_facts;
pub(crate) mod playbook;
pub mod playbook_shadow;
pub mod event_context;
pub mod package_context;
pub mod record_feeds;
pub(crate) mod playbook_signatures;
pub(crate) mod pipeline;
mod projection;
pub mod runtime;
pub mod settings_snapshot;
pub mod site;
pub mod unifi_block;

use spud_proto::{Map, Value};

pub const VERSION: &str = "spudguard.offline-manager.v1";

/// SQLite's own automatic checkpoint threshold, in log pages.
const AUTOCHECKPOINT_PAGES: i32 = 1000;

/// Count the syncs of every commit on `conn` that changed something ([`spud_wire::meter`]).
///
/// WAL (`synchronous=FULL`): SQLite calls the log hook once per commit that wrote the log, which
/// syncs it once. Setting the hook replaces SQLite's automatic checkpoint, so it does what that
/// does: a passive checkpoint once the log holds [`AUTOCHECKPOINT_PAGES`] pages, errors ignored.
///
/// Rollback journal (the queue files, `synchronous=FULL`): a commit that changed rows syncs the
/// journal twice and the database once. Changes are seen through the row hook, which does not
/// see tables without row ids; every transaction here that writes one also writes another.
pub(crate) fn count_commits(conn: &mut spud_store::rusqlite::Connection) -> Result<()> {
    use spud_wire::meter::{Meter, add, bump};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if mode.eq_ignore_ascii_case("wal") {
        conn.wal_hook(Some(|wal: &mut spud_store::rusqlite::hooks::Wal, pages: std::ffi::c_int| {
            bump(Meter::DbCommits);
            if pages >= AUTOCHECKPOINT_PAGES {
                // A checkpoint syncs the log and the database file.
                add(Meter::FileSyncs, 2);
                let _ = wal.checkpoint();
            }
            Ok(())
        }))?;
        return Ok(());
    }
    let dirty = Arc::new(AtomicBool::new(false));
    let changed = Arc::clone(&dirty);
    conn.update_hook(Some(move |_: spud_store::rusqlite::hooks::Action, _: &str, _: &str, _: i64| {
        changed.store(true, Ordering::Relaxed);
    }))?;
    let undone = Arc::clone(&dirty);
    conn.rollback_hook(Some(move || undone.store(false, Ordering::Relaxed)))?;
    conn.commit_hook(Some(move || {
        if dirty.swap(false, Ordering::Relaxed) {
            bump(Meter::DbCommits);
            add(Meter::FileSyncs, 2);
        }
        false
    }))?;
    Ok(())
}
pub type Result<T> = std::result::Result<T, Error>;

/// Never formats nested errors, paths, SQL, model output or source text.
#[derive(Debug, thiserror::Error)]
#[error("{code}")]
pub struct Error {
    code: &'static str,
}
impl Error {
    pub fn new(code: &'static str) -> Self {
        Self { code }
    }
    pub fn code(&self) -> &'static str {
        self.code
    }
}
impl From<spud_store::StoreError> for Error {
    fn from(e: spud_store::StoreError) -> Self {
        Self::new(e.code())
    }
}
impl From<spud_core::CoreError> for Error {
    fn from(e: spud_core::CoreError) -> Self {
        Self::new(e.code())
    }
}
impl From<spud_cases::error::CasesError> for Error {
    fn from(e: spud_cases::error::CasesError) -> Self {
        Self::new(e.code())
    }
}
impl From<spud_ai::error::AiError> for Error {
    fn from(e: spud_ai::error::AiError) -> Self {
        Self::new(e.code())
    }
}
impl From<spud_notify::error::NotifyError> for Error {
    fn from(e: spud_notify::error::NotifyError) -> Self {
        Self::new(e.code())
    }
}
impl From<spud_store::rusqlite::Error> for Error {
    fn from(e: spud_store::rusqlite::Error) -> Self {
        // Busy and full are the store's condition and are waited for; keep them recognisable.
        match spud_store::StoreError::from(e) {
            e @ (spud_store::StoreError::Busy | spud_store::StoreError::DiskFull) => Self::new(e.code()),
            _ => Self::new("manager_store_failure"),
        }
    }
}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::new("manager_io_failure")
    }
}
pub(crate) fn object<const N: usize>(pairs: [(&str, Value); N]) -> Map {
    pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}
pub mod backup_state;

pub mod shadow;
pub mod replay_explain;
pub mod agent_sequences;

pub mod publication;
pub mod watch_health;

pub mod live_review;
pub mod live_front;
pub mod front_store;
pub mod queue_budget;
pub mod model_permit;
pub mod model_checks;
pub mod model_swap;
pub mod review_store;
pub(crate) mod review_gather;
pub(crate) mod review_around;
pub(crate) mod review_native;
pub mod baseline;
pub mod history;
pub mod qualify;

pub mod backup_prune;
pub mod live_backup;
pub mod rehearse;

pub mod live_console;
pub mod review_export;

pub mod pressure;
pub mod quarantine_engine;

pub use spud_detect::shell_ast;

#[cfg(test)]
mod wire_share_tests;
#[cfg(test)]
mod blackbox_wire_tests;
