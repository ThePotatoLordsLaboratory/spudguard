//! Production wiring for the opt-in native collectors, and the one place that
//! decides whether a configured source can start. A collector exists only
//! when its source kind (`native_journal`, `fim_extended`) is configured; with
//! neither, nothing is spawned, watched or hashed.
//!
//! [`prepare`] is shared by start and by `--check`. For every source it runs the
//! pure per-source checks ([`Config::validate_source`]) and then builds what the
//! source needs ([`build_one`]): nothing for file sources, the journal helper
//! for `native_journal` (its binary is checked; nothing is spawned), the
//! extended FIM pack for `fim_extended` (the root table is built and checked;
//! nothing is watched or hashed). Start runs every source that passed and
//! reports the others as failing ([`crate::supervisor::Supervisor::open_prepared`]);
//! `--check` ([`check`]) refuses the configuration if any source failed.
use crate::{
    clock::SystemClock,
    error::{AgentError, reject},
    fim_watch::{FimPack, Identity, PackConfig, identity_from_passwd, roots_with_extra},
    journal::NativeJournalReader,
    journal_helper::{HelperConfig, JournalHelper, check_helper_binary, profile_name},
    journal_native::JournalAuto,
    supervisor::{Config, JournalReader, Kind, Readers, SourceConfig},
};
use std::{collections::BTreeMap, sync::Arc};

/// What one source needs beyond its configuration.
pub enum Built {
    /// File sources: nothing.
    Nothing,
    /// `native_journal`: its reader (not yet started).
    Reader(Box<dyn NativeJournalReader>),
    /// `fim_extended`: its pack (not yet watching).
    Pack(Box<FimPack>),
}

/// Why a source cannot start, and whether trying again later can help.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceFailure {
    /// The agent's own fixed code (never content), shown as the source's status.
    pub code: &'static str,
    /// True when the cause is outside the configuration and may go away by
    /// itself (a missing program, an account not yet created): the agent tries
    /// again with the source's usual backoff. False for a configuration error,
    /// which only a corrected configuration and a restart can fix.
    pub retry: bool,
}

impl SourceFailure {
    /// A configuration error: not retried.
    pub fn config(code: &'static str) -> Self {
        Self { code, retry: false }
    }
}

/// The result of [`prepare`]: what can run, and what cannot.
#[derive(Default)]
pub struct Prepared {
    pub readers: Readers,
    pub packs: BTreeMap<String, FimPack>,
    pub failures: BTreeMap<String, SourceFailure>,
}

/// Failure codes from [`build_one`] whose cause can go away without a new
/// configuration.
const RETRYABLE: [&str; 3] = ["journal_helper_path", "fim_identity_unknown", "io_error"];

/// Check one source and build what it needs. No state is opened, nothing is
/// spawned, watched or hashed; the only file access is a `stat` of the journal
/// helper binary (`native_journal`) and a read of `/etc/passwd` (`fim_extended`
/// with a non-zero `expected_uid`).
///
/// - `native_journal`: `/usr/bin/journalctl` helper over every journal file the
///   account may read, system and user (all retained boots and rotated files;
///   allowlist applied in-process), cursor files under
///   `<state_dir>/journal-helper`, start from now. Message text is not requested
///   unless the source's `message_text` names profiles.
/// - `fim_extended`: the fixed root table plus the source's `extra_roots`; `expected_uid` (when non-zero) names
///   the one additional approved login identity, resolved from `/etc/passwd`.
pub fn build_one(config: &Config, s: &SourceConfig) -> Result<Built, SourceFailure> {
    config.validate_source(s).map_err(|e| SourceFailure::config(e.code()))?;
    let classify = |e: AgentError| {
        let code = e.code();
        SourceFailure { code, retry: RETRYABLE.contains(&code) }
    };
    match s.kind {
        Kind::NativeJournal => {
            let mut cfg = HelperConfig::production(config.state_dir.join("journal-helper"));
            cfg.message_text = s.message_text.iter().filter_map(|n| profile_name(n)).collect();
            cfg.logins = crate::product_login::LoginMatcher::new(&s.product_logins)
                .map_err(|e| SourceFailure::config(e.code()))?
                .map(Arc::new);
            // The files the silence check reads: the readers' own (`crate::journal_silence`).
            let sel = cfg.files.clone().unwrap_or_else(crate::journal_files::FileSelection::production);
            if s.journal_reader == JournalReader::Native {
                // The helper binary is checked only if the native reader falls back to it.
                let reader = JournalAuto::new(cfg, &s.id, Arc::new(SystemClock::default())).map_err(classify)?;
                return Ok(Built::Reader(Box::new(watched(Box::new(reader), sel))));
            }
            check_helper_binary(&cfg.journalctl).map_err(classify)?;
            let reader = JournalHelper::new(cfg, &s.id, Arc::new(SystemClock::default())).map_err(classify)?;
            Ok(Built::Reader(Box::new(watched(Box::new(reader), sel))))
        }
        Kind::FimExtended => {
            let mut identities: Vec<Identity> = Vec::new();
            if s.expected_uid != 0 {
                // Whatever stops this read is outside the configuration: retried.
                let (bytes, _) = spud_store::fs::read_trusted_config(std::path::Path::new("/etc/passwd"), 1 << 20)
                    .map_err(|e| SourceFailure { code: AgentError::from(e).code(), retry: true })?;
                identities.push(
                    identity_from_passwd(&bytes, s.expected_uid)
                        .ok_or_else(|| classify(reject("fim_identity_unknown")))?,
                );
            }
            let roots = roots_with_extra(&identities, &s.extra_roots).map_err(classify)?;
            let pack = FimPack::new(PackConfig::new(&config.policy_digest), roots).map_err(classify)?;
            Ok(Built::Pack(Box::new(pack)))
        }
        _ => Ok(Built::Nothing),
    }
}

/// A production journal reader with the silence check around it.
fn watched(inner: Box<dyn NativeJournalReader>, sel: crate::journal_files::FileSelection) -> crate::journal_silence::Watched {
    crate::journal_silence::Watched::new(inner, sel, Arc::new(SystemClock::default()))
}

/// [`build_one`] for every source: what can run and what cannot. Never fails as a whole.
pub fn prepare(config: &Config) -> Prepared {
    let mut out = Prepared::default();
    for s in &config.sources {
        match build_one(config, s) {
            Ok(Built::Reader(r)) => {
                out.readers.insert(s.id.clone(), r);
            }
            Ok(Built::Pack(p)) => {
                out.packs.insert(s.id.clone(), *p);
            }
            Ok(Built::Nothing) => {}
            Err(f) => {
                out.failures.insert(s.id.clone(), f);
            }
        }
    }
    out
}

/// `--check`: the checks start runs, refusing what start would report as
/// failing. Each failing source is logged with its id and code; the error is
/// the first one's code. It opens no state, so the two refusals that depend
/// on the state database (a source id reused for a different file or kind,
/// `source_identity_conflict`, and a full source registry) are found only at
/// start, or by [`check_state`] (`--check --state`).
pub fn check(config: &Config) -> Result<(), AgentError> {
    config.validate_global()?;
    let prepared = prepare(config);
    let mut first = None;
    for s in &config.sources {
        if let Some(f) = prepared.failures.get(&s.id) {
            tracing::error!(source = %s.id, code = f.code, "source_refused");
            first.get_or_insert(f.code);
        }
    }
    first.map_or(Ok(()), |code| Err(reject(code)))
}

/// What [`check_state`] found in the saved state.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StateCheck {
    /// The state database exists (without it there is nothing to compare: a first start).
    pub found: bool,
    /// Sources in the registry now, removed ones included.
    pub registered: usize,
    /// Configured sources the registry does not hold yet (start adds them).
    pub new: usize,
    /// Configured sources whose id the registry holds for a different file, root, boot or
    /// kind: start reports each one failing with `source_identity_conflict`.
    pub conflicts: Vec<String>,
    /// Start would refuse to run at all (`source_registry_full`): `registered + new` is
    /// more than [`crate::supervisor::MAX_REGISTERED_SOURCES`].
    pub registry_full: bool,
}

/// `--check --state`: [`check`], then the two refusals that need the saved state, looked up
/// in the state database opened read-only (`query_only`; nothing is created, migrated or
/// written, and a running agent is not disturbed: a reader of a WAL database takes no lock
/// a writer waits for). Run it as the agent's own user: the state directory is private to it.
///
/// Logs `source_refused` with `source_identity_conflict` for each conflicting source and
/// `source_registry_full` when start would refuse, then one `state_checked` line with the
/// counts. The error is the first refusal's code ([`check`]'s first, then a conflict, then a
/// full registry). A state directory without a state database passes (a first start).
pub fn check_state(config: &Config) -> Result<StateCheck, AgentError> {
    let checked = check(config);
    let found = inspect_state(config)?;
    for id in &found.conflicts {
        tracing::error!(source = %id, code = "source_identity_conflict", "source_refused");
    }
    if found.registry_full {
        tracing::error!(code = "source_registry_full", registered = found.registered, new = found.new, "source_refused");
    }
    tracing::info!(
        state = found.found,
        registered = found.registered,
        new = found.new,
        conflicts = found.conflicts.len(),
        registry_full = found.registry_full,
        "state_checked"
    );
    checked?;
    if !found.conflicts.is_empty() {
        return Err(reject("source_identity_conflict"));
    }
    if found.registry_full {
        return Err(reject("source_registry_full"));
    }
    Ok(found)
}

/// The registry comparison of [`check_state`], without logging.
pub fn inspect_state(config: &Config) -> Result<StateCheck, AgentError> {
    use spud_store::rusqlite::OptionalExtension;
    let path = config.state_dir.join(crate::state::STATE_DB_NAME);
    let mut out = StateCheck::default();
    if std::fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        // Counted as start would count it: every configured source is new.
        out.new = config.sources.len();
        out.registry_full = i64::try_from(out.new).unwrap_or(i64::MAX) > crate::supervisor::MAX_REGISTERED_SOURCES;
        return Ok(out);
    }
    let db = spud_store::open_ro(&spud_store::DbPath::new(&path)?, &spud_store::OpenOptions::read_only())?;
    out.found = true;
    let has: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='endpoint_sources')",
        [],
        |r| r.get(0),
    )?;
    let registered: i64 =
        if has { db.query_row("SELECT count(*) FROM endpoint_sources", [], |r| r.get(0))? } else { 0 };
    out.registered = usize::try_from(registered).unwrap_or(0);
    let mut seen = std::collections::BTreeSet::new();
    for s in &config.sources {
        if !seen.insert(s.id.as_str()) {
            continue;
        }
        let old: Option<String> = if has {
            db.query_row("SELECT binding FROM endpoint_sources WHERE id=?1", [&s.id], |r| r.get(0)).optional()?
        } else {
            None
        };
        let valid = config.validate_source(s).is_ok();
        match old {
            None => out.new += 1,
            Some(b) if crate::supervisor::identity_conflict(&b, &crate::supervisor::registry_binding(s, valid), valid) => {
                out.conflicts.push(s.id.clone());
            }
            Some(_) => {}
        }
    }
    out.registry_full = registered.saturating_add(i64::try_from(out.new).unwrap_or(i64::MAX))
        > crate::supervisor::MAX_REGISTERED_SOURCES;
    Ok(out)
}

/// Build the readers and FIM packs for the configured sources, refusing if any
/// source cannot start (the strict form, for callers that want all or nothing).
pub fn build(config: &Config) -> Result<(Readers, BTreeMap<String, FimPack>), AgentError> {
    let prepared = prepare(config);
    if let Some(s) = config.sources.iter().find(|s| prepared.failures.contains_key(&s.id))
        && let Some(f) = prepared.failures.get(&s.id)
    {
        return Err(reject(f.code));
    }
    Ok((prepared.readers, prepared.packs))
}

/// Start: prepare every source and open the supervisor with the ones that can
/// run; the others are reported as failing and, where it can help, retried.
pub fn open_supervisor(config: Config, now: i64) -> Result<crate::supervisor::Supervisor, AgentError> {
    let prepared = prepare(&config);
    Ok(crate::supervisor::Supervisor::open_prepared(config, now, prepared)?.with_rebuild(Box::new(build_one)))
}
