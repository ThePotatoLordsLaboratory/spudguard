//! Taking up newer feed files without rebuilding the engine.
//!
//! [`ReloadableIntel`] holds an [`IntelEngine`] and, per feed, the manifest and body file it is
//! loaded from. Nothing happens on its own: the owner of the value calls
//! [`ReloadableIntel::maybe_reload`] when it suits them and passes the time.
//!
//! For each feed one check does this:
//!
//! 1. Both files must be regular, owner-only, singly linked and not links, each in a private
//!    directory. This is checked every time, also when nothing changed.
//! 2. If the last check was good and neither file changed since, the feed is
//!    [`ReloadOutcome::Unchanged`] and no file is opened.
//! 3. Otherwise both files are read (bounded) and given to the engine, which verifies them
//!    completely before it replaces anything.
//!
//! **A bad pair never costs the good one.** Whatever is wrong (missing, linked, readable by
//! others, wrong digest, an official claim in an early-signal bundle), the outcome is
//! [`ReloadOutcome::Failed`] with a fixed code and the last good snapshot stays. It is kept, not
//! refreshed: its hits are marked stale from then on, and it expires when it would have anyway.
//! A failed feed is read again on every check until it is good.
//!
//! **First load and later loads differ in one way.** A pair that is out of date is held, and said
//! to be stale or expired, when the engine has nothing yet (as after a restart); it is refused
//! as a replacement for a snapshot already held. A replacement's `published_at` must be newer.

use crate::bundle_writer::{DATA_EXTENSION, plain_absolute};
use crate::context::{Authority, Exception, IntelLookup, KevContext, MatchContext, Observation};
use crate::engine::{FeedState, IntelEngine, OfferOutcome};
use crate::error::{IntelError, Result, codes};
use crate::limits::MAX_MANIFEST_BYTES;
use crate::manifest::IntelConfig;
use crate::store::{FeedFile, FileStamp};
use crate::threat_brief::{AdvisoryLookup, AlertContext};
use serde::Serialize;
use sha2::{Digest, Sha256};
use spud_store::StoreError;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Where one feed's files are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedFiles {
    /// Feed identifier, as the engine's configuration names it.
    pub feed_id: String,
    /// Manifest file.
    pub manifest_path: PathBuf,
    /// Body file.
    pub data_path: PathBuf,
}

impl FeedFiles {
    /// A feed whose body lies beside its manifest, under the same name with the extension `data`.
    pub fn beside(feed_id: &str, manifest_path: &Path) -> Self {
        FeedFiles {
            feed_id: feed_id.to_owned(),
            manifest_path: manifest_path.to_owned(),
            data_path: manifest_path.with_extension(DATA_EXTENSION),
        }
    }
}

/// What one check did for one feed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadOutcome {
    /// The feed's first snapshot.
    Loaded {
        /// Generation number.
        generation: u64,
        /// Records in it.
        records: u64,
    },
    /// A newer snapshot replaced the held one.
    Reloaded {
        /// Generation number.
        generation: u64,
        /// Records in it.
        records: u64,
    },
    /// The files hold the snapshot the engine already has.
    Unchanged,
    /// The files were refused. A snapshot held before is still held.
    Failed {
        /// Why: a fixed, log-safe code.
        code: &'static str,
    },
}

/// One feed after a check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FeedReload {
    /// Feed identifier.
    pub feed_id: String,
    /// What the check did.
    pub outcome: ReloadOutcome,
    /// `false` when the files were not even opened.
    pub files_read: bool,
    /// Generation the engine holds now.
    pub held_generation: Option<u64>,
    /// State of that generation at the time of the check. `expired` matches nothing.
    pub state: FeedState,
}

/// Every feed after a check, in the order the files were given.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReloadReport {
    /// One entry per feed.
    pub feeds: Vec<FeedReload>,
    /// Always [`Authority::None`].
    pub authority: Authority,
}

impl ReloadReport {
    /// The entry of one feed.
    pub fn feed(&self, feed_id: &str) -> Option<&FeedReload> {
        self.feeds.iter().find(|f| f.feed_id == feed_id)
    }
}

/// sha256 of the files the held snapshot came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LoadedDigests {
    /// sha256 of the manifest file.
    pub manifest_sha256: String,
    /// sha256 of the body file.
    pub data_sha256: String,
}

type PairStamp = (FileStamp, FileStamp);

#[derive(Debug)]
struct Source {
    files: FeedFiles,
    max_data_bytes: u64,
    loaded: Option<(PairStamp, LoadedDigests)>,
    last: Option<FeedReload>,
}

impl Source {
    /// Pin both directories and check both files before opening either file.
    fn inspect(&self) -> Result<(FeedFile<'_>, FeedFile<'_>)> {
        Ok((
            FeedFile::inspect(&self.files.manifest_path, MAX_MANIFEST_BYTES as u64)?,
            FeedFile::inspect(&self.files.data_path, self.max_data_bytes)?,
        ))
    }

    fn is_current(&self, stamp: &PairStamp) -> bool {
        let last_failed = matches!(&self.last, Some(FeedReload { outcome: ReloadOutcome::Failed { .. }, .. }));
        !last_failed && self.loaded.as_ref().is_some_and(|(loaded, _)| loaded == stamp)
    }

    /// One check. `read` is set once a file is about to be opened.
    fn check(&mut self, engine: &mut IntelEngine, now: i64, force: bool, read: &mut bool) -> Result<ReloadOutcome> {
        if !engine.is_enabled() {
            return Err(IntelError::rejected(codes::DISABLED));
        }
        let (manifest_file, data_file) = self.inspect()?;
        let stamp = (manifest_file.stamp, data_file.stamp);
        if !force && self.is_current(&stamp) {
            return Ok(ReloadOutcome::Unchanged);
        }
        *read = true;
        let manifest = manifest_file.read()?;
        let data = data_file.read()?;
        // Replaced while being read: the stamp would vouch for bytes nobody looked at.
        let (after_manifest, after_data) = self.inspect()?;
        if (after_manifest.stamp, after_data.stamp) != stamp {
            return Err(StoreError::PathChanged.into());
        }
        let feed_id = self.files.feed_id.as_str();
        let first = engine.current(feed_id).is_none();
        let installed = if first {
            engine.restore(feed_id, 1, &manifest, &data, now)?;
            true
        } else {
            matches!(engine.offer(feed_id, &manifest, &data, now)?, OfferOutcome::Installed { .. })
        };
        let held = engine.current(feed_id).ok_or(IntelError::rejected(codes::NO_SNAPSHOT))?;
        let digests = LoadedDigests {
            manifest_sha256: hex::encode(Sha256::digest(&manifest)),
            data_sha256: held.manifest.sha256.clone(),
        };
        let (generation, records) = (held.number, held.manifest.records);
        self.loaded = Some((stamp, digests));
        Ok(match (installed, first) {
            (false, _) => ReloadOutcome::Unchanged,
            (true, true) => ReloadOutcome::Loaded { generation, records },
            (true, false) => ReloadOutcome::Reloaded { generation, records },
        })
    }
}

/// An [`IntelEngine`] that can be told to look at its files again.
#[derive(Debug)]
pub struct ReloadableIntel {
    engine: IntelEngine,
    sources: Vec<Source>,
}

impl ReloadableIntel {
    /// Build an engine for `config` and remember where its feeds' files are. No file is touched
    /// until the first [`ReloadableIntel::maybe_reload`]. Paths must be absolute, without `..`,
    /// and all different; every feed named must be in `config`, once.
    pub fn new(config: &IntelConfig, files: Vec<FeedFiles>) -> Result<Self> {
        let engine = IntelEngine::new(config)?;
        let mut paths = BTreeSet::new();
        let mut sources: Vec<Source> = Vec::new();
        for f in files {
            let admission = config
                .feeds
                .iter()
                .find(|a| a.feed_id == f.feed_id)
                .ok_or(IntelError::rejected(codes::UNKNOWN_FEED))?;
            if sources.iter().any(|s| s.files.feed_id == f.feed_id) {
                return Err(IntelError::rejected(codes::DUPLICATE_FEED));
            }
            let files = FeedFiles {
                manifest_path: plain_absolute(&f.manifest_path)?,
                data_path: plain_absolute(&f.data_path)?,
                feed_id: f.feed_id,
            };
            for path in [&files.manifest_path, &files.data_path] {
                if !paths.insert(path.clone()) {
                    return Err(IntelError::rejected(codes::BAD_BUNDLE_PATH));
                }
            }
            sources.push(Source { files, max_data_bytes: admission.body_limit(), loaded: None, last: None });
        }
        Ok(ReloadableIntel { engine, sources })
    }

    /// Check every feed's files and take up what is new and good. `now` is unix seconds. Never
    /// fails as a whole: one feed's trouble is in its entry of the report.
    pub fn maybe_reload(&mut self, now: i64) -> ReloadReport {
        self.run(now, false)
    }

    /// As [`ReloadableIntel::maybe_reload`], but read and verify the files even if they look
    /// unchanged.
    pub fn force_reload(&mut self, now: i64) -> ReloadReport {
        self.run(now, true)
    }

    fn run(&mut self, now: i64, force: bool) -> ReloadReport {
        let mut feeds = Vec::with_capacity(self.sources.len());
        for source in &mut self.sources {
            let mut files_read = false;
            let outcome = source.check(&mut self.engine, now, force, &mut files_read).unwrap_or_else(|e| {
                // Also for a file the engine never saw: what it holds is no longer the newest word.
                self.engine.mark_fallback(&source.files.feed_id);
                ReloadOutcome::Failed { code: e.code() }
            });
            let feed_id = source.files.feed_id.clone();
            let status = self.engine.status(now).into_iter().find(|s| s.feed_id == feed_id);
            let entry = FeedReload {
                feed_id,
                outcome,
                files_read,
                held_generation: status.as_ref().and_then(|s| s.generation),
                state: status.map_or(FeedState::Missing, |s| s.state),
            };
            source.last = Some(entry.clone());
            feeds.push(entry);
        }
        ReloadReport { feeds, authority: Authority::None }
    }

    /// The engine, to look things up in.
    pub fn engine(&self) -> &IntelEngine {
        &self.engine
    }

    /// Replace the scoped false-positive exceptions ([`IntelEngine::set_exceptions`]).
    pub fn set_exceptions(&mut self, exceptions: Vec<Exception>) -> Result<()> {
        self.engine.set_exceptions(exceptions)
    }

    /// The last check's result for a feed; `None` before the first check.
    pub fn last_reload(&self, feed_id: &str) -> Option<&FeedReload> {
        self.source(feed_id)?.last.as_ref()
    }

    /// Digests of the files the held snapshot came from; `None` while nothing is held.
    pub fn loaded_digests(&self, feed_id: &str) -> Option<&LoadedDigests> {
        self.source(feed_id)?.loaded.as_ref().map(|(_, digests)| digests)
    }

    fn source(&self, feed_id: &str) -> Option<&Source> {
        self.sources.iter().find(|s| s.files.feed_id == feed_id)
    }
}

impl IntelLookup for ReloadableIntel {
    fn match_ip(&self, obs: &Observation, now: i64) -> Vec<MatchContext> {
        self.engine.match_ip(obs, now)
    }

    fn kev(&self, cve: &str, now: i64) -> Vec<KevContext> {
        self.engine.kev(cve, now)
    }

    fn advisories(&self, alert: &AlertContext, now: i64) -> AdvisoryLookup {
        self.engine.advisories(alert, now)
    }
}
