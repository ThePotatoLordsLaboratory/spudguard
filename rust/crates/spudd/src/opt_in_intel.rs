//! Offline threat briefs the owner turns on: `[intel]` of the site file, nothing unless set.
//!
//! ```toml
//! [intel]
//! threat_brief_manifest = "/srv/example/intel/threat-brief.manifest"   # reviewed, may be official
//! early_signal_manifest = "/srv/example/intel/early-signal.manifest"   # unverified signals only
//! ```
//!
//! The section's other two keys, `posture_pack` and `posture_snapshot`, are the offline posture
//! check's ([`crate::opt_in_posture`]): nothing in this module reads them.
//!
//! **Off is as before.** Without a path in the section nothing is read, the health record and the
//! settings file are what they were, and every lookup says no brief was consulted.
//!
//! **Context only.** [`OfflineIntel::correlate_case_advisories`] says which advisories of the
//! briefs are about the same thing as a case. It takes the case by shared reference and gives
//! back a value; it writes nothing, and no rule, verdict, closing or action reads it. Every hit
//! and the lookup itself carry [`spud_intel::context::Authority::None`]. A hit's summary is text
//! someone else wrote: it is for a person to read and never goes into a model's prompt.
//!
//! **The files.** Each path names a manifest ([`spud_intel::manifest`]); the bundle's body lies
//! beside it under the same name with the extension `data`. Both must be regular files of the
//! manager's own account with no access for anyone else (`0600`), not linked twice, in a directory
//! of that account that nobody else can enter (`0700`), and are opened without following a link.
//! Nothing is fetched.
//!
//! **A newer bundle** needs no restart. The files are read at start and looked at again by
//! [`OfflineIntel::maybe_reload`], which the health record also calls, so twice a minute in the
//! running manager; files that did not change are not opened. A bundle that is refused never costs
//! the one held: that one is kept until it expires, its hits `stale`, with low confidence, and the
//! code of the refusal is said. A bundle missing or refused at start is taken up when a good one
//! lies there. Each bundle is looked after by itself, so one in trouble does not hold up the other.
//!
//! **Which feed may say what.** The key decides, not the bundle. The manifest of
//! `threat_brief_manifest` must be feed [`OFFICIAL_FEED`] of schema `threat_brief_v1`, that of
//! `early_signal_manifest` feed [`EARLY_FEED`] of schema `early_signal_v1`, whose bundle is refused
//! whole when one record of it claims to be official. Naming the manifest in the owner-only site
//! file is the owner's admission of its source, licence and terms, which are taken from it; its
//! limits are held to [`MAX_AGE_SECS`] and the library's own. What was taken holds while a bundle
//! is held: a newer one under another source, licence or terms is refused until a restart.
//!
//! **Refused, stale, expired.** A bundle that fails a check (custody, digest, size, count, dates,
//! schema, content) is refused whole, its code kept, and the manager goes on without it. One past
//! its time still matches but every hit says `stale`, with low confidence; past twice its time it
//! matches nothing and the lookup says `expired_snapshot`. A feed that is configured and not held
//! is in the lookup's snapshots as `missing`: no hit is never "safe".
use crate::opt_in_posture::path_form;
use serde::Deserialize;
use spud_intel::engine::FeedState;
use spud_intel::manifest::{FeedAdmission, FeedManifest, FeedSchema, IntelConfig};
use spud_intel::reload::{FeedFiles, ReloadOutcome, ReloadableIntel};
use spud_intel::threat_brief::{AdvisoryContext, BriefSnapshot, PortClass};
use spud_intel::{AdvisoryLookup, AlertContext, IntelLookup, limits};
use spud_proto::{Map, Value};
use spud_store::fs::{ModeRule, check_private_dir, read_private_file_bounded};
use std::cell::RefCell;
use std::cmp::Ordering;
use std::path::{Component, Path, PathBuf};

/// The feed id the manifest of `threat_brief_manifest` must have.
pub const OFFICIAL_FEED: &str = "threat-brief";
/// The feed id the manifest of `early_signal_manifest` must have.
pub const EARLY_FEED: &str = "early-signal";
/// The most a bundle may say it stays current (a month).
pub const MAX_AGE_SECS: u64 = 31 * 86_400;
/// The longest path accepted, bytes.
pub const MAX_PATH_BYTES: usize = 1024;
/// The extension of a bundle's body, beside its manifest.
pub const BODY_EXTENSION: &str = "data";

/// Confidence a hit starts from, before the library lowers it for a weak match or an old bundle
/// (and to its own ceiling for an unverified one).
const BASE_CONFIDENCE: u8 = 80;
/// The most of a case's words looked through for a CVE id, bytes.
const MAX_WORDS: usize = 4096;

/// `[intel]` of the site file. Absent, or a path absent: not configured.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntelSection {
    /// The manifest of the reviewed threat brief, which may hold official records.
    #[serde(default)]
    pub threat_brief_manifest: Option<PathBuf>,
    /// The manifest of the early-signal bundle, which may hold unverified records only.
    #[serde(default)]
    pub early_signal_manifest: Option<PathBuf>,
    /// The owner's posture pack ([`crate::opt_in_posture`]).
    #[serde(default)]
    pub posture_pack: Option<PathBuf>,
    /// The observed host snapshot the pack is compared with ([`crate::opt_in_posture`]).
    #[serde(default)]
    pub posture_snapshot: Option<PathBuf>,
}

impl IntelSection {
    /// Either brief's path is set. The posture keys do not count: they make the manager read nothing.
    pub fn is_configured(&self) -> bool {
        self.threat_brief_manifest.is_some() || self.early_signal_manifest.is_some()
    }

    /// Either posture path is set.
    pub fn posture_configured(&self) -> bool {
        self.posture_pack.is_some() || self.posture_snapshot.is_some()
    }

    /// The form of the paths; the files themselves are checked when they are read. An error names
    /// the key, never the path.
    pub fn validate(&self) -> Result<(), String> {
        let mut bodies = Vec::new();
        for (feed, path) in self.paths() {
            let key = feed.key();
            let why = |reason: &str| Err(format!("intel.{key}: {reason}"));
            if !path.is_absolute() || path.as_os_str().len() > MAX_PATH_BYTES {
                return why("absolute_path_required");
            }
            if path.components().any(|c| !matches!(c, Component::RootDir | Component::Normal(_))) {
                return why("parent_directory_refused");
            }
            if path.file_name().is_none() || path.extension().is_some_and(|e| e == BODY_EXTENSION) {
                return why("manifest_name");
            }
            let body = path.with_extension(BODY_EXTENSION);
            if bodies.contains(&body) {
                return why("same_bundle");
            }
            bodies.push(body);
        }
        for (key, path) in [("posture_pack", &self.posture_pack), ("posture_snapshot", &self.posture_snapshot)] {
            if let Some(path) = path {
                path_form(path).map_err(|reason| format!("intel.{key}: {reason}"))?;
            }
        }
        if self.posture_pack.is_some() && self.posture_pack == self.posture_snapshot {
            return Err("intel.posture_snapshot: same_file".to_owned());
        }
        Ok(())
    }

    fn paths(&self) -> impl Iterator<Item = (Feed, &Path)> {
        [(Feed::Official, &self.threat_brief_manifest), (Feed::Early, &self.early_signal_manifest)]
            .into_iter()
            .filter_map(|(feed, path)| Some((feed, path.as_deref()?)))
    }
}

/// Which of the two bundles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Feed {
    Official,
    Early,
}

impl Feed {
    fn key(self) -> &'static str {
        match self {
            Feed::Official => "threat_brief_manifest",
            Feed::Early => "early_signal_manifest",
        }
    }
    fn id(self) -> &'static str {
        match self {
            Feed::Official => OFFICIAL_FEED,
            Feed::Early => EARLY_FEED,
        }
    }
    fn schema(self) -> FeedSchema {
        match self {
            Feed::Official => FeedSchema::ThreatBriefV1,
            Feed::Early => FeedSchema::EarlySignalV1,
        }
    }

    /// The owner's admission of this feed: its id, schema and limits are fixed here, its source,
    /// licence and terms are those of the manifest the owner named.
    fn admission(self, manifest: FeedManifest) -> FeedAdmission {
        FeedAdmission {
            feed_id: self.id().to_owned(),
            source: manifest.source,
            licence: manifest.licence,
            terms_revision: manifest.terms_revision,
            data_schema: self.schema(),
            max_age_secs: MAX_AGE_SECS,
            max_bytes: len64(limits::MAX_BRIEF_BYTES),
            max_records: len64(limits::MAX_BRIEF_RECORDS),
            base_confidence: BASE_CONFIDENCE,
            review_receipt: "site-file".to_owned(),
        }
    }
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The private file `path`, in a private directory.
pub(crate) fn read(path: &Path, max: usize) -> Result<Vec<u8>, &'static str> {
    let parent = path.parent().ok_or("invalid_path")?;
    check_private_dir(parent).map_err(|e| e.code())?;
    read_private_file_bounded(path, len64(max), ModeRule::OwnerOnly).map_err(|e| e.code())
}

/// One bundle of the section.
#[derive(Debug)]
struct Brief {
    feed: Feed,
    path: PathBuf,
    /// Its engine. `None` until its manifest could be read, whose source, licence and terms the
    /// engine is built for.
    intel: Option<ReloadableIntel>,
    /// The code the files were last refused with.
    refused: Option<&'static str>,
}

impl Brief {
    /// Look at the files again.
    fn reload(&mut self, now: i64) {
        self.refused = self.take_up(now).err();
    }

    fn take_up(&mut self, now: i64) -> Result<(), &'static str> {
        // While nothing is held the manifest that lies there now is the one the owner named.
        if !self.holds() {
            self.intel = None;
        }
        let intel = match &mut self.intel {
            Some(intel) => intel,
            none => none.insert(engine(self.feed, &self.path)?),
        };
        match intel.maybe_reload(now).feed(self.feed.id()).map(|f| f.outcome) {
            Some(ReloadOutcome::Failed { code }) => Err(code),
            _ => Ok(()),
        }
    }

    fn holds(&self) -> bool {
        self.intel.as_ref().is_some_and(|i| i.engine().current(self.feed.id()).is_some())
    }

    fn lookup(&self, alert: &AlertContext, now: i64) -> AdvisoryLookup {
        if let Some(intel) = &self.intel {
            return intel.advisories(alert, now);
        }
        let missing = BriefSnapshot {
            feed_id: self.feed.id().to_owned(),
            state: FeedState::Missing,
            last_known_good: false,
            retrieved_at: None,
            expires_at: None,
        };
        AdvisoryLookup { snapshots: vec![missing], ..AdvisoryLookup::default() }
    }

    fn health(&self, now: i64) -> serde_json::Value {
        let held = self.intel.as_ref().and_then(|i| i.engine().status(now).into_iter().next());
        let state = held.as_ref().map_or(FeedState::Missing, |s| s.state);
        serde_json::json!({
            "state": serde_json::to_value(state).unwrap_or_default(),
            "records": held.as_ref().and_then(|s| s.records),
            "retrieved_at": held.as_ref().and_then(|s| s.retrieved_at),
        })
    }
}

/// The engine of `feed`, for the manifest at `path` as it is now. It holds nothing yet.
fn engine(feed: Feed, path: &Path) -> Result<ReloadableIntel, &'static str> {
    let manifest = FeedManifest::parse(&read(path, limits::MAX_MANIFEST_BYTES)?).map_err(|e| e.code())?;
    let config = IntelConfig { enabled: true, feeds: vec![feed.admission(manifest)] };
    ReloadableIntel::new(&config, vec![FeedFiles::beside(feed.id(), path)]).map_err(|e| e.code())
}

/// The bundles `[intel]` names, held in memory.
#[derive(Debug)]
pub struct OfflineIntel {
    /// In a cell because the health record, which only borrows the manager, looks at the files.
    briefs: RefCell<Vec<Brief>>,
    /// The form of the section's paths is wrong: nothing is ever read.
    invalid: bool,
}

impl OfflineIntel {
    /// Read the bundles the section names. `None`, and nothing read, when it names none. A bundle
    /// that cannot be used never fails the manager: it is refused and said so
    /// ([`OfflineIntel::refused`]). `now` is seconds since the epoch.
    pub fn open(section: &IntelSection, now: i64) -> Option<Box<Self>> {
        if !section.is_configured() {
            return None;
        }
        // Checked again here: a section need not come from the site file.
        let invalid = section.validate().is_err();
        let refused = invalid.then_some("intel_section_invalid");
        let briefs = section
            .paths()
            .map(|(feed, path)| Brief { feed, path: path.to_owned(), intel: None, refused })
            .collect();
        let intel = Box::new(Self { briefs: RefCell::new(briefs), invalid });
        intel.maybe_reload(now);
        Some(intel)
    }

    /// Look at the bundles' files again and take up what is new and good. Never fails: what is
    /// wrong with a bundle is in [`OfflineIntel::refused`] until the next look, and the one held
    /// before is kept. `now` is seconds since the epoch.
    pub fn maybe_reload(&self, now: i64) {
        if self.invalid {
            return;
        }
        for brief in self.briefs.borrow_mut().iter_mut() {
            brief.reload(now);
        }
    }

    /// Why a configured bundle was refused at the last look: `(key of [intel], fixed code)`. One
    /// taken up before may still be held.
    pub fn refused(&self) -> Vec<(&'static str, &'static str)> {
        self.briefs.borrow().iter().filter_map(|b| Some((b.feed.key(), b.refused?))).collect()
    }

    /// The advisories about the same thing as the case `event`, as far as the case itself says
    /// what it is about: the first CVE id in its words, and the class of the port it names. Both
    /// may be a stranger's choice, so a hit is a reason to read and nothing more.
    pub fn correlate_case_advisories(&self, event: &Map, now: i64) -> AdvisoryLookup {
        self.correlate(&case_context(event), now)
    }

    /// The advisories about `alert`, at most [`limits::MAX_ADVISORY_HITS`]: what one engine
    /// holding both bundles would say.
    pub fn correlate(&self, alert: &AlertContext, now: i64) -> AdvisoryLookup {
        let mut all = AdvisoryLookup::default();
        for brief in self.briefs.borrow().iter() {
            let one = brief.lookup(alert, now);
            all.hits.extend(one.hits);
            all.omitted = all.omitted.saturating_add(one.omitted);
            all.snapshots.extend(one.snapshots);
            all.stale_snapshot |= one.stale_snapshot;
            all.expired_snapshot |= one.expired_snapshot;
        }
        all.hits.sort_by(usefulness);
        all.omitted = all.omitted.saturating_add(len64(all.hits.len().saturating_sub(limits::MAX_ADVISORY_HITS)));
        all.hits.truncate(limits::MAX_ADVISORY_HITS);
        all.snapshots.sort_by(|a, b| a.feed_id.cmp(&b.feed_id));
        all
    }

    /// For the health record: fixed words, numbers and codes; no path and no text of a bundle.
    /// Looks at the files first ([`OfflineIntel::maybe_reload`]).
    pub(crate) fn health(&self, now: i64) -> serde_json::Value {
        self.maybe_reload(now);
        let feeds: serde_json::Map<String, serde_json::Value> =
            self.briefs.borrow().iter().map(|b| (b.feed.id().to_owned(), b.health(now))).collect();
        let refused: serde_json::Map<String, serde_json::Value> =
            self.refused().into_iter().map(|(key, code)| (key.to_owned(), code.into())).collect();
        serde_json::json!({"feeds": feeds, "refused": refused, "authority": "none"})
    }
}

/// The library's own order of hits: official before unverified first of all, so that a flood of
/// chatter in one bundle cannot push the other's official record past the cap.
fn usefulness(a: &AdvisoryContext, b: &AdvisoryContext) -> Ordering {
    let rank = |h: &AdvisoryContext| (h.unverified, h.basis.first().copied(), h.stale, h.class);
    rank(a)
        .cmp(&rank(b))
        .then_with(|| b.severity.cmp(&a.severity))
        .then_with(|| a.feed.feed_id.cmp(&b.feed.feed_id))
        .then_with(|| a.record_id.cmp(&b.record_id))
}

/// What a case is about, as a brief can be asked about it.
fn case_context(event: &Map) -> AlertContext {
    let words = event.get("signature").and_then(Value::as_str).filter(|s| s.len() <= MAX_WORDS).unwrap_or_default();
    let alert = words
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .find_map(|word| AlertContext::default().with_cve_id(word).ok())
        .unwrap_or_default();
    let port = event.get("dst_port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok());
    match port.and_then(PortClass::from_port) {
        Some(class) => alert.with_port_class(class),
        None => alert,
    }
}
