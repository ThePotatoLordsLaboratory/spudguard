//! The intelligence engine: admitted feeds, last-known-good generations, freshness,
//! and typed lookups. **Off by default.** Nothing here fetches, listens or schedules:
//! a caller hands in bytes it already read from a local file.
//!
//! A candidate snapshot is verified completely (admission, size, digest, time, parse,
//! record count, state budget) before it replaces anything. Any failure keeps the
//! current generation, is recorded as that feed's last rejection, and is reported by
//! [`IntelEngine::status`]. A snapshot that merely ages past its maximum age is kept
//! and *reported stale*; matches from it carry reduced confidence and the stale flag.
//! Past `EXPIRY_FACTOR` times the maximum age it is expired and never matches.

use crate::advisory::AdvisorySet;
use crate::context::*;
use crate::distro::same_release;
use crate::error::{IntelError, Result, codes};
use crate::iplist::IpIndex;
use crate::kev::{KevCatalog, normalize_cve};
use crate::limits::*;
use crate::manifest::{FeedAdmission, FeedManifest, FeedSchema, IntelConfig};
use crate::matcher::UnknownReason;
use crate::threat_brief::{
    AdvisoryLookup, AlertContext, BriefSnapshot, BriefSource, BriefTrust, LiveBrief, ThreatBrief, correlate,
};
use crate::version::Ecosystem;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

/// A parsed snapshot body.
#[derive(Clone, Debug)]
pub enum ParsedFeed {
    /// IP/CIDR list.
    IpList(IpIndex),
    /// KEV-style catalogue.
    Kev(KevCatalog),
    /// Vendor advisories.
    Advisories(AdvisorySet),
    /// Threat-brief bundle.
    ThreatBrief(ThreatBrief),
}

impl ParsedFeed {
    fn approx_bytes(&self) -> usize {
        match self {
            ParsedFeed::IpList(i) => i.approx_bytes(),
            ParsedFeed::Kev(k) => k.approx_bytes(),
            ParsedFeed::Advisories(a) => a.approx_bytes(),
            ParsedFeed::ThreatBrief(b) => b.approx_bytes(),
        }
    }

    fn records(&self) -> u64 {
        match self {
            ParsedFeed::IpList(i) => i.records,
            ParsedFeed::Kev(k) => k.records,
            ParsedFeed::Advisories(a) => a.records,
            ParsedFeed::ThreatBrief(b) => b.records,
        }
    }
}

/// One verified, installed snapshot.
#[derive(Clone, Debug)]
pub struct Generation {
    /// Local generation number (monotone per feed).
    pub number: u64,
    /// The verified manifest.
    pub manifest: FeedManifest,
    /// sha256 of the manifest bytes as received.
    pub manifest_sha256: String,
    /// When it was installed (unix seconds).
    pub installed_at: i64,
    /// Parsed body.
    pub feed: ParsedFeed,
    /// Approximate resident size of the parsed body.
    pub state_bytes: usize,
    /// Received manifest and body bytes, for the retained snapshot-file budget.
    pub snapshot_bytes: u64,
}

impl Generation {
    fn feed_ref(&self) -> FeedRef {
        FeedRef {
            feed_id: self.manifest.feed_id.clone(),
            source: self.manifest.source.clone(),
            version: self.manifest.version.clone(),
            sha256: self.manifest.sha256.clone(),
            published_at: self.manifest.published_at,
            generation: self.number,
        }
    }

    fn freshness(&self, now: i64) -> Option<Freshness> {
        let by_manifest = classify(self.manifest.published_at, self.manifest.max_age_secs, now)?;
        match &self.feed {
            // A brief also states its own expiry; the worse of the two holds.
            ParsedFeed::ThreatBrief(b) => Some(by_manifest.max(b.freshness(now)?)),
            _ => Some(by_manifest),
        }
    }
}

/// Freshness of a snapshot published at `published_at`; `None` once expired.
pub fn classify(published_at: i64, max_age_secs: u64, now: i64) -> Option<Freshness> {
    let max_age = i64::try_from(max_age_secs).unwrap_or(i64::MAX);
    let age = now.saturating_sub(published_at).max(0);
    if age <= max_age {
        Some(Freshness::Fresh)
    } else if age <= max_age.saturating_mul(EXPIRY_FACTOR) {
        Some(Freshness::Stale)
    } else {
        None
    }
}

/// Coarse state of a feed for reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedState {
    /// Nothing has ever been accepted.
    Missing,
    /// Last good snapshot is within its maximum age.
    Fresh,
    /// Last good snapshot is older than its maximum age: kept, matches downgraded.
    Stale,
    /// Last good snapshot is past the expiry window: kept for provenance, never matches.
    Expired,
}

/// The most recent refused candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RejectionReport {
    /// Stable rejection code.
    pub code: String,
    /// When it was refused.
    pub at: i64,
}

/// Reported state of one feed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FeedStatus {
    /// Feed identifier.
    pub feed_id: String,
    /// Coarse state.
    pub state: FeedState,
    /// Current generation number.
    pub generation: Option<u64>,
    /// Current snapshot publication time: the list's own claim.
    pub published_at: Option<i64>,
    /// When the current snapshot was retrieved, as its manifest's provenance records it (written
    /// by the owner or the approved fetcher, not by the list's publisher).
    pub retrieved_at: Option<i64>,
    /// When this engine installed it (this process's clock; a restart re-installs it).
    pub installed_at: Option<i64>,
    /// Current snapshot body hash.
    pub sha256: Option<String>,
    /// Current snapshot record count.
    pub records: Option<u64>,
    /// A previous verified generation is retained for rollback.
    pub has_previous: bool,
    /// Most recent refused candidate.
    pub last_rejection: Option<RejectionReport>,
    /// Candidates refused since start.
    pub rejections_total: u64,
}

/// Result of offering a candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferOutcome {
    /// Installed as a new generation.
    Installed {
        /// New generation number.
        generation: u64,
        /// Records in the new snapshot.
        records: u64,
    },
    /// Identical to the current snapshot; nothing changed.
    Unchanged,
}

/// A fully verified candidate that has not yet been installed.
#[derive(Debug)]
pub struct Prepared {
    // Shared with the verifying engine only until a generation or reservation changes.
    revision: Arc<()>,
    feed_id: String,
    generation: Generation,
}

impl Prepared {
    /// Feed the candidate belongs to.
    pub fn feed_id(&self) -> &str {
        &self.feed_id
    }
    /// Generation number it will take.
    pub fn number(&self) -> u64 {
        self.generation.number
    }
    /// Records in the candidate.
    pub fn records(&self) -> u64 {
        self.generation.feed.records()
    }
}

/// Outcome of [`IntelEngine::prepare`].
#[derive(Debug)]
pub enum PrepareOutcome {
    /// Verified; call [`IntelEngine::commit`] to install it.
    Ready(Box<Prepared>),
    /// Same body as the current generation.
    Unchanged,
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    Offer,
    Restore { number: u64 },
}

#[derive(Debug)]
struct Slot {
    admission: FeedAdmission,
    current: Option<Generation>,
    previous: Option<Generation>,
    next_generation: u64,
    // A damaged pointer to MAX-1 cannot advance next_generation without blocking every
    // earlier unused number. Reserve that one filename separately.
    reserved_last: bool,
    last_rejection: Option<RejectionReport>,
    rejections: u64,
    /// A newer candidate was refused or rolled back: `current` is a last-known-good fallback.
    fallback: bool,
}

/// The engine.
#[derive(Debug)]
pub struct IntelEngine {
    // State and disk budgets cover all feeds, not just the one being prepared.
    revision: Arc<()>,
    enabled: bool,
    slots: BTreeMap<String, Slot>,
    exceptions: Vec<Exception>,
}

fn state_bytes_of(slot: &Slot) -> usize {
    slot.current.iter().chain(slot.previous.iter()).map(|g| g.state_bytes).sum()
}

impl IntelEngine {
    /// Build an engine from validated config. A disabled config yields an engine that
    /// refuses every offer and matches nothing.
    pub fn new(config: &IntelConfig) -> Result<Self> {
        config.validate()?;
        let slots = config
            .feeds
            .iter()
            .map(|a| {
                let slot = Slot {
                    admission: a.clone(),
                    current: None,
                    previous: None,
                    next_generation: 1,
                    reserved_last: false,
                    last_rejection: None,
                    rejections: 0,
                    fallback: false,
                };
                (a.feed_id.clone(), slot)
            })
            .collect();
        Ok(IntelEngine { revision: Arc::new(()), enabled: config.enabled, slots, exceptions: Vec::new() })
    }

    /// Whether intelligence is switched on.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Replace the scoped false-positive exceptions (at most [`MAX_EXCEPTIONS`]).
    pub fn set_exceptions(&mut self, exceptions: Vec<Exception>) -> Result<()> {
        if exceptions.len() > MAX_EXCEPTIONS {
            return Err(IntelError::rejected(codes::TOO_MANY_EXCEPTIONS));
        }
        self.exceptions = exceptions;
        Ok(())
    }

    /// Verify and install a candidate. On any failure the current generation is kept
    /// and the refusal is recorded for [`IntelEngine::status`].
    pub fn offer(&mut self, feed_id: &str, manifest_bytes: &[u8], data: &[u8], now: i64) -> Result<OfferOutcome> {
        match self.prepare(feed_id, manifest_bytes, data, now)? {
            PrepareOutcome::Unchanged => Ok(OfferOutcome::Unchanged),
            PrepareOutcome::Ready(p) => {
                let (generation, records) = (p.generation.number, p.generation.feed.records());
                self.commit(*p, now);
                Ok(OfferOutcome::Installed { generation, records })
            }
        }
    }

    /// Verify a candidate without installing it (the caller persists it, then commits).
    pub fn prepare(&mut self, feed_id: &str, manifest_bytes: &[u8], data: &[u8], now: i64) -> Result<PrepareOutcome> {
        self.verify_and_record(feed_id, manifest_bytes, data, now, Mode::Offer)
    }

    /// Re-admit a persisted generation after a restart. Same checks as an offer except
    /// that staleness is not a reason to drop it: an old last-known-good is *kept and
    /// reported stale*, never discarded and never silently trusted.
    pub fn restore(&mut self, feed_id: &str, number: u64, manifest_bytes: &[u8], data: &[u8], now: i64) -> Result<()> {
        match self.verify_and_record(feed_id, manifest_bytes, data, now, Mode::Restore { number })? {
            PrepareOutcome::Ready(p) => {
                self.commit(*p, now);
                Ok(())
            }
            PrepareOutcome::Unchanged => Ok(()),
        }
    }

    /// Install a prepared candidate. The previous current generation becomes the rollback target.
    /// A preparation from another engine or an earlier generation is refused and counted without
    /// disturbing the snapshot now in force. Prepare again after a change to any feed.
    pub fn commit(&mut self, prepared: Prepared, now: i64) {
        if let Some(slot) = self.slots.get_mut(&prepared.feed_id) {
            if !Arc::ptr_eq(&self.revision, &prepared.revision) {
                slot.rejections = slot.rejections.saturating_add(1);
                slot.last_rejection = Some(RejectionReport { code: codes::STALE_PREPARATION.to_owned(), at: now });
                return;
            }
            self.revision = Arc::new(());
            let mut generation = prepared.generation;
            generation.installed_at = now;
            slot.next_generation = slot.next_generation.max(generation.number.saturating_add(1));
            slot.previous = slot.current.take();
            slot.current = Some(generation);
            slot.fallback = false;
        }
    }

    /// Roll back to the previous verified generation. The replaced generation is dropped
    /// from matching; its provenance stays in whatever receipts already recorded it.
    pub fn select_previous(&mut self, feed_id: &str) -> Result<u64> {
        let slot = self.slots.get_mut(feed_id).ok_or(IntelError::rejected(codes::UNKNOWN_FEED))?;
        let prev = slot.previous.take().ok_or(IntelError::rejected(codes::NOTHING_TO_SELECT))?;
        let number = prev.number;
        self.revision = Arc::new(());
        slot.current = Some(prev);
        slot.fallback = true;
        Ok(number)
    }

    /// Record that the held generation is a last-known-good fallback (a newer one was unusable).
    pub(crate) fn mark_fallback(&mut self, feed_id: &str) {
        if let Some(slot) = self.slots.get_mut(feed_id) {
            slot.fallback = true;
        }
    }

    /// Keep the next snapshot's number above one already used on disk, loaded or not.
    pub(crate) fn reserve_generation(&mut self, feed_id: &str, used: u64) {
        let Some(slot) = self.slots.get_mut(feed_id) else { return };
        if used == u64::MAX - 1 && !slot.reserved_last {
            self.revision = Arc::new(());
            slot.reserved_last = true;
        } else if let Some(next) = used.checked_add(1).filter(|n| *n < u64::MAX)
            && next > slot.next_generation
        {
            self.revision = Arc::new(());
            slot.next_generation = next;
        }
    }

    fn verify_and_record(
        &mut self,
        feed_id: &str,
        manifest_bytes: &[u8],
        data: &[u8],
        now: i64,
        mode: Mode,
    ) -> Result<PrepareOutcome> {
        if !self.enabled {
            return Err(IntelError::rejected(codes::DISABLED));
        }
        let result = self.verify(feed_id, manifest_bytes, data, now, mode);
        // The same body offered again is the newest known one after all.
        if let (Ok(PrepareOutcome::Unchanged), Some(slot)) = (&result, self.slots.get_mut(feed_id)) {
            slot.fallback = false;
        }
        if let Err(e) = &result
            && let Some(slot) = self.slots.get_mut(feed_id)
        {
            slot.rejections = slot.rejections.saturating_add(1);
            slot.last_rejection = Some(RejectionReport { code: e.code().to_owned(), at: now });
            slot.fallback = true;
        }
        result
    }

    fn verify(&self, feed_id: &str, manifest_bytes: &[u8], data: &[u8], now: i64, mode: Mode) -> Result<PrepareOutcome> {
        let slot = self.slots.get(feed_id).ok_or(IntelError::rejected(codes::UNKNOWN_FEED))?;
        let bad = |c: &'static str| Err(IntelError::rejected(c));
        let manifest = FeedManifest::parse(manifest_bytes)?;
        slot.admission.check(&manifest)?;
        // Size is checked before the body is hashed or parsed.
        if data.len() as u64 > manifest.max_bytes {
            return bad(codes::BODY_TOO_LARGE);
        }
        if data.len() as u64 != manifest.bytes {
            return bad(codes::SIZE_MISMATCH);
        }
        if hex::encode(Sha256::digest(data)) != manifest.sha256 {
            return bad(codes::DIGEST_MISMATCH);
        }
        if manifest.published_at > now.saturating_add(MAX_FUTURE_SKEW_SECS)
            || manifest.provenance.retrieved_at > now.saturating_add(MAX_FUTURE_SKEW_SECS)
        {
            return bad(codes::TIMESTAMP_FUTURE);
        }
        if let Mode::Restore { number } = mode
            && (number == 0 || number == u64::MAX)
        {
            return bad(codes::STORE_POINTER);
        }
        if let Some(cur) = &slot.current {
            // Only an identical verified manifest can clear a previous refusal. A matching body
            // hash alone says nothing about changes to counts, expiry, version or provenance.
            if cur.manifest == manifest {
                if matches!(mode, Mode::Restore { number } if number != cur.number) {
                    return bad(codes::STORE_POINTER);
                }
                return Ok(PrepareOutcome::Unchanged);
            }
            if manifest.published_at <= cur.manifest.published_at {
                return bad(codes::TIMESTAMP_ROLLBACK);
            }
            if matches!(mode, Mode::Restore { number } if number <= cur.number) {
                return bad(codes::STORE_POINTER);
            }
        }
        if matches!(mode, Mode::Offer) && classify(manifest.published_at, manifest.max_age_secs, now) != Some(Freshness::Fresh)
        {
            return bad(codes::STALE_FEED);
        }
        let parsed = match manifest.data_schema {
            FeedSchema::IpListV1 => ParsedFeed::IpList(IpIndex::parse(data, manifest.max_records)?),
            FeedSchema::CisaKevV1 => {
                ParsedFeed::Kev(KevCatalog::parse(data, manifest.max_bytes, manifest.max_records)?)
            }
            FeedSchema::AdvisoryV1 => {
                ParsedFeed::Advisories(AdvisorySet::parse(data, manifest.max_bytes, manifest.max_records)?)
            }
            FeedSchema::ThreatBriefV1 | FeedSchema::EarlySignalV1 => {
                // The owner's admission decides what the bundle may claim, not the bundle.
                let trust = if manifest.data_schema == FeedSchema::ThreatBriefV1 {
                    BriefTrust::Reviewed
                } else {
                    BriefTrust::EarlySignalsOnly
                };
                ParsedFeed::ThreatBrief(ThreatBrief::parse(data, manifest.max_bytes, manifest.max_records, trust)?)
            }
        };
        if let ParsedFeed::ThreatBrief(b) = &parsed {
            if b.retrieved_at != manifest.provenance.retrieved_at {
                return bad(codes::TIMESTAMP_INCONSISTENT);
            }
            // The body may not outlive what the manifest (and so the admission) allows.
            if b.validity_secs() > manifest.max_age_secs {
                return bad(codes::BAD_EXPIRY);
            }
            if matches!(mode, Mode::Offer) && b.freshness(now) != Some(Freshness::Fresh) {
                return bad(codes::STALE_FEED);
            }
        }
        if parsed.records() != manifest.records {
            return bad(codes::RECORD_COUNT_MISMATCH);
        }
        let state_bytes = parsed.approx_bytes();
        let others: usize =
            self.slots.iter().filter(|(k, _)| k.as_str() != feed_id).map(|(_, s)| state_bytes_of(s)).sum();
        let kept = slot.current.as_ref().map_or(0, |g| g.state_bytes);
        if others.saturating_add(kept).saturating_add(state_bytes) > MAX_PARSED_STATE_BYTES {
            return bad(codes::STATE_BUDGET);
        }
        let snapshot_bytes = (manifest_bytes.len() as u64).saturating_add(data.len() as u64);
        let retained_bytes: u64 = self.slots.iter().map(|(id, s)| {
            s.current.iter().chain(s.previous.iter().filter(|_| id.as_str() != feed_id))
                .map(|g| g.snapshot_bytes).sum::<u64>()
        }).sum();
        if retained_bytes.saturating_add(snapshot_bytes) > MAX_SNAPSHOT_FILES_BYTES {
            return bad(codes::SNAPSHOT_BUDGET);
        }
        let number = match mode {
            Mode::Offer => slot.next_generation,
            Mode::Restore { number } => number,
        };
        // Never reuse the last generation's filenames after counter exhaustion.
        if number == 0
            || number == u64::MAX
            || (matches!(mode, Mode::Offer) && number == u64::MAX - 1 && slot.reserved_last)
        {
            return bad(codes::STORE_POINTER);
        }
        Ok(PrepareOutcome::Ready(Box::new(Prepared {
            revision: Arc::clone(&self.revision),
            feed_id: feed_id.to_owned(),
            generation: Generation {
                number,
                manifest,
                manifest_sha256: hex::encode(Sha256::digest(manifest_bytes)),
                installed_at: now,
                feed: parsed,
                state_bytes,
                snapshot_bytes,
            },
        })))
    }

    /// Reported state of every configured feed, ordered by feed id.
    pub fn status(&self, now: i64) -> Vec<FeedStatus> {
        self.slots
            .iter()
            .map(|(id, s)| {
                let times = s.current.as_ref().map(|g| (g.manifest.provenance.retrieved_at, g.installed_at));
                let (state, generation, published_at, sha256, records) = match &s.current {
                    None => (FeedState::Missing, None, None, None, None),
                    Some(g) => {
                        let st = match g.freshness(now) {
                            Some(Freshness::Fresh) => FeedState::Fresh,
                            Some(Freshness::Stale) => FeedState::Stale,
                            None => FeedState::Expired,
                        };
                        (st, Some(g.number), Some(g.manifest.published_at), Some(g.manifest.sha256.clone()), Some(g.feed.records()))
                    }
                };
                FeedStatus {
                    feed_id: id.clone(),
                    state: if self.enabled { state } else { FeedState::Missing },
                    generation,
                    published_at,
                    retrieved_at: times.map(|t| t.0),
                    installed_at: times.map(|t| t.1),
                    sha256,
                    records,
                    has_previous: s.previous.is_some(),
                    last_rejection: s.last_rejection.clone(),
                    rejections_total: s.rejections,
                }
            })
            .collect()
    }

    pub(crate) fn body_limit(&self, feed_id: &str) -> Option<u64> {
        self.slots.get(feed_id).map(|s| s.admission.body_limit())
    }

    /// Configured feed ids in order.
    pub fn feed_ids(&self) -> Vec<String> {
        self.slots.keys().cloned().collect()
    }

    /// The current generation of a feed, if any (for tests and diagnostics).
    pub fn current(&self, feed_id: &str) -> Option<&Generation> {
        self.slots.get(feed_id).and_then(|s| s.current.as_ref())
    }

    fn live_generations(&self, now: i64) -> impl Iterator<Item = (&Generation, Freshness, u8)> {
        let enabled = self.enabled;
        self.slots.values().filter_map(move |s| {
            if !enabled {
                return None;
            }
            let g = s.current.as_ref()?;
            // IP, KEV and inventory results carry only one freshness field. A failed refresh
            // downgrades those hits immediately, without extending the snapshot's expiry.
            let age = g.freshness(now)?;
            Some((g, if s.fallback { Freshness::Stale } else { age }, s.admission.base_confidence))
        })
    }

    /// Advisory snapshot for an ecosystem and release; fresh preferred over stale, expired never.
    pub fn advisory_snapshot(&self, eco: Ecosystem, release: &str, now: i64) -> Option<AdvisoryView<'_>> {
        let mut best: Option<AdvisoryView<'_>> = None;
        for (g, fresh, _) in self.live_generations(now) {
            if let ParsedFeed::Advisories(set) = &g.feed
                && set.ecosystem == eco
                && same_release(&set.release, release)
                && best.as_ref().is_none_or(|b| fresh < b.freshness)
            {
                best = Some(AdvisoryView { set, feed: g.feed_ref(), freshness: fresh });
            }
        }
        best
    }

    /// Why [`IntelEngine::advisory_snapshot`] has nothing for this ecosystem and release.
    pub(crate) fn advisory_gap(&self, eco: Ecosystem, now: i64) -> UnknownReason {
        let mut gap = UnknownReason::NoAdvisoryData;
        for (g, _, _) in self.live_generations(now) {
            if let ParsedFeed::Advisories(set) = &g.feed {
                if set.ecosystem == eco {
                    return UnknownReason::ReleaseMismatch;
                }
                gap = UnknownReason::EcosystemMismatch;
            }
        }
        gap
    }

    /// Every configured brief feed, live or not. Empty when disabled.
    fn brief_sources(&self, now: i64) -> Vec<BriefSource<'_>> {
        let is_brief = |s: &&Slot| matches!(s.admission.data_schema, FeedSchema::ThreatBriefV1 | FeedSchema::EarlySignalV1);
        self.slots
            .values()
            .filter(|_| self.enabled)
            .filter(is_brief)
            .map(|s| {
                let held = s.current.as_ref().and_then(|g| match &g.feed {
                    ParsedFeed::ThreatBrief(b) => Some((g, b, g.freshness(now))),
                    _ => None,
                });
                let state = match held {
                    None => FeedState::Missing,
                    Some((_, _, Some(Freshness::Fresh))) => FeedState::Fresh,
                    Some((_, _, Some(Freshness::Stale))) => FeedState::Stale,
                    Some((_, _, None)) => FeedState::Expired,
                };
                BriefSource {
                    snapshot: BriefSnapshot {
                        feed_id: s.admission.feed_id.clone(),
                        state,
                        last_known_good: held.is_some() && s.fallback,
                        retrieved_at: held.map(|(_, b, _)| b.retrieved_at),
                        expires_at: held.map(|(_, b, _)| b.expires_at),
                    },
                    live: held.and_then(|(g, brief, freshness)| {
                        let base_confidence = s.admission.base_confidence;
                        Some(LiveBrief { brief, feed: g.feed_ref(), freshness: freshness?, base_confidence })
                    }),
                }
            })
            .collect()
    }

    /// Every live KEV catalogue.
    pub fn kev_views(&self, now: i64) -> Vec<KevView<'_>> {
        self.live_generations(now)
            .filter_map(|(g, fresh, _)| match &g.feed {
                ParsedFeed::Kev(c) => Some(KevView { catalog: c, feed: g.feed_ref(), freshness: fresh }),
                _ => None,
            })
            .collect()
    }

    fn exception_for(&self, feed_id: &str, net: &ipnet::IpNet, now: i64) -> Option<ExceptionRef> {
        self.exceptions
            .iter()
            .find(|e| e.feed_id == feed_id && e.net == *net && e.created_at <= now && now < e.expires_at)
            .map(|e| ExceptionRef { receipt_id: e.receipt_id.clone(), expires_at: e.expires_at })
    }
}

/// A live advisory snapshot.
#[derive(Debug)]
pub struct AdvisoryView<'a> {
    /// The advisory set.
    pub set: &'a AdvisorySet,
    /// Producing snapshot.
    pub feed: FeedRef,
    /// Freshness at selection time.
    pub freshness: Freshness,
}

/// A live KEV catalogue.
#[derive(Debug)]
pub struct KevView<'a> {
    /// The catalogue.
    pub catalog: &'a KevCatalog,
    /// Producing snapshot.
    pub feed: FeedRef,
    /// Freshness at selection time.
    pub freshness: Freshness,
}

impl IntelLookup for IntelEngine {
    fn match_ip(&self, obs: &Observation, now: i64) -> Vec<MatchContext> {
        let mut out = Vec::new();
        for (g, freshness, base) in self.live_generations(now) {
            let ParsedFeed::IpList(index) = &g.feed else { continue };
            for e in index.lookup(obs.address) {
                // An entry past its own expiry is withdrawn: it no longer matches.
                if e.expires_at.is_some_and(|t| t <= now) {
                    continue;
                }
                let exception = self.exception_for(&g.manifest.feed_id, &e.net, now);
                let class = scope_class(&e.net);
                let confidence = ip_confidence(base, class, e.shared_hosting, freshness, exception.is_some());
                out.push(MatchContext {
                    schema: MATCH_SCHEMA,
                    feed: g.feed_ref(),
                    entry_id: e.entry_id.clone(),
                    network: e.net.to_string(),
                    prefix_len: e.net.prefix_len(),
                    scope: class,
                    shared_hosting: e.shared_hosting,
                    confidence,
                    band: confidence.band(),
                    freshness,
                    observed: obs.clone(),
                    exception,
                    authority: Authority::None,
                });
            }
        }
        out.sort_by(|a, b| b.confidence.cmp(&a.confidence).then(b.prefix_len.cmp(&a.prefix_len)));
        out.truncate(MAX_MATCHES_PER_LOOKUP);
        out
    }

    fn kev(&self, cve: &str, now: i64) -> Vec<KevContext> {
        let Some(cve) = normalize_cve(cve) else { return Vec::new() };
        self.kev_views(now)
            .into_iter()
            .filter_map(|v| {
                let e = v.catalog.get(&cve)?;
                Some(KevContext {
                    schema: KEV_SCHEMA,
                    feed: v.feed.clone(),
                    catalog_version: v.catalog.catalog_version.clone(),
                    cve: e.cve.clone(),
                    vendor: e.vendor.clone(),
                    product: e.product.clone(),
                    date_added: e.date_added,
                    due_date: e.due_date,
                    ransomware: e.ransomware,
                    freshness: v.freshness,
                    authority: Authority::None,
                })
            })
            .collect()
    }

    fn advisories(&self, alert: &AlertContext, now: i64) -> AdvisoryLookup {
        correlate(self.brief_sources(now), alert)
    }
}
