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
use spud_intel::context::{AddrRole, KevContext, MatchContext, Observation};
use spud_intel::engine::FeedState;
use spud_intel::manifest::{FeedAdmission, FeedManifest, FeedSchema, IntelConfig};
use spud_intel::reload::{FeedFiles, ReloadOutcome, ReloadableIntel};
use spud_intel::threat_brief::{AdvisoryContext, BriefSnapshot, PortClass};
use spud_intel::{AdvisoryLookup, AlertContext, IntelLookup, limits};
use spud_proto::{Map, Value};
use spud_store::fs::{ModeRule, check_private_dir, read_private_file_bounded};
use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

/// The feed id the manifest of `threat_brief_manifest` must have.
pub const OFFICIAL_FEED: &str = "threat-brief";
/// The feed id the manifest of `early_signal_manifest` must have.
pub const EARLY_FEED: &str = "early-signal";
/// The feed id the manifest of `ip_list_manifest` must have.
pub const IP_LIST_FEED: &str = "ip-list";
/// Additional `ip_list_v1` feed ids (`ip_list_manifests[0..3]`).
const EXTRA_IP_LIST_FEEDS: [&str; 3] = ["ip-list-1", "ip-list-2", "ip-list-3"];
/// Most IP/CIDR threat list feeds configured under `[intel]` (bounded by `spud_intel::limits::MAX_FEEDS`).
pub const MAX_IP_LIST_FEEDS: usize = limits::MAX_FEEDS;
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
    /// Optional opt-in output path (`0600` atomic canonical JSON) for periodic live posture
    /// evaluation in `spudd` ([`crate::opt_in_posture::LivePosture`]). Requires both
    /// `posture_pack` and `posture_snapshot`. Off when absent.
    #[serde(default)]
    pub posture_report_output: Option<PathBuf>,
    /// Optional evaluation cadence (seconds, 60..=86400, default 300) when
    /// `posture_report_output` is configured.
    #[serde(default)]
    pub posture_poll_seconds: Option<u64>,
    /// Primary offline signed/reviewed IP/CIDR list manifest (`ip_list_v1`), checked
    /// bidirectionally (inbound + outbound) against events and network context.
    #[serde(default)]
    pub ip_list_manifest: Option<PathBuf>,
    /// Optional additional `ip_list_v1` manifests (up to 3 beside `ip_list_manifest`).
    #[serde(default)]
    pub ip_list_manifests: Vec<PathBuf>,
}

impl IntelSection {
    /// Any brief or IP-list path is set. The posture keys do not count: they make the manager read nothing.
    pub fn is_configured(&self) -> bool {
        self.threat_brief_manifest.is_some()
            || self.early_signal_manifest.is_some()
            || self.ip_list_manifest.is_some()
            || !self.ip_list_manifests.is_empty()
    }

    /// Whether at least one IP/CIDR list manifest is configured.
    pub fn ip_lists_configured(&self) -> bool {
        self.ip_list_manifest.is_some() || !self.ip_list_manifests.is_empty()
    }

    /// Either posture path is set.
    pub fn posture_configured(&self) -> bool {
        self.posture_pack.is_some() || self.posture_snapshot.is_some()
    }

    /// Live periodic posture evaluation is enabled (`posture_report_output` set).
    pub fn live_posture_configured(&self) -> bool {
        self.posture_report_output.is_some()
    }

    /// The form of the paths; the files themselves are checked when they are read. An error names
    /// the key, never the path.
    pub fn validate(&self) -> Result<(), String> {
        let total_ip_lists = usize::from(self.ip_list_manifest.is_some()) + self.ip_list_manifests.len();
        if total_ip_lists > MAX_IP_LIST_FEEDS || self.ip_list_manifests.len() > EXTRA_IP_LIST_FEEDS.len() {
            return Err("intel.ip_list_manifests: too_many".to_owned());
        }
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
        if let Some(secs) = self.posture_poll_seconds {
            if self.posture_report_output.is_none() {
                return Err("intel.posture_poll_seconds: requires_posture_report_output".to_owned());
            }
            if !(crate::opt_in_posture::MIN_POSTURE_POLL_SECONDS..=crate::opt_in_posture::MAX_POSTURE_POLL_SECONDS)
                .contains(&secs)
            {
                return Err("intel.posture_poll_seconds: out_of_range".to_owned());
            }
        }
        if let Some(out) = &self.posture_report_output {
            path_form(out).map_err(|reason| format!("intel.posture_report_output: {reason}"))?;
            if self.posture_pack.is_none() || self.posture_snapshot.is_none() {
                return Err("intel.posture_report_output: requires_pack_and_snapshot".to_owned());
            }
            if self.posture_pack.as_deref() == Some(out.as_path())
                || self.posture_snapshot.as_deref() == Some(out.as_path())
                || self.paths().iter().any(|(_, p)| *p == out.as_path())
                || bodies.iter().any(|b| b.as_path() == out.as_path())
            {
                return Err("intel.posture_report_output: same_file".to_owned());
            }
        }
        Ok(())
    }

    fn paths(&self) -> Vec<(Feed, &Path)> {
        let mut out = Vec::new();
        if let Some(p) = self.threat_brief_manifest.as_deref() {
            out.push((Feed::Official, p));
        }
        if let Some(p) = self.early_signal_manifest.as_deref() {
            out.push((Feed::Early, p));
        }
        if let Some(p) = self.ip_list_manifest.as_deref() {
            out.push((Feed::IpList(0), p));
        }
        for (idx, p) in self.ip_list_manifests.iter().enumerate() {
            out.push((Feed::IpList(idx + 1), p.as_path()));
        }
        out
    }
}

/// Which bundle of `[intel]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Feed {
    Official,
    Early,
    IpList(usize),
}

impl Feed {
    fn key(self) -> &'static str {
        match self {
            Feed::Official => "threat_brief_manifest",
            Feed::Early => "early_signal_manifest",
            Feed::IpList(0) => "ip_list_manifest",
            Feed::IpList(1) => "ip_list_manifests[0]",
            Feed::IpList(2) => "ip_list_manifests[1]",
            Feed::IpList(3) => "ip_list_manifests[2]",
            Feed::IpList(_) => "ip_list_manifests",
        }
    }
    fn id(self) -> &'static str {
        match self {
            Feed::Official => OFFICIAL_FEED,
            Feed::Early => EARLY_FEED,
            Feed::IpList(0) => IP_LIST_FEED,
            Feed::IpList(idx) => EXTRA_IP_LIST_FEEDS.get(idx.saturating_sub(1)).copied().unwrap_or(IP_LIST_FEED),
        }
    }
    fn schema(self) -> FeedSchema {
        match self {
            Feed::Official => FeedSchema::ThreatBriefV1,
            Feed::Early => FeedSchema::EarlySignalV1,
            Feed::IpList(_) => FeedSchema::IpListV1,
        }
    }
    fn is_brief(self) -> bool {
        matches!(self, Feed::Official | Feed::Early)
    }
    fn is_ip_list(self) -> bool {
        matches!(self, Feed::IpList(_))
    }

    /// The owner's admission of this feed: its id, schema and limits are fixed here, its source,
    /// licence and terms are those of the manifest the owner named.
    fn admission(self, manifest: FeedManifest) -> FeedAdmission {
        let (max_bytes, max_records) = match self {
            Feed::Official | Feed::Early => (len64(limits::MAX_BRIEF_BYTES), len64(limits::MAX_BRIEF_RECORDS)),
            Feed::IpList(_) => (limits::MAX_BODY_BYTES, limits::MAX_RECORDS),
        };
        FeedAdmission {
            feed_id: self.id().to_owned(),
            source: manifest.source,
            licence: manifest.licence,
            terms_revision: manifest.terms_revision,
            data_schema: self.schema(),
            max_age_secs: MAX_AGE_SECS,
            max_bytes,
            max_records,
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
    /// Total bidirectional IP-list matches observed across live events since start.
    ip_matches_total: Cell<u64>,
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
            .into_iter()
            .map(|(feed, path)| Brief { feed, path: path.to_owned(), intel: None, refused })
            .collect();
        let intel = Box::new(Self { briefs: RefCell::new(briefs), invalid, ip_matches_total: Cell::new(0) });
        intel.maybe_reload(now);
        Some(intel)
    }

    /// Whether any `ip_list_v1` feed is configured on this instance.
    pub fn has_ip_lists(&self) -> bool {
        self.briefs.borrow().iter().any(|b| b.feed.is_ip_list())
    }

    /// Bidirectional IP-list lookup across both inbound (`Source`) and outbound (`Destination`)
    /// addresses present in a record (`data`, `network`, or top-level fields). Context only:
    /// every hit carries `Authority::None`.
    pub fn match_record_ips(&self, record: &Value, now: i64) -> Vec<MatchContext> {
        if self.invalid || !self.has_ip_lists() {
            return Vec::new();
        }
        let mut seen: Vec<(AddrRole, IpAddr)> = Vec::new();
        collect_record_ips(record, &mut seen);
        let mut out = Vec::new();
        for (role, ip) in seen {
            if let Ok(obs) = Observation::new(role, ip, now, now, "live-manager", None) {
                out.extend(self.match_ip(&obs, now));
            }
            if out.len() >= limits::MAX_MATCHES_PER_LOOKUP {
                break;
            }
        }
        out.truncate(limits::MAX_MATCHES_PER_LOOKUP);
        out
    }

    /// Match inbound and outbound IPs on one live admitted record and update health counters.
    pub fn note_live_record_matches(&self, record: &Value, now: i64) -> Vec<MatchContext> {
        let hits = self.match_record_ips(record, now);
        if !hits.is_empty() {
            self.ip_matches_total.set(self.ip_matches_total.get().saturating_add(hits.len() as u64));
        }
        hits
    }

    /// Total bidirectional IP-list matches recorded on live events since start.
    pub fn ip_matches_total(&self) -> u64 {
        self.ip_matches_total.get()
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
        for brief in self.briefs.borrow().iter().filter(|b| b.feed.is_brief()) {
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
        let mut doc = serde_json::json!({"feeds": feeds, "refused": refused, "authority": "none"});
        if self.has_ip_lists()
            && let Some(obj) = doc.as_object_mut()
        {
            obj.insert("ip_matches_total".into(), self.ip_matches_total.get().into());
        }
        doc
    }
}

impl IntelLookup for OfflineIntel {
    fn match_ip(&self, obs: &Observation, now: i64) -> Vec<MatchContext> {
        if self.invalid {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for brief in self.briefs.borrow().iter().filter(|b| b.feed.is_ip_list()) {
            if let Some(intel) = &brief.intel {
                hits.extend(intel.match_ip(obs, now));
            }
        }
        hits.sort_by(|a, b| {
            b.confidence
                .cmp(&a.confidence)
                .then_with(|| a.feed.feed_id.cmp(&b.feed.feed_id))
                .then_with(|| a.network.cmp(&b.network))
        });
        hits.truncate(limits::MAX_MATCHES_PER_LOOKUP);
        hits
    }

    fn kev(&self, cve: &str, now: i64) -> Vec<KevContext> {
        if self.invalid {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for brief in self.briefs.borrow().iter() {
            if let Some(intel) = &brief.intel {
                hits.extend(intel.kev(cve, now));
            }
        }
        hits
    }

    fn advisories(&self, alert: &AlertContext, now: i64) -> AdvisoryLookup {
        self.correlate(alert, now)
    }
}

/// Extract distinct inbound (`Source`) and outbound (`Destination`) IPv4/IPv6 addresses from a
/// live alert/flow/netsensor/CEF record. Bounded to 16 addresses.
fn collect_record_ips(record: &Value, out: &mut Vec<(AddrRole, IpAddr)>) {
    const FIELDS: [(&str, AddrRole); 10] = [
        ("src_ip", AddrRole::Source),
        ("srcip", AddrRole::Source),
        ("src_addr", AddrRole::Source),
        ("orig_h", AddrRole::Source),
        ("remote_ip", AddrRole::Source),
        ("dst_ip", AddrRole::Destination),
        ("dstip", AddrRole::Destination),
        ("dst_addr", AddrRole::Destination),
        ("resp_h", AddrRole::Destination),
        ("peer_ip", AddrRole::Destination),
    ];
    let mut push_map = |map: &Map| {
        for (key, role) in FIELDS {
            if out.len() >= limits::MAX_MATCHES_PER_LOOKUP {
                return;
            }
            if let Some(ip) = map.get(key).and_then(Value::as_str).and_then(|s| s.trim().parse::<IpAddr>().ok()) {
                let pair = (role, ip.to_canonical());
                if !out.contains(&pair) {
                    out.push(pair);
                }
            }
        }
    };
    if let Some(top) = record.as_object() {
        push_map(top);
        for nested in ["data", "network"] {
            if let Some(sub) = top.get(nested).and_then(Value::as_object) {
                push_map(sub);
            }
        }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use spud_proto::digest::sha256_hex;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn ip_list_manifest_matches_inbound_and_outbound_ipv4_and_ipv6_and_counts_health() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let data_path = dir.path().join("c2.data");
        let manifest_path = dir.path().join("c2.manifest");
        let body = b"8.8.4.0/24 ; REF-V4\n2606:4700::/32 ; REF-V6 ; ; shared_hosting\n";
        spud_store::fs::write_private_file_atomic(&data_path, body).unwrap();
        let now = 1_700_000_500i64;
        let manifest = serde_json::json!({
            "schema": spud_intel::manifest::MANIFEST_SCHEMA,
            "feed_id": IP_LIST_FEED,
            "source": "example-feed",
            "version": "2026-12-17",
            "licence": "CC0-1.0",
            "terms_revision": "v1",
            "attribution": null,
            "redistribution": "internal_only",
            "refresh_secs": 3600,
            "data_schema": "ip_list_v1",
            "published_at": now - 60,
            "max_age_secs": 86400,
            "max_bytes": 65536,
            "max_records": 100,
            "bytes": body.len(),
            "records": 2,
            "sha256": sha256_hex(body).as_str(),
            "provenance": {
                "retrieved_at": now - 30,
                "method": "fixture",
                "origin": "example.test/c2.txt",
                "retrieved_by": "test"
            }
        });
        spud_store::fs::write_private_file_atomic(&manifest_path, &serde_json::to_vec(&manifest).unwrap()).unwrap();

        let section = IntelSection { ip_list_manifest: Some(manifest_path), ..Default::default() };
        assert!(section.is_configured() && section.ip_lists_configured());
        assert!(section.validate().is_ok());

        let intel = OfflineIntel::open(&section, now).expect("configured");
        assert!(intel.refused().is_empty(), "{:?}", intel.refused());

        // Bidirectional check: inbound IPv4 (`src_ip`) + outbound IPv6 (`data.resp_h`) both hit!
        let rec: Value = spud_proto::to_value(&serde_json::json!({
            "src_ip": "8.8.4.4",
            "data": { "resp_h": "2606:4700:4700::1111" }
        }))
        .unwrap();
        let hits = intel.note_live_record_matches(&rec, now);
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert!(hits.iter().any(|h| h.observed.role == AddrRole::Source && h.network == "8.8.4.0/24"));
        assert!(hits.iter().any(|h| h.observed.role == AddrRole::Destination && h.network == "2606:4700::/32"));
        assert!(hits.iter().all(|h| !h.grants_authority()));
        assert_eq!(intel.ip_matches_total(), 2);

        let health = intel.health(now);
        assert_eq!(health["ip_matches_total"], 2);
        assert_eq!(health["feeds"][IP_LIST_FEED]["state"], "fresh");
        assert_eq!(health["feeds"][IP_LIST_FEED]["records"], 2);

        // Expired snapshot (> 2 * max_age_secs) matches nothing!
        let expired_now = now + (86400 * 2) + 10;
        assert!(intel.match_record_ips(&rec, expired_now).is_empty());

        // Multiple missing extra IP lists report distinct refusal keys instead of colliding.
        let multi = IntelSection {
            ip_list_manifests: vec![dir.path().join("missing-a.manifest"), dir.path().join("missing-b.manifest")],
            ..Default::default()
        };
        let multi_intel = OfflineIntel::open(&multi, now).expect("configured");
        let multi_health = multi_intel.health(now);
        assert!(multi_health["refused"]["ip_list_manifests[0]"].is_string(), "{multi_health}");
        assert!(multi_health["refused"]["ip_list_manifests[1]"].is_string(), "{multi_health}");
    }
}
