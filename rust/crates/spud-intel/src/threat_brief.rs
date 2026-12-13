//! Offline threat-brief bundle (`spudguard.threat_brief.v1`) and alert cross-correlation.
//!
//! A bundle is an owner-reviewed local file that names generic product and service
//! families, port classes and CVE ids. It is offered to the [`crate::engine`] like any
//! other feed, so the manifest digest, admission, last-known-good, rollback and state
//! budget are the engine's; this module only parses the body and matches it in memory.
//!
//! ```json
//! {"schema":"spudguard.threat_brief.v1","retrieved_at":1793000000,"expires_at":1793086400,
//!  "records":[{"id":"TB-1","class":"official_kev","source":"cisa-kev",
//!   "cves":["CVE-2099-0001"],"products":["examplehttpd"],"services":["http"],
//!   "port_classes":["web"],"severity":"high","summary":"Request parsing flaw."}]}
//! ```
//!
//! ## What a hit does and does not say
//!
//! * **Context only.** A hit carries [`Authority::None`]. It never says the local machine is
//!   vulnerable: nothing here compares versions (see [`crate::matcher`] for that).
//! * **Unverified stays unverified.** [`AdvisoryClass::EarlySignalUnverified`] records may not
//!   state a severity (the bundle is refused), are never `known_exploited`, always carry low
//!   confidence, carry an `unverified: ` prefix on their text, sort after every official hit,
//!   and are never merged with an official record that names the same CVE.
//! * **The bundle does not choose its own trust.** A feed admitted as
//!   [`crate::manifest::FeedSchema::EarlySignalV1`] may contain early signals only; a body that
//!   claims `official_*` there is refused.
//! * **Old is said out loud.** Past `expires_at` (or the manifest's maximum age) hits are
//!   `stale`; past [`EXPIRY_FACTOR`] times that window the snapshot yields no hits and is
//!   reported as expired. No hits is never "safe": check [`AdvisoryLookup::snapshots`].
//!
//! Summary text is restricted to inert prose (no links, addresses, markup or shell syntax) but
//! is still written by someone else. It is display data: do not put it in a model prompt.

use crate::advisory::Severity;
use crate::context::{Authority, Band, Confidence, FeedRef, Freshness};
use crate::engine::{FeedState, classify};
use crate::error::{IntelError, Result, codes};
use crate::kev::normalize_cve;
use crate::limits::*;
use serde::{Deserialize, Serialize};
use spud_proto::strict::Limits;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;

/// Bundle body schema string.
pub const THREAT_BRIEF_SCHEMA: &str = "spudguard.threat_brief.v1";
/// Schema string carried by [`AdvisoryLookup`] and [`AdvisoryContext`].
pub const ADVISORY_CONTEXT_SCHEMA: &str = "spudguard.intel.advisory_context.v1";

/// Prefix on the text of every unverified hit, so the tag survives a consumer that shows only text.
const UNVERIFIED_PREFIX: &str = "unverified: ";
/// Ceiling on confidence for an unverified hit: inside [`Band::Low`], below any official ceiling.
const UNVERIFIED_CONFIDENCE: u8 = 20;
/// Ceiling on confidence for a hit from a stale snapshot (same as a stale IP match).
const STALE_CONFIDENCE: u8 = 30;

/// Who stands behind a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryClass {
    /// Listed in an official known-exploited catalogue.
    OfficialKev,
    /// A vendor or official advisory. Says nothing about exploitation.
    OfficialAdvisory,
    /// Early chatter that no official source has confirmed.
    EarlySignalUnverified,
}

impl AdvisoryClass {
    /// Whether an official source stands behind the record.
    pub const fn is_official(self) -> bool {
        !matches!(self, AdvisoryClass::EarlySignalUnverified)
    }
}

/// Coarse class of a service port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortClass {
    /// HTTP and HTTPS.
    Web,
    /// Remote shells and desktops.
    RemoteAdmin,
    /// File sharing and transfer.
    FileShare,
    /// Databases and caches.
    Database,
    /// Mail.
    Mail,
    /// Name resolution.
    Dns,
    /// Directory and authentication services.
    Directory,
    /// Tunnels.
    Vpn,
    /// Container and cluster control interfaces.
    ContainerControl,
}

impl PortClass {
    /// Class of a well-known port; `None` when the port says nothing useful.
    pub const fn from_port(port: u16) -> Option<Self> {
        Some(match port {
            80 | 443 | 8080 | 8443 => PortClass::Web,
            22 | 23 | 3389 | 5900 | 5985 | 5986 => PortClass::RemoteAdmin,
            21 | 139 | 445 | 2049 => PortClass::FileShare,
            1433 | 1521 | 3306 | 5432 | 6379 | 27017 => PortClass::Database,
            25 | 110 | 143 | 465 | 587 | 993 | 995 => PortClass::Mail,
            53 | 853 => PortClass::Dns,
            88 | 389 | 636 => PortClass::Directory,
            500 | 1194 | 1701 | 4500 | 51820 => PortClass::Vpn,
            2375 | 2376 | 6443 | 10250 => PortClass::ContainerControl,
            _ => return None,
        })
    }
}

/// Why a record matched, strongest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchBasis {
    /// The alert names a CVE the record lists.
    CveId,
    /// Same product family.
    ProductFamily,
    /// Same service name.
    ServiceName,
    /// Same port class only. Weak: most traffic of that class is unrelated.
    PortClass,
}

/// What a local alert is about. Compared in memory only; never echoed into a hit and never sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlertContext {
    cve_id: Option<String>,
    product_family: Option<String>,
    service_name: Option<String>,
    port_class: Option<PortClass>,
}

impl AlertContext {
    /// Add a CVE id (any letter case).
    pub fn with_cve_id(mut self, cve: &str) -> Result<Self> {
        self.cve_id = Some(normalize_cve(cve).ok_or(IntelError::rejected(codes::BAD_OBSERVATION))?);
        Ok(self)
    }

    /// Add a generic product family such as `examplehttpd`.
    pub fn with_product_family(mut self, name: &str) -> Result<Self> {
        self.product_family = Some(normalize_family(name).ok_or(IntelError::rejected(codes::BAD_OBSERVATION))?);
        Ok(self)
    }

    /// Add a service name such as `http`.
    pub fn with_service_name(mut self, name: &str) -> Result<Self> {
        self.service_name = Some(normalize_family(name).ok_or(IntelError::rejected(codes::BAD_OBSERVATION))?);
        Ok(self)
    }

    /// Add a port class.
    pub fn with_port_class(mut self, class: PortClass) -> Self {
        self.port_class = Some(class);
        self
    }

    /// Index keys, strongest first.
    fn keys(&self) -> impl Iterator<Item = (MatchBasis, Key)> {
        [
            self.cve_id.clone().map(|c| (MatchBasis::CveId, Key::Cve(c))),
            self.product_family.clone().map(|p| (MatchBasis::ProductFamily, Key::Product(p))),
            self.service_name.clone().map(|s| (MatchBasis::ServiceName, Key::Service(s))),
            self.port_class.map(|p| (MatchBasis::PortClass, Key::Port(p))),
        ]
        .into_iter()
        .flatten()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Cve(String),
    Product(String),
    Service(String),
    Port(PortClass),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBrief {
    schema: String,
    retrieved_at: i64,
    expires_at: i64,
    records: Vec<RawRecord>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecord {
    id: String,
    class: AdvisoryClass,
    source: String,
    #[serde(default)]
    cves: Vec<String>,
    #[serde(default)]
    products: Vec<String>,
    #[serde(default)]
    services: Vec<String>,
    #[serde(default)]
    port_classes: Vec<PortClass>,
    #[serde(default)]
    severity: Option<Severity>,
    summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BriefRecord {
    id: String,
    class: AdvisoryClass,
    source: String,
    cves: BTreeSet<String>,
    products: BTreeSet<String>,
    services: BTreeSet<String>,
    port_classes: BTreeSet<PortClass>,
    severity: Option<Severity>,
    summary: String,
}

impl BriefRecord {
    fn keys(&self) -> impl Iterator<Item = Key> {
        self.cves
            .iter()
            .cloned()
            .map(Key::Cve)
            .chain(self.products.iter().cloned().map(Key::Product))
            .chain(self.services.iter().cloned().map(Key::Service))
            .chain(self.port_classes.iter().copied().map(Key::Port))
    }
}

/// Which record classes a feed may contain. Set by the owner's admission, never by the body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BriefTrust {
    /// Official records and early signals.
    Reviewed,
    /// Early signals only.
    EarlySignalsOnly,
}

/// A parsed bundle.
#[derive(Clone, Debug)]
pub struct ThreatBrief {
    /// When the bundle says it was retrieved (unix seconds).
    pub retrieved_at: i64,
    /// When the bundle stops being current (unix seconds).
    pub expires_at: i64,
    /// Record objects in the body.
    pub records: u64,
    /// Identical repeated records dropped.
    pub duplicates: u64,
    entries: Vec<BriefRecord>,
    index: HashMap<Key, Vec<usize>>,
}

impl ThreatBrief {
    /// Parse a bundle body. Any bad record refuses the whole bundle.
    pub fn parse(data: &[u8], max_bytes: u64, max_records: u64, trust: BriefTrust) -> Result<Self> {
        let max_records = usize::try_from(max_records).unwrap_or(usize::MAX).min(MAX_BRIEF_RECORDS);
        let cap = max_records.max(64);
        let limits = Limits {
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX).min(MAX_BRIEF_BYTES),
            max_depth: 5,
            max_string_bytes: MAX_SUMMARY_BYTES,
            max_container_items: cap,
            max_total_values: cap.saturating_mul(10 + MAX_CVES_PER_RECORD + 3 * MAX_BRIEF_KEYS).saturating_add(64),
            allow_floats: false,
        };
        let raw: RawBrief = spud_proto::from_slice(data, &limits)?;
        if raw.schema != THREAT_BRIEF_SCHEMA {
            return Err(IntelError::rejected(codes::BRIEF_SCHEMA));
        }
        if raw.retrieved_at < 0 || raw.expires_at <= raw.retrieved_at {
            return Err(IntelError::rejected(codes::BAD_EXPIRY));
        }
        if raw.records.len() > max_records {
            return Err(IntelError::rejected(codes::TOO_MANY_RECORDS));
        }
        let records = raw.records.len() as u64;
        let mut duplicates = 0u64;
        let mut by_id: BTreeMap<String, BriefRecord> = BTreeMap::new();
        for r in raw.records {
            let rec = validate(r, trust)?;
            match by_id.get(&rec.id) {
                None => {
                    by_id.insert(rec.id.clone(), rec);
                }
                Some(prev) if *prev == rec => duplicates += 1,
                Some(_) => return Err(IntelError::rejected(codes::CONFLICTING_DUPLICATE)),
            }
        }
        let entries: Vec<BriefRecord> = by_id.into_values().collect();
        let mut index: HashMap<Key, Vec<usize>> = HashMap::new();
        for (i, rec) in entries.iter().enumerate() {
            for key in rec.keys() {
                index.entry(key).or_default().push(i);
            }
        }
        Ok(ThreatBrief {
            retrieved_at: raw.retrieved_at,
            expires_at: raw.expires_at,
            records,
            duplicates,
            entries,
            index,
        })
    }

    /// Seconds the bundle says it stays current (always positive).
    pub fn validity_secs(&self) -> u64 {
        u64::try_from(self.expires_at.saturating_sub(self.retrieved_at)).unwrap_or(0)
    }

    /// Freshness by the bundle's own expiry; `None` once expired.
    pub fn freshness(&self, now: i64) -> Option<Freshness> {
        classify(self.retrieved_at, self.validity_secs(), now)
    }

    /// Approximate resident size, for the central state budget.
    pub fn approx_bytes(&self) -> usize {
        // Every key is held twice: once in its record and once in the index.
        let text = |set: &BTreeSet<String>| set.iter().map(|s| 2 * (s.len() + 48)).sum::<usize>();
        self.entries
            .iter()
            .map(|r| {
                std::mem::size_of::<BriefRecord>()
                    + r.id.len()
                    + r.source.len()
                    + r.summary.len()
                    + text(&r.cves)
                    + text(&r.products)
                    + text(&r.services)
                    + r.port_classes.len() * 16
                    + 256
            })
            .sum::<usize>()
            + 256
    }

    /// Records that match, each with every reason it matched (strongest first).
    fn find(&self, alert: &AlertContext) -> BTreeMap<usize, Vec<MatchBasis>> {
        let mut found: BTreeMap<usize, Vec<MatchBasis>> = BTreeMap::new();
        for (basis, key) in alert.keys() {
            for i in self.index.get(&key).into_iter().flatten() {
                found.entry(*i).or_default().push(basis);
            }
        }
        found
    }
}

/// Lower-case generic family name: `[a-z0-9-]`, at least one letter, `_` folded to `-`.
/// Dots and colons are refused, so a host name, an address or a link cannot be one.
pub(crate) fn normalize_family(s: &str) -> Option<String> {
    if s.len() > MAX_TOKEN_BYTES
        || !s.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || !s.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return None;
    }
    Some(s.to_ascii_lowercase().replace('_', "-"))
}

/// Short plain-English ASCII prose and nothing else. Fails closed: it also refuses harmless
/// text such as `e.g.` or `Node.js`, which the bundle author can reword.
fn is_inert_summary(s: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b" .,:()'+-_".contains(&b);
    if s.trim().is_empty() || s.len() > MAX_SUMMARY_BYTES || !s.bytes().all(plain) {
        return false;
    }
    // A dot joined to a letter is a domain or a file name; a joined colon is a URI scheme, a
    // port or an IPv6 address.
    let joined = s.as_bytes().windows(2).any(|w| match w {
        [b'.', next] => next.is_ascii_alphabetic(),
        [b':', next] => *next != b' ',
        _ => false,
    });
    let option_flag = s.split(' ').any(|w| {
        let w = w.trim_start_matches(['(', '\'', ',']);
        w.len() > 1 && w.starts_with('-')
    });
    let ipv4 = s
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .any(|run| run.trim_matches('.').parse::<Ipv4Addr>().is_ok());
    !(joined || option_flag || ipv4)
}

fn validate(r: RawRecord, trust: BriefTrust) -> Result<BriefRecord> {
    let bad = |c: &'static str| Err(IntelError::rejected(c));
    let id_ok = !r.id.is_empty()
        && r.id.len() <= MAX_TOKEN_BYTES
        && r.id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && r.id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !id_ok
        || r.cves.len() > MAX_CVES_PER_RECORD
        || r.products.len() > MAX_BRIEF_KEYS
        || r.services.len() > MAX_BRIEF_KEYS
        || r.port_classes.len() > MAX_BRIEF_KEYS
    {
        return bad(codes::BAD_ENTRY);
    }
    if r.class.is_official() && trust == BriefTrust::EarlySignalsOnly {
        return bad(codes::UNVERIFIED_CLAIM);
    }
    // An unverified signal that rates itself is asking to be believed.
    if !r.class.is_official() && r.severity.is_some() {
        return bad(codes::UNVERIFIED_CLAIM);
    }
    if !is_inert_summary(&r.summary) {
        return bad(codes::UNSAFE_SUMMARY);
    }
    let cves = r
        .cves
        .iter()
        .map(|c| normalize_cve(c).ok_or(IntelError::rejected(codes::BAD_CVE_ID)))
        .collect::<Result<BTreeSet<_>>>()?;
    let families = |list: &[String]| {
        list.iter()
            .map(|f| normalize_family(f).ok_or(IntelError::rejected(codes::BAD_ENTRY)))
            .collect::<Result<BTreeSet<_>>>()
    };
    let rec = BriefRecord {
        source: normalize_family(&r.source).ok_or(IntelError::rejected(codes::BAD_ENTRY))?,
        products: families(&r.products)?,
        services: families(&r.services)?,
        port_classes: r.port_classes.into_iter().collect(),
        id: r.id,
        class: r.class,
        cves,
        severity: r.severity,
        summary: r.summary,
    };
    // A known-exploited entry is about a CVE, and a record with nothing to match is a mistake.
    if (rec.class == AdvisoryClass::OfficialKev && rec.cves.is_empty()) || rec.keys().next().is_none() {
        return bad(codes::BAD_ENTRY);
    }
    Ok(rec)
}

/// One advisory that is relevant to an alert. Context to read, never a reason to act alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AdvisoryContext {
    /// Always [`ADVISORY_CONTEXT_SCHEMA`].
    pub schema: &'static str,
    /// Producing snapshot.
    pub feed: FeedRef,
    /// Record id inside the bundle.
    pub record_id: String,
    /// Who stands behind the record.
    pub class: AdvisoryClass,
    /// No official source has confirmed this.
    pub unverified: bool,
    /// An official catalogue lists it as exploited **somewhere**. Not "vulnerable here".
    pub known_exploited: bool,
    /// Why it matched, strongest first.
    pub basis: Vec<MatchBasis>,
    /// CVE ids the record names.
    pub cves: Vec<String>,
    /// Severity the official source states. Always `None` when unverified.
    pub severity: Option<Severity>,
    /// Origin label the bundle gives.
    pub source: String,
    /// Display text written by the bundle author; `unverified: ` prefix when unverified.
    pub untrusted_summary: String,
    /// Confidence that the record is relevant, 0..=100.
    pub confidence: Confidence,
    /// Confidence band.
    pub band: Band,
    /// Snapshot freshness at lookup time.
    pub freshness: Freshness,
    /// The snapshot is past its time, or a newer one was refused and this is the last good one.
    pub stale: bool,
    /// When the bundle was retrieved (unix seconds).
    pub retrieved_at: i64,
    /// When the bundle stopped or stops being current (unix seconds).
    pub expires_at: i64,
    /// Always [`Authority::None`].
    pub authority: Authority,
}

impl AdvisoryContext {
    /// An advisory never authorises an action.
    pub const fn grants_authority(&self) -> bool {
        false
    }
}

/// State of one brief feed at lookup time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BriefSnapshot {
    /// Feed identifier.
    pub feed_id: String,
    /// Coarse state. Only `fresh` and `stale` snapshots are matched.
    pub state: FeedState,
    /// A newer candidate was refused or rolled back; the held snapshot is the last good one.
    pub last_known_good: bool,
    /// When the held bundle was retrieved.
    pub retrieved_at: Option<i64>,
    /// When the held bundle stopped or stops being current.
    pub expires_at: Option<i64>,
}

impl BriefSnapshot {
    /// Held, but not to be taken as current.
    fn is_stale(&self) -> bool {
        match self.state {
            FeedState::Missing => false,
            FeedState::Fresh => self.last_known_good,
            FeedState::Stale | FeedState::Expired => true,
        }
    }
}

/// Everything the loaded briefs say about one alert.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AdvisoryLookup {
    /// Always [`ADVISORY_CONTEXT_SCHEMA`].
    pub schema: &'static str,
    /// At most [`MAX_ADVISORY_HITS`], most useful first, official before unverified.
    pub hits: Vec<AdvisoryContext>,
    /// Matching records left out by the cap.
    pub omitted: u64,
    /// Every configured brief feed. Empty means no brief was consulted at all.
    pub snapshots: Vec<BriefSnapshot>,
    /// At least one held snapshot is out of date or a last-known-good fallback.
    pub stale_snapshot: bool,
    /// At least one held snapshot is past its expiry window and was not matched.
    pub expired_snapshot: bool,
    /// Always [`Authority::None`].
    pub authority: Authority,
}

impl Default for AdvisoryLookup {
    fn default() -> Self {
        AdvisoryLookup {
            schema: ADVISORY_CONTEXT_SCHEMA,
            hits: Vec::new(),
            omitted: 0,
            snapshots: Vec::new(),
            stale_snapshot: false,
            expired_snapshot: false,
            authority: Authority::None,
        }
    }
}

impl AdvisoryLookup {
    /// A lookup never authorises an action.
    pub const fn grants_authority(&self) -> bool {
        false
    }

    /// Convert to a `spud_proto::Value` payload (the crate-boundary form).
    pub fn to_value(&self) -> Result<spud_proto::Value> {
        spud_proto::to_value(self).map_err(|e| IntelError::Json(e.code()))
    }
}

/// A held, unexpired bundle.
pub(crate) struct LiveBrief<'a> {
    pub(crate) brief: &'a ThreatBrief,
    pub(crate) feed: FeedRef,
    pub(crate) freshness: Freshness,
    pub(crate) base_confidence: u8,
}

/// One configured brief feed as the engine holds it.
pub(crate) struct BriefSource<'a> {
    pub(crate) snapshot: BriefSnapshot,
    /// `None` when missing or expired: such a snapshot is reported but never matched.
    pub(crate) live: Option<LiveBrief<'a>>,
}

fn confidence(base: u8, class: AdvisoryClass, strongest: Option<&MatchBasis>, stale: bool) -> Confidence {
    let penalty = match strongest {
        Some(MatchBasis::CveId) => 0,
        Some(MatchBasis::ProductFamily) => 20,
        Some(MatchBasis::ServiceName) => 35,
        Some(MatchBasis::PortClass) | None => 60,
    };
    let mut v = base.min(100).saturating_sub(penalty).max(1);
    if stale {
        v = v.min(STALE_CONFIDENCE);
    }
    if !class.is_official() {
        v = v.min(UNVERIFIED_CONFIDENCE);
    }
    Confidence::new(v)
}

/// Match one alert against every source. Deterministic: the order depends only on content.
pub(crate) fn correlate(sources: Vec<BriefSource<'_>>, alert: &AlertContext) -> AdvisoryLookup {
    struct Candidate<'a> {
        rec: &'a BriefRecord,
        basis: Vec<MatchBasis>,
        stale: bool,
        live: &'a LiveBrief<'a>,
    }
    let mut found: Vec<Candidate<'_>> = Vec::new();
    for s in &sources {
        let Some(live) = &s.live else { continue };
        for (i, basis) in live.brief.find(alert) {
            let Some(rec) = live.brief.entries.get(i) else { continue };
            found.push(Candidate { rec, basis, stale: s.snapshot.is_stale(), live });
        }
    }
    // Official before unverified first of all, so a flood of chatter cannot push an official
    // record past the cap. (feed id, record id) is unique, so the order is total.
    found.sort_by(|a, b| {
        let rank = |c: &Candidate<'_>| (!c.rec.class.is_official(), c.basis.first().copied(), c.stale, c.rec.class);
        rank(a)
            .cmp(&rank(b))
            .then_with(|| b.rec.severity.cmp(&a.rec.severity))
            .then_with(|| a.live.feed.feed_id.cmp(&b.live.feed.feed_id))
            .then_with(|| a.rec.id.cmp(&b.rec.id))
    });
    let omitted = found.len().saturating_sub(MAX_ADVISORY_HITS) as u64;
    let hits = found
        .into_iter()
        .take(MAX_ADVISORY_HITS)
        .map(|c| {
            let official = c.rec.class.is_official();
            let confidence = confidence(c.live.base_confidence, c.rec.class, c.basis.first(), c.stale);
            AdvisoryContext {
                schema: ADVISORY_CONTEXT_SCHEMA,
                feed: c.live.feed.clone(),
                record_id: c.rec.id.clone(),
                class: c.rec.class,
                unverified: !official,
                known_exploited: c.rec.class == AdvisoryClass::OfficialKev,
                basis: c.basis,
                cves: c.rec.cves.iter().cloned().collect(),
                severity: c.rec.severity,
                source: c.rec.source.clone(),
                untrusted_summary: format!("{}{}", if official { "" } else { UNVERIFIED_PREFIX }, c.rec.summary),
                confidence,
                band: confidence.band(),
                freshness: c.live.freshness,
                stale: c.stale,
                retrieved_at: c.live.brief.retrieved_at,
                expires_at: c.live.brief.expires_at,
                authority: Authority::None,
            }
        })
        .collect();
    let snapshots: Vec<BriefSnapshot> = sources.into_iter().map(|s| s.snapshot).collect();
    AdvisoryLookup {
        hits,
        omitted,
        stale_snapshot: snapshots.iter().any(BriefSnapshot::is_stale),
        expired_snapshot: snapshots.iter().any(|s| s.state == FeedState::Expired),
        snapshots,
        ..AdvisoryLookup::default()
    }
}
