//! Typed match context for consumers (flow, detect, inventory).
//!
//! Every type here is **advice**: a match is evidence to investigate, carries
//! [`Authority::None`], and never grants permission to block, quarantine, patch or
//! change anything. Feed-derived strings are untrusted display data.

use crate::error::{IntelError, Result, codes};
use crate::kev::RansomwareUse;
use crate::limits::*;
use crate::text::is_token;
use crate::threat_brief::{AdvisoryLookup, AlertContext};
use ipnet::IpNet;
use serde::Serialize;
use std::net::IpAddr;

/// Schema string carried by [`MatchContext`] when sent across a crate boundary.
pub const MATCH_SCHEMA: &str = "spudguard.intel.match.v1";
/// Schema string carried by [`KevContext`].
pub const KEV_SCHEMA: &str = "spudguard.intel.kev.v1";

/// What authority a match carries. There is exactly one answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Authority {
    /// No authority: detection and advice only.
    None,
}

/// Snapshot freshness at lookup time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    /// Within the manifest's maximum age.
    Fresh,
    /// Within the expiry window but old or a last-known-good fallback. Use with reduced confidence.
    Stale,
}

/// Coarse confidence band.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Band {
    /// Below 40.
    Low,
    /// 40..=69.
    Medium,
    /// 70 and above.
    High,
}

/// Confidence 0..=100.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct Confidence(u8);

impl Confidence {
    /// Clamp to 0..=100.
    pub fn new(v: u8) -> Self {
        Confidence(v.min(100))
    }
    /// The numeric value.
    pub fn value(self) -> u8 {
        self.0
    }
    /// The band.
    pub fn band(self) -> Band {
        match self.0 {
            70..=100 => Band::High,
            40..=69 => Band::Medium,
            _ => Band::Low,
        }
    }
}

/// How specific the listed network is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeClass {
    /// A single address.
    Host,
    /// A small block (IPv4 /24../31, IPv6 /64../127).
    Narrow,
    /// A broad block (IPv4 /16../23, IPv6 /32../63).
    Broad,
    /// A very broad block (shorter than IPv4 /16 or IPv6 /32).
    VeryBroad,
}

/// Classify a network.
pub fn scope_class(net: &IpNet) -> ScopeClass {
    let len = net.prefix_len();
    match net {
        IpNet::V4(_) => match len {
            32 => ScopeClass::Host,
            24..=31 => ScopeClass::Narrow,
            16..=23 => ScopeClass::Broad,
            _ => ScopeClass::VeryBroad,
        },
        IpNet::V6(_) => match len {
            128 => ScopeClass::Host,
            64..=127 => ScopeClass::Narrow,
            32..=63 => ScopeClass::Broad,
            _ => ScopeClass::VeryBroad,
        },
    }
}

/// Confidence for an IP/CIDR match: base confidence, lowered for broad networks and
/// shared-hosting addresses, capped low when the snapshot is stale or an exception applies.
pub fn ip_confidence(base: u8, class: ScopeClass, shared_hosting: bool, freshness: Freshness, excepted: bool) -> Confidence {
    let scope_penalty = match class {
        ScopeClass::Host => 0,
        ScopeClass::Narrow => 10,
        ScopeClass::Broad => 30,
        ScopeClass::VeryBroad => 50,
    };
    let shared_penalty = if shared_hosting { 25 } else { 0 };
    let mut v = base.min(100).saturating_sub(scope_penalty).saturating_sub(shared_penalty).max(1);
    if freshness == Freshness::Stale {
        v = v.min(30);
    }
    if excepted {
        v = v.min(10);
    }
    Confidence::new(v)
}

/// Which feed and snapshot produced a context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FeedRef {
    /// Feed identifier.
    pub feed_id: String,
    /// Upstream source name.
    pub source: String,
    /// Upstream version label.
    pub version: String,
    /// sha256 of the snapshot body.
    pub sha256: String,
    /// Source-claimed publication time.
    pub published_at: i64,
    /// Local generation number.
    pub generation: u64,
}

/// Role of the observed address in the event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddrRole {
    /// Source address.
    Source,
    /// Destination address.
    Destination,
    /// Another role (for example a resolved answer).
    Other,
}

/// Transport tuple details, when the sensor has them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct FlowTuple {
    /// IP protocol number.
    pub protocol: u8,
    /// Source port.
    pub src_port: Option<u16>,
    /// Destination port.
    pub dst_port: Option<u16>,
}

/// An address observed by a sensor, with the source that reported it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Observation {
    /// Role of `address` in the event.
    pub role: AddrRole,
    /// The observed address.
    pub address: IpAddr,
    /// First time the sensor saw it (unix seconds).
    pub first_seen: i64,
    /// Last time the sensor saw it (unix seconds).
    pub last_seen: i64,
    /// Reporting sensor or stream label (token).
    pub source: String,
    /// Transport tuple, if known.
    pub tuple: Option<FlowTuple>,
}

impl Observation {
    /// Build and validate an observation.
    pub fn new(
        role: AddrRole,
        address: IpAddr,
        first_seen: i64,
        last_seen: i64,
        source: &str,
        tuple: Option<FlowTuple>,
    ) -> Result<Self> {
        if first_seen < 0 || last_seen < first_seen || !is_token(source, MAX_TOKEN_BYTES) {
            return Err(IntelError::rejected(codes::BAD_OBSERVATION));
        }
        Ok(Observation { role, address, first_seen, last_seen, source: source.to_owned(), tuple })
    }
}

/// A scoped, reviewed false-positive exception for one exact listed network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exception {
    pub(crate) receipt_id: String,
    pub(crate) feed_id: String,
    pub(crate) net: IpNet,
    pub(crate) created_at: i64,
    pub(crate) expires_at: i64,
}

impl Exception {
    /// Build an exception. It must name a reviewed receipt, an exact listed network and
    /// an expiry no more than 90 days after `created_at`, before which it is not in force. It
    /// never covers a whole feed.
    pub fn new(receipt_id: &str, feed_id: &str, net: IpNet, created_at: i64, expires_at: i64) -> Result<Self> {
        let ok = is_token(receipt_id, MAX_TOKEN_BYTES)
            && is_token(feed_id, MAX_TOKEN_BYTES)
            && created_at >= 0
            && expires_at > created_at
            && expires_at - created_at <= MAX_EXCEPTION_SECS
            && net.trunc() == net
            && net.prefix_len() != 0;
        if !ok {
            return Err(IntelError::rejected(codes::BAD_EXCEPTION));
        }
        Ok(Exception { receipt_id: receipt_id.to_owned(), feed_id: feed_id.to_owned(), net, created_at, expires_at })
    }
}

/// The exception that annotated a match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExceptionRef {
    /// Reviewed receipt identifier.
    pub receipt_id: String,
    /// When the exception lapses.
    pub expires_at: i64,
}

/// An IP/CIDR feed match. Consumers must treat it as context for investigation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MatchContext {
    /// Always [`MATCH_SCHEMA`].
    pub schema: &'static str,
    /// Producing snapshot.
    pub feed: FeedRef,
    /// Feed entry identifier.
    pub entry_id: String,
    /// The listed network.
    pub network: String,
    /// Prefix length of the listed network.
    pub prefix_len: u8,
    /// How specific the listing is.
    pub scope: ScopeClass,
    /// The listing was flagged as a shared-hosting address.
    pub shared_hosting: bool,
    /// Confidence 0..=100.
    pub confidence: Confidence,
    /// Confidence band.
    pub band: Band,
    /// Snapshot freshness at lookup time.
    pub freshness: Freshness,
    /// The observation that matched.
    pub observed: Observation,
    /// A reviewed exception annotated this match. The match is **kept**, never erased.
    pub exception: Option<ExceptionRef>,
    /// Always [`Authority::None`].
    pub authority: Authority,
}

impl MatchContext {
    /// A match never authorises an action.
    pub const fn grants_authority(&self) -> bool {
        false
    }

    /// Convert to a `spud_proto::Value` payload (the crate-boundary form).
    pub fn to_value(&self) -> Result<spud_proto::Value> {
        spud_proto::to_value(self).map_err(|e| IntelError::Json(e.code()))
    }
}

/// A KEV catalogue hit for a CVE id. It says "known exploited somewhere", not "vulnerable here".
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KevContext {
    /// Always [`KEV_SCHEMA`].
    pub schema: &'static str,
    /// Producing snapshot.
    pub feed: FeedRef,
    /// Catalogue version label.
    pub catalog_version: String,
    /// CVE id.
    pub cve: String,
    /// Vendor or project (untrusted display text).
    pub vendor: String,
    /// Product (untrusted display text).
    pub product: String,
    /// Date added (unix seconds).
    pub date_added: i64,
    /// Remediation due date (unix seconds).
    pub due_date: Option<i64>,
    /// Ransomware use flag.
    pub ransomware: RansomwareUse,
    /// Snapshot freshness at lookup time.
    pub freshness: Freshness,
    /// Always [`Authority::None`].
    pub authority: Authority,
}

impl KevContext {
    /// A KEV hit never authorises an action.
    pub const fn grants_authority(&self) -> bool {
        false
    }

    /// Convert to a `spud_proto::Value` payload.
    pub fn to_value(&self) -> Result<spud_proto::Value> {
        spud_proto::to_value(self).map_err(|e| IntelError::Json(e.code()))
    }
}

/// What flow and detect code against. Implemented by the engine; tests supply doubles.
pub trait IntelLookup {
    /// Feed matches for an observed address. Empty when intelligence is disabled.
    fn match_ip(&self, obs: &Observation, now: i64) -> Vec<MatchContext>;
    /// KEV hits for a CVE id.
    fn kev(&self, cve: &str, now: i64) -> Vec<KevContext>;
    /// Threat-brief context for a local alert. A lookup without briefs consults none, and says
    /// so with an empty [`AdvisoryLookup::snapshots`].
    fn advisories(&self, _alert: &AlertContext, _now: i64) -> AdvisoryLookup {
        AdvisoryLookup::default()
    }
}

/// A lookup that never matches: the behaviour when intelligence is off.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoIntel;

impl IntelLookup for NoIntel {
    fn match_ip(&self, _obs: &Observation, _now: i64) -> Vec<MatchContext> {
        Vec::new()
    }
    fn kev(&self, _cve: &str, _now: i64) -> Vec<KevContext> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn test_broad_cidrs_lower_confidence_monotonically() {
        let f = Freshness::Fresh;
        let host = ip_confidence(80, scope_class(&net("8.8.4.4/32")), false, f, false);
        let narrow = ip_confidence(80, scope_class(&net("8.8.4.0/24")), false, f, false);
        let broad = ip_confidence(80, scope_class(&net("8.8.0.0/16")), false, f, false);
        let very = ip_confidence(80, scope_class(&net("8.0.0.0/8")), false, f, false);
        assert!(host > narrow && narrow > broad && broad > very);
        assert_eq!((host.band(), narrow.band(), broad.band(), very.band()), (Band::High, Band::High, Band::Medium, Band::Low));
    }

    #[test]
    fn test_scope_classes_v6() {
        assert_eq!(scope_class(&net("2606:4700::1/128")), ScopeClass::Host);
        assert_eq!(scope_class(&net("2606:4700::/64")), ScopeClass::Narrow);
        assert_eq!(scope_class(&net("2606:4700::/48")), ScopeClass::Broad);
        assert_eq!(scope_class(&net("2606::/16")), ScopeClass::VeryBroad);
    }

    #[test]
    fn test_shared_hosting_stale_and_exception_reduce_confidence() {
        let c = |shared, f, ex| ip_confidence(80, ScopeClass::Host, shared, f, ex);
        assert_eq!(c(false, Freshness::Fresh, false).value(), 80);
        assert_eq!(c(true, Freshness::Fresh, false).value(), 55);
        assert_eq!(c(false, Freshness::Stale, false).value(), 30);
        assert_eq!(c(false, Freshness::Fresh, true).value(), 10);
        assert!(ip_confidence(1, ScopeClass::VeryBroad, true, Freshness::Stale, true).value() >= 1);
        assert_eq!(Confidence::new(250).value(), 100);
    }

    #[test]
    fn test_observation_validation() {
        let a: IpAddr = "8.8.4.4".parse().unwrap();
        assert!(Observation::new(AddrRole::Source, a, 5, 4, "flow", None).is_err());
        assert!(Observation::new(AddrRole::Source, a, -1, 4, "flow", None).is_err());
        assert!(Observation::new(AddrRole::Source, a, 1, 4, "bad source!", None).is_err());
        assert!(Observation::new(AddrRole::Source, a, 1, 4, "flow", None).is_ok());
    }

    #[test]
    fn test_exception_must_be_exact_scoped_and_expiring() {
        let n = net("8.8.4.0/24");
        assert!(Exception::new("rcpt-1", "f1", n, 100, 200).is_ok());
        assert!(Exception::new("rcpt-1", "f1", n, 100, 100).is_err(), "must expire after creation");
        assert!(Exception::new("rcpt-1", "f1", n, 0, MAX_EXCEPTION_SECS + 1).is_err(), "long exceptions refused");
        assert!(Exception::new("rcpt-1", "f1", net("0.0.0.0/0"), 100, 200).is_err(), "no blanket exception");
        assert!(Exception::new("bad receipt", "f1", n, 100, 200).is_err());
        assert!(Exception::new("rcpt-1", "f1", net("8.8.4.1/24"), 100, 200).is_err());
    }

    #[test]
    fn test_no_intel_never_matches() {
        let a: IpAddr = "8.8.4.4".parse().unwrap();
        let obs = Observation::new(AddrRole::Destination, a, 1, 2, "flow", None).unwrap();
        assert!(NoIntel.match_ip(&obs, 10).is_empty());
        assert!(NoIntel.kev("CVE-2099-0001", 10).is_empty());
    }
}
