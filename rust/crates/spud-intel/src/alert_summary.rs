//! Offline structured and plain-text Threat Alert Summary builder.
//!
//! Combines local alert metadata, offline IP/CIDR threat-feed [`MatchContext`] hits, optional
//! offline GeoIP/ASN enrichment, and optional offline reputation metadata into one bounded,
//! operator-readable Threat Alert Summary.
//!
//! ## Hard rules
//!
//! - **100% offline.** Nothing here opens sockets, queries remote IP-reputation APIs, or leaks
//!   observed addresses outside the site.
//! - **Advice only (`Authority::None`).** Every [`ThreatAlertSummary`] carries
//!   [`Authority::None`] and [`ThreatAlertSummary::grants_authority`] is always `false`.
//! - **Honest enforcement & reply awareness.** The deterministic assessment never claims an
//!   alert is "safe to ignore because IPS blocked it" unless [`EnforcementState::Blocked`] and
//!   [`ReplyEvidence::NoReplyObserved`] were actually supplied. When IPS only detected/allowed
//!   traffic or a host reply was observed, the assessment explicitly highlights that fact.
//! - **Untrusted text sanitized/rejected.** Free-text inputs are checked with
//!   [`crate::text::is_safe_text`] so control sequences, BiDi overrides, and invisible characters
//!   cannot spoof console or text output.

#![forbid(unsafe_code)]

use crate::context::{Authority, Band, Freshness, MatchContext};
use crate::error::{IntelError, Result, codes};
use crate::text::is_safe_text;
use ipnet::IpNet;
use serde::Serialize;
use std::fmt::Write as _;
use std::net::IpAddr;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Schema identifier for [`ThreatAlertSummary`].
pub const ALERT_SUMMARY_SCHEMA: &str = "spudguard.intel.alert_summary.v1";

/// Maximum length of display strings accepted into a summary.
pub const MAX_SUMMARY_TEXT_BYTES: usize = 160;

/// Maximum number of feed matches retained in one summary card.
pub const MAX_SUMMARY_MATCHES: usize = 8;

/// Maximum number of activity tags retained in offline reputation metadata.
pub const MAX_ACTIVITY_TAGS: usize = 8;

/// Direction of observed network traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficDirection {
    /// Traffic originating outside and entering a local zone.
    Incoming,
    /// Traffic originating inside and heading outside.
    Outgoing,
    /// Traffic between internal zones or hosts.
    Lateral,
    /// Direction could not be established.
    Unknown,
}

impl TrafficDirection {
    /// Human-readable label.
    pub const fn label(self) -> &'static str {
        match self {
            TrafficDirection::Incoming => "Incoming",
            TrafficDirection::Outgoing => "Outgoing",
            TrafficDirection::Lateral => "Lateral",
            TrafficDirection::Unknown => "Unknown",
        }
    }
}

/// Whether the gateway/IPS enforced a block or only detected the event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementState {
    /// Gateway/firewall explicitly reported the packet/session as blocked or dropped.
    Blocked,
    /// Gateway IPS only detected/alerted and allowed the packet through.
    DetectedOnly,
    /// Enforcement state was not reported by the source.
    Unknown,
}

impl EnforcementState {
    /// Human-readable label.
    pub const fn label(self) -> &'static str {
        match self {
            EnforcementState::Blocked => "blocked",
            EnforcementState::DetectedOnly => "detected_only_not_blocked",
            EnforcementState::Unknown => "unknown",
        }
    }
}

/// Whether flow/sensor telemetry showed the destination host replying to the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyEvidence {
    /// Flow telemetry confirmed zero return packets from the destination host.
    NoReplyObserved,
    /// Flow telemetry observed return packets from the destination host.
    ReplyObserved,
    /// Flow telemetry was unavailable for this window.
    Unknown,
}

impl ReplyEvidence {
    /// Human-readable label.
    pub const fn label(self) -> &'static str {
        match self {
            ReplyEvidence::NoReplyObserved => "no_reply_observed",
            ReplyEvidence::ReplyObserved => "reply_observed",
            ReplyEvidence::Unknown => "unknown",
        }
    }
}

/// Declared exposure class of the destination asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureClass {
    /// Intentionally WAN-facing service inside a segmented DMZ (e.g. game server).
    PublicServiceDmz,
    /// Internal-only host that should not receive unsolicited WAN traffic.
    InternalOnly,
    /// Asset exposure class was not declared.
    Unknown,
}

/// Offline GeoIP / ASN metadata supplied from local MaxMind/DB-IP databases.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OfflineGeoAsn {
    /// Human-readable location string (e.g. `"Example City, EX"`).
    pub location: Option<String>,
    /// Autonomous system number (`AS64496`, etc.).
    pub asn: Option<u32>,
    /// Autonomous system organization / ISP name.
    pub isp_owner: Option<String>,
    /// Announced or matched prefix covering the peer.
    pub network: Option<IpNet>,
    /// Coarse usage classification (e.g. `"Data Center / Hosting"`).
    pub usage_type: Option<String>,
}

/// Offline reputation metadata from a locally staged, reviewed reputation snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OfflineReputation {
    /// Local feed/source label (e.g. `"cins-army"` or `"local-abuse-snapshot"`).
    pub source_label: String,
    /// Confidence score `0..=100` reported by the offline snapshot.
    pub confidence_pct: u8,
    /// Total report count if present in the offline snapshot.
    pub report_count: Option<u64>,
    /// Distinct reporter count if present in the offline snapshot.
    pub reporter_count: Option<u64>,
    /// Bounded list of observed activity categories (e.g. `"port_scanning"`, `"ssh_brute_force"`).
    pub activities: Vec<String>,
}

/// Input bundle for building a [`ThreatAlertSummary`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertSummaryInput {
    /// Observed event timestamp (unix seconds UTC).
    pub observed_at_unix: i64,
    /// Rule or IPS signature description.
    pub signature: String,
    /// Optional numeric/string signature ID (e.g. `"2403496"`).
    pub signature_id: Option<String>,
    /// Observed traffic direction.
    pub direction: TrafficDirection,
    /// Optional destination zone label (e.g. `"Game Servers DMZ"`).
    pub target_zone: Option<String>,
    /// Remote peer IP address.
    pub source_ip: IpAddr,
    /// Optional remote source port.
    pub source_port: Option<u16>,
    /// Destination host IP address.
    pub destination_ip: IpAddr,
    /// Optional destination port.
    pub destination_port: Option<u16>,
    /// Optional transport protocol token (e.g. `"udp"`, `"tcp"`).
    pub protocol: Option<String>,
    /// Optional destination hostname/label.
    pub destination_host: Option<String>,
    /// Optional destination MAC address (`aa:bb:cc:dd:ee:ff`).
    pub destination_mac: Option<String>,
    /// Declared exposure class of the destination host.
    pub exposure: ExposureClass,
    /// Gateway/IPS enforcement state observed for this alert.
    pub enforcement: EnforcementState,
    /// Whether destination return packets were observed in flow telemetry.
    pub reply_evidence: ReplyEvidence,
    /// Offline GeoIP/ASN metadata if available locally.
    pub geo_asn: Option<OfflineGeoAsn>,
    /// Offline reputation snapshot metadata if available locally.
    pub reputation: Option<OfflineReputation>,
    /// Offline `spud-intel` IP/CIDR matches for `source_ip`.
    pub intel_matches: Vec<MatchContext>,
}

/// Condensed offline feed hit embedded inside [`ThreatAlertSummary`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SummaryFeedHit {
    /// Feed identifier.
    pub feed_id: String,
    /// Listed network prefix.
    pub network: String,
    /// Confidence score `0..=100`.
    pub confidence: u8,
    /// Confidence band.
    pub band: Band,
    /// Snapshot freshness at lookup time.
    pub freshness: Freshness,
    /// True if a reviewed false-positive exception annotated this hit.
    pub excepted: bool,
}

/// Deterministic, bounded offline Threat Alert Summary card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ThreatAlertSummary {
    /// Always [`ALERT_SUMMARY_SCHEMA`].
    pub schema: &'static str,
    /// Event timestamp formatted in RFC 3339 UTC.
    pub observed_at_utc: String,
    /// Rule or signature description.
    pub signature: String,
    /// Optional signature identifier.
    pub signature_id: Option<String>,
    /// Traffic direction.
    pub direction: TrafficDirection,
    /// Optional destination zone.
    pub target_zone: Option<String>,
    /// Remote peer address.
    pub source_ip: IpAddr,
    /// Optional remote source port.
    pub source_port: Option<u16>,
    /// Destination host address.
    pub destination_ip: IpAddr,
    /// Optional destination port.
    pub destination_port: Option<u16>,
    /// Optional transport protocol.
    pub protocol: Option<String>,
    /// Optional destination host label.
    pub destination_host: Option<String>,
    /// Optional destination MAC address.
    pub destination_mac: Option<String>,
    /// Declared destination exposure class.
    pub exposure: ExposureClass,
    /// Observed gateway/IPS enforcement state.
    pub enforcement: EnforcementState,
    /// Observed destination reply evidence.
    pub reply_evidence: ReplyEvidence,
    /// Offline GeoIP/ASN details when configured locally.
    pub geo_asn: Option<OfflineGeoAsn>,
    /// Offline reputation details when configured locally.
    pub reputation: Option<OfflineReputation>,
    /// Bounded list of offline `spud-intel` feed matches.
    pub feed_hits: Vec<SummaryFeedHit>,
    /// Deterministic plain-English assessment grounded in actual observed evidence.
    pub assessment: String,
    /// Always [`Authority::None`].
    pub authority: Authority,
}

impl ThreatAlertSummary {
    /// Build and strictly validate an offline Threat Alert Summary.
    pub fn build(input: AlertSummaryInput) -> Result<Self> {
        let dt = OffsetDateTime::from_unix_timestamp(input.observed_at_unix)
            .map_err(|_| IntelError::rejected(codes::BAD_OBSERVATION))?;
        let observed_at_utc = dt
            .format(&Rfc3339)
            .map_err(|_| IntelError::rejected(codes::BAD_OBSERVATION))?;

        check_text(&input.signature)?;
        check_opt_text(input.signature_id.as_deref())?;
        check_opt_text(input.target_zone.as_deref())?;
        check_opt_text(input.protocol.as_deref())?;
        check_opt_text(input.destination_host.as_deref())?;
        if let Some(mac) = input.destination_mac.as_deref()
            && !is_mac_text(mac)
        {
            return Err(IntelError::rejected(codes::BAD_OBSERVATION));
        }
        if let Some(geo) = &input.geo_asn {
            check_opt_text(geo.location.as_deref())?;
            check_opt_text(geo.isp_owner.as_deref())?;
            check_opt_text(geo.usage_type.as_deref())?;
        }
        if let Some(rep) = &input.reputation {
            check_text(&rep.source_label)?;
            if rep.confidence_pct > 100 || rep.activities.len() > MAX_ACTIVITY_TAGS {
                return Err(IntelError::rejected(codes::BAD_OBSERVATION));
            }
            for act in &rep.activities {
                check_text(act)?;
            }
        }

        let feed_hits: Vec<SummaryFeedHit> = input
            .intel_matches
            .iter()
            .take(MAX_SUMMARY_MATCHES)
            .map(|m| SummaryFeedHit {
                feed_id: m.feed.feed_id.clone(),
                network: m.network.clone(),
                confidence: m.confidence.value(),
                band: m.band,
                freshness: m.freshness,
                excepted: m.exception.is_some(),
            })
            .collect();

        let has_reputation_hit = !feed_hits.is_empty()
            || input.reputation.as_ref().is_some_and(|r| r.confidence_pct >= 70);

        let assessment = build_assessment(
            has_reputation_hit,
            input.exposure,
            input.enforcement,
            input.reply_evidence,
            input.destination_port,
        );

        Ok(Self {
            schema: ALERT_SUMMARY_SCHEMA,
            observed_at_utc,
            signature: input.signature,
            signature_id: input.signature_id,
            direction: input.direction,
            target_zone: input.target_zone,
            source_ip: input.source_ip,
            source_port: input.source_port,
            destination_ip: input.destination_ip,
            destination_port: input.destination_port,
            protocol: input.protocol,
            destination_host: input.destination_host,
            destination_mac: input.destination_mac,
            exposure: input.exposure,
            enforcement: input.enforcement,
            reply_evidence: input.reply_evidence,
            geo_asn: input.geo_asn,
            reputation: input.reputation,
            feed_hits,
            assessment,
            authority: Authority::None,
        })
    }

    /// A threat summary never authorizes containment or firewall changes.
    pub const fn grants_authority(&self) -> bool {
        false
    }

    /// Render a clean, operator-readable plain-text Threat Alert Summary card.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Threat Alert Summary — {}", self.source_ip);
        let _ = writeln!(out, "--------------------------------------------------");
        let _ = writeln!(out, "Date/Time:      {}", self.observed_at_utc);
        match &self.signature_id {
            Some(id) => {
                let _ = writeln!(out, "Signature:      {} (ID: {id})", self.signature);
            }
            None => {
                let _ = writeln!(out, "Signature:      {}", self.signature);
            }
        }
        match &self.target_zone {
            Some(zone) => {
                let _ = writeln!(out, "Direction:      {} -> {zone}", self.direction.label());
            }
            None => {
                let _ = writeln!(out, "Direction:      {}", self.direction.label());
            }
        }
        match self.source_port {
            Some(port) => {
                let _ = writeln!(out, "Source:         {} (Port {port})", self.source_ip);
            }
            None => {
                let _ = writeln!(out, "Source:         {}", self.source_ip);
            }
        }

        let dst_host = self.destination_host.as_deref().unwrap_or("unknown");
        let dst_port_part = match (self.destination_port, self.protocol.as_deref()) {
            (Some(p), Some(proto)) => format!(":{p}/{proto}"),
            (Some(p), None) => format!(":{p}"),
            (None, _) => String::new(),
        };
        match &self.destination_mac {
            Some(mac) => {
                let _ = writeln!(
                    out,
                    "Destination:    {dst_host} ({}{dst_port_part} | MAC: {mac})",
                    self.destination_ip
                );
            }
            None => {
                let _ = writeln!(out, "Destination:    {dst_host} ({}{dst_port_part})", self.destination_ip);
            }
        }
        let _ = writeln!(
            out,
            "Enforcement:    {} | Reply: {}",
            self.enforcement.label(),
            self.reply_evidence.label()
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "IP Intelligence (Offline)");

        let location = self
            .geo_asn
            .as_ref()
            .and_then(|g| g.location.as_deref())
            .unwrap_or("unknown");
        let _ = writeln!(out, "- Location:     {location}");

        let isp_line = match &self.geo_asn {
            Some(g) => match (&g.isp_owner, g.asn) {
                (Some(isp), Some(asn)) => format!("{isp} (AS{asn})"),
                (Some(isp), None) => isp.clone(),
                (None, Some(asn)) => format!("AS{asn}"),
                (None, None) => "unknown".into(),
            },
            None => "unknown".into(),
        };
        let _ = writeln!(out, "- ISP / Owner:  {isp_line}");

        let network = self
            .geo_asn
            .as_ref()
            .and_then(|g| g.network.map(|n| n.to_string()))
            .or_else(|| self.feed_hits.first().map(|h| h.network.clone()))
            .unwrap_or_else(|| "unknown".into());
        let _ = writeln!(out, "- Network:      {network}");

        let usage = self
            .geo_asn
            .as_ref()
            .and_then(|g| g.usage_type.as_deref())
            .unwrap_or("unknown");
        let _ = writeln!(out, "- Usage Type:   {usage}");

        match &self.reputation {
            Some(rep) => {
                let counts = match (rep.report_count, rep.reporter_count) {
                    (Some(r), Some(u)) => format!(" ({r} reports from {u} reporters)"),
                    (Some(r), None) => format!(" ({r} reports)"),
                    _ => String::new(),
                };
                let _ = writeln!(
                    out,
                    "- Reputation:   {}% on {}{counts}",
                    rep.confidence_pct, rep.source_label
                );
                if !rep.activities.is_empty() {
                    let _ = writeln!(out, "- Activity:     {}", rep.activities.join(", "));
                }
            }
            None if !self.feed_hits.is_empty() => {
                let hits: Vec<String> = self
                    .feed_hits
                    .iter()
                    .map(|h| format!("{} ({}%, {:?})", h.feed_id, h.confidence, h.freshness))
                    .collect();
                let _ = writeln!(out, "- Reputation:   local intel hits: {}", hits.join("; "));
            }
            None => {
                let _ = writeln!(out, "- Reputation:   unknown (no offline match)");
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "Assessment:");
        let _ = writeln!(out, "{}", self.assessment);
        out
    }
}

fn build_assessment(
    has_reputation_hit: bool,
    exposure: ExposureClass,
    enforcement: EnforcementState,
    reply: ReplyEvidence,
    dst_port: Option<u16>,
) -> String {
    let port_note = match dst_port {
        Some(p) => format!(" on port {p}"),
        None => String::new(),
    };
    let actor = if has_reputation_hit {
        "Known poor-reputation external source"
    } else {
        "External source without local reputation match"
    };

    match (exposure, enforcement, reply) {
        (ExposureClass::PublicServiceDmz, EnforcementState::Blocked, ReplyEvidence::NoReplyObserved) => {
            format!(
                "{actor} probing a WAN-facing DMZ service{port_note}. Gateway blocked the traffic \
                 and flow telemetry confirmed no host reply; routine background scan noise."
            )
        }
        (ExposureClass::PublicServiceDmz, EnforcementState::Blocked, _) => {
            format!(
                "{actor} probing a WAN-facing DMZ service{port_note}. Gateway reported traffic \
                 blocked; confirm flow telemetry shows no unintended replies and only required ports are forwarded."
            )
        }
        (ExposureClass::PublicServiceDmz, EnforcementState::DetectedOnly, ReplyEvidence::ReplyObserved) => {
            format!(
                "{actor} reached a WAN-facing DMZ service{port_note} (IPS detected-only, NOT blocked) \
                 and the host sent return traffic. Verify only intended game/service ports are open, \
                 host firewall drops management ports, and sensor logs show no follow-on activity."
            )
        }
        (ExposureClass::PublicServiceDmz, EnforcementState::DetectedOnly, _) => {
            format!(
                "{actor} reached a WAN-facing DMZ service{port_note} (IPS detected-only, NOT blocked). \
                 Do not assume blocking: verify whether the host replied and confirm only required ports are forwarded."
            )
        }
        (ExposureClass::InternalOnly, _, ReplyEvidence::ReplyObserved) => {
            format!(
                "{actor} reached an internal-only host{port_note} and a reply was observed. \
                 Investigate exposed port forwards, firewall policy, and host sensor telemetry promptly."
            )
        }
        (ExposureClass::InternalOnly, EnforcementState::Blocked, _) => {
            format!(
                "{actor} attempted to reach an internal-only host{port_note} and was blocked at the gateway. \
                 Verify no unintended port forward targets this host."
            )
        }
        _ => {
            format!(
                "{actor}{port_note}. Enforcement ({}) and reply status ({}) do not confirm a clean block; \
                 verify gateway IPS blocking, forwarded ports, and destination host sensor telemetry.",
                enforcement.label(),
                reply.label()
            )
        }
    }
}

fn check_text(s: &str) -> Result<()> {
    if !is_safe_text(s, MAX_SUMMARY_TEXT_BYTES) {
        return Err(IntelError::rejected(codes::BAD_OBSERVATION));
    }
    Ok(())
}

fn check_opt_text(s: Option<&str>) -> Result<()> {
    match s {
        Some(v) => check_text(v),
        None => Ok(()),
    }
}

fn is_mac_text(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    bytes.iter().enumerate().all(|(i, &b)| {
        if i % 3 == 2 {
            b == b':'
        } else {
            b.is_ascii_hexdigit()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{AddrRole, Confidence, FeedRef, Observation, ScopeClass};

    fn sample_match() -> MatchContext {
        MatchContext {
            schema: crate::context::MATCH_SCHEMA,
            feed: FeedRef {
                feed_id: "cins-army".into(),
                source: "cinsscore".into(),
                version: "2026-12-26".into(),
                sha256: "a".repeat(64),
                published_at: 1_798_300_000,
                generation: 1,
            },
            entry_id: "e1".into(),
            network: "198.51.100.0/24".into(),
            prefix_len: 24,
            scope: ScopeClass::Narrow,
            shared_hosting: true,
            confidence: Confidence::new(85),
            band: Band::High,
            freshness: Freshness::Fresh,
            observed: Observation::new(
                AddrRole::Source,
                "198.51.100.62".parse().unwrap(),
                1_798_313_102,
                1_798_313_102,
                "unifi",
                None,
            )
            .unwrap(),
            exception: None,
            authority: Authority::None,
        }
    }

    #[test]
    fn renders_detected_only_dmz_with_reply_honestly() {
        let summary = ThreatAlertSummary::build(AlertSummaryInput {
            observed_at_unix: 1_798_313_102,
            signature: "ET CINS Active Threat Intelligence Poor Reputation IP".into(),
            signature_id: Some("2403496".into()),
            direction: TrafficDirection::Incoming,
            target_zone: Some("Game Servers DMZ".into()),
            source_ip: "198.51.100.62".parse().unwrap(),
            source_port: Some(53643),
            destination_ip: "192.0.2.223".parse().unwrap(),
            destination_port: Some(8211),
            protocol: Some("udp".into()),
            destination_host: Some("example-dmz-01".into()),
            destination_mac: Some("02:00:5e:00:53:01".into()),
            exposure: ExposureClass::PublicServiceDmz,
            enforcement: EnforcementState::DetectedOnly,
            reply_evidence: ReplyEvidence::ReplyObserved,
            geo_asn: Some(OfflineGeoAsn {
                location: Some("Example City, EX, US".into()),
                asn: Some(64496),
                isp_owner: Some("Example Cloud Transit".into()),
                network: Some("198.51.100.0/24".parse().unwrap()),
                usage_type: Some("Data Center / Web Hosting".into()),
            }),
            reputation: Some(OfflineReputation {
                source_label: "local-reputation-snapshot".into(),
                confidence_pct: 100,
                report_count: Some(1200),
                reporter_count: Some(95),
                activities: vec!["automated port scanning".into(), "ssh brute-forcing".into()],
            }),
            intel_matches: vec![sample_match()],
        })
        .unwrap();

        assert_eq!(summary.authority, Authority::None);
        assert!(!summary.grants_authority());
        let text = summary.render_text();
        assert!(text.contains("Threat Alert Summary — 198.51.100.62"));
        assert!(text.contains("2403496"));
        assert!(text.contains("Example Cloud Transit (AS64496)"));
        assert!(text.contains("detected_only_not_blocked"));
        assert!(text.contains("NOT blocked"));
        assert!(text.contains("return traffic"));
    }

    #[test]
    fn renders_blocked_no_reply_and_handles_missing_enrichment() {
        let summary = ThreatAlertSummary::build(AlertSummaryInput {
            observed_at_unix: 1_798_313_102,
            signature: "Poor Reputation IP".into(),
            signature_id: None,
            direction: TrafficDirection::Incoming,
            target_zone: None,
            source_ip: "203.0.113.9".parse().unwrap(),
            source_port: None,
            destination_ip: "192.0.2.10".parse().unwrap(),
            destination_port: None,
            protocol: None,
            destination_host: None,
            destination_mac: None,
            exposure: ExposureClass::PublicServiceDmz,
            enforcement: EnforcementState::Blocked,
            reply_evidence: ReplyEvidence::NoReplyObserved,
            geo_asn: None,
            reputation: None,
            intel_matches: vec![sample_match()],
        })
        .unwrap();
        let text = summary.render_text();
        assert!(text.contains("- Location:     unknown"));
        assert!(text.contains("- ISP / Owner:  unknown"));
        assert!(text.contains("routine background scan noise"));
    }

    #[test]
    fn rejects_bidi_control_chars_and_bad_mac() {
        let bad = AlertSummaryInput {
            observed_at_unix: 1_798_313_102,
            signature: "Bad\u{202e}Sig".into(),
            signature_id: None,
            direction: TrafficDirection::Incoming,
            target_zone: None,
            source_ip: "203.0.113.9".parse().unwrap(),
            source_port: None,
            destination_ip: "192.0.2.10".parse().unwrap(),
            destination_port: None,
            protocol: None,
            destination_host: None,
            destination_mac: None,
            exposure: ExposureClass::Unknown,
            enforcement: EnforcementState::Unknown,
            reply_evidence: ReplyEvidence::Unknown,
            geo_asn: None,
            reputation: None,
            intel_matches: Vec::new(),
        };
        assert!(ThreatAlertSummary::build(bad).is_err());

        let bad_mac = AlertSummaryInput {
            observed_at_unix: 1_798_313_102,
            signature: "Clean Sig".into(),
            signature_id: None,
            direction: TrafficDirection::Incoming,
            target_zone: None,
            source_ip: "203.0.113.9".parse().unwrap(),
            source_port: None,
            destination_ip: "192.0.2.10".parse().unwrap(),
            destination_port: None,
            protocol: None,
            destination_host: None,
            destination_mac: Some("not-a-mac".into()),
            exposure: ExposureClass::Unknown,
            enforcement: EnforcementState::Unknown,
            reply_evidence: ReplyEvidence::Unknown,
            geo_asn: None,
            reputation: None,
            intel_matches: Vec::new(),
        };
        assert!(ThreatAlertSummary::build(bad_mac).is_err());
    }
}
