//! Promotion of `Outcome::Now` playbook escalations into bounded, high-priority operator
//! escalation alerts carrying offline [`spud_intel::alert_summary::ThreatAlertSummary`] cards.
//!
//! ## Hard rules
//!
//! - **Advice & notification only.** Nothing here executes blocks or firewall mutations;
//!   [`spud_intel::alert_summary::ThreatAlertSummary::grants_authority`] is always `false`.
//! - **100% offline.** Uses only the local case event, [`crate::flow_reply::FlowPairObservation`],
//!   and offline [`crate::site::GeoIp`] metadata.
//! - **Honest enforcement & reply reporting.** Never claims an IPS alert was blocked unless the
//!   source event explicitly reported `action == "blocked"`, and reports `reply_observed` whenever
//!   flow summaries saw return traffic from the destination host.

#![forbid(unsafe_code)]

use crate::flow_reply::FlowPairObservation;
use crate::playbook::{Answer, Case, Outcome, Verdict, Zone};
use crate::site::GeoIp;
use crate::{Error, Result};
use spud_intel::alert_summary::{
    AlertSummaryInput, EnforcementState, ExposureClass, OfflineGeoAsn, ReplyEvidence,
    ThreatAlertSummary, TrafficDirection,
};
use spud_proto::{Map, Value, types::Timestamp};
use spud_store::rusqlite::{Connection, params};
use std::net::{IpAddr, Ipv4Addr};

/// Additive table in the hot queue holding `Outcome::Now` escalation alerts and offline
/// Threat Alert Summary cards for console and FXBot proactive notification bridges.
pub(crate) const SCHEMA: &str =
    "CREATE TABLE IF NOT EXISTS manager_playbook_escalations(\
     case_id TEXT PRIMARY KEY, \
     at REAL NOT NULL, \
     day INTEGER NOT NULL, \
     playbook TEXT NOT NULL, \
     severity TEXT NOT NULL, \
     enforcement TEXT NOT NULL, \
     reply_evidence TEXT NOT NULL, \
     proposed_action TEXT, \
     summary_json TEXT NOT NULL, \
     summary_text TEXT NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_playbook_escalations_at ON manager_playbook_escalations(at);";

/// Maximum escalation alert rows retained in the hot queue.
pub const MAX_ESCALATION_ROWS: i64 = 512;

/// One promoted `Outcome::Now` escalation alert ready for FXBot / console notification bridges.
#[derive(Clone, Debug, PartialEq)]
pub struct EscalationRecord {
    /// Case identifier (`event_id`).
    pub case_id: String,
    /// Recording time, Unix seconds.
    pub at: f64,
    /// UTC day number (`at / 86400`).
    pub day: i64,
    /// Playbook identifier that escalated this case.
    pub playbook: String,
    /// Promoted operator severity (`"high"` or `"critical"`).
    pub severity: String,
    /// Gateway/IPS enforcement state (`blocked`, `detected_only_not_blocked`, or `unknown`).
    pub enforcement: String,
    /// Observed destination host reply status (`reply_observed`, `no_reply_observed`, or `unknown`).
    pub reply_evidence: String,
    /// Optional proposed action verb (e.g. `pause_game_forward`, `block_indicator`).
    pub proposed_action: Option<String>,
    /// Canonical JSON serialization of [`ThreatAlertSummary`].
    pub summary_json: String,
    /// Plain-text operator Threat Alert Summary card.
    pub summary_text: String,
}

/// Inputs for constructing an [`EscalationRecord`] from a playbook evaluation.
pub(crate) struct EscalationInput<'a> {
    pub case: &'a Case<'a>,
    pub verdict: &'a Verdict,
    pub event: &'a Map,
    pub flow_obs: Option<FlowPairObservation>,
    pub geoip: &'a GeoIp,
    pub proposed_action: Option<String>,
    pub day: i64,
    pub now: Timestamp,
}

/// Build an [`EscalationRecord`] when `verdict.outcome == Outcome::Now`; returns `None` for
/// `Daily` or `CloseRoutine` verdicts.
pub(crate) fn build_escalation(input: EscalationInput<'_>) -> Option<EscalationRecord> {
    let EscalationInput { case, verdict, event, flow_obs, geoip, proposed_action, day, now } = input;
    if verdict.outcome != Outcome::Now {
        return None;
    }

    let action_str = event.get("action").and_then(Value::as_str);
    let enforcement = match action_str {
        Some("blocked") => EnforcementState::Blocked,
        Some("detected") => EnforcementState::DetectedOnly,
        _ => EnforcementState::Unknown,
    };

    let reply_evidence = match flow_obs {
        Some(obs) if obs.reply_flows > 0 => ReplyEvidence::ReplyObserved,
        Some(obs) if obs.complete_coverage => ReplyEvidence::NoReplyObserved,
        _ => ReplyEvidence::Unknown,
    };

    let exposure = match verdict
        .answers
        .iter()
        .find(|a| a.check == crate::playbook::Check::OpenServicePort)
        .map(|a| a.answer)
    {
        Some(Answer::Yes) => ExposureClass::PublicServiceDmz,
        Some(Answer::No) => ExposureClass::InternalOnly,
        _ => ExposureClass::Unknown,
    };

    let direction = match case.zone {
        Some(Zone::Inbound) => TrafficDirection::Incoming,
        Some(Zone::Outbound) => TrafficDirection::Outgoing,
        Some(Zone::Internal) => TrafficDirection::Lateral,
        None => TrafficDirection::Unknown,
    };

    let source_ip = case.src.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let destination_ip = case.dst.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let source_port = event
        .get("src_port")
        .and_then(Value::as_i64)
        .and_then(|p| u16::try_from(p).ok());

    let ips_obj = event.get("ips").and_then(Value::as_object);
    let raw_sig = ips_obj
        .and_then(|o| o.get("signature_name").and_then(Value::as_str))
        .or_else(|| event.get("signature").and_then(Value::as_str))
        .unwrap_or(&verdict.playbook);
    let signature = sanitize_summary_text(raw_sig, &verdict.playbook);

    let signature_id = ips_obj
        .and_then(|o| o.get("signature_id").and_then(Value::as_str))
        .or_else(|| event.get("signature_id").and_then(Value::as_str))
        .map(|s| sanitize_summary_text(s, "unknown"));

    let protocol = event
        .get("transport")
        .and_then(Value::as_str)
        .map(|t| sanitize_summary_text(t, "unknown"));
    let destination_host = case
        .machine
        .map(|m| sanitize_summary_text(m, "host"));

    let geo_asn = case.src.and_then(|ip| offline_geo_for(geoip, ip));
    let observed_at_unix = case.at.unwrap_or(now.as_f64()).floor() as i64;

    let input = AlertSummaryInput {
        observed_at_unix,
        signature,
        signature_id,
        direction,
        target_zone: None,
        source_ip,
        source_port,
        destination_ip,
        destination_port: case.dst_port,
        protocol,
        destination_host,
        destination_mac: None,
        exposure,
        enforcement,
        reply_evidence,
        geo_asn,
        reputation: None,
        intel_matches: Vec::new(),
    };

    let summary = ThreatAlertSummary::build(input).ok()?;
    let summary_json = serde_json::to_string(&summary).ok()?;
    let summary_text = summary.render_text();

    let severity = if verdict.never_excused.is_some() && reply_evidence == ReplyEvidence::ReplyObserved {
        "critical"
    } else {
        "high"
    };

    Some(EscalationRecord {
        case_id: case.id.to_owned(),
        at: now.as_f64(),
        day,
        playbook: verdict.playbook.clone(),
        severity: severity.to_owned(),
        enforcement: enforcement.label().to_owned(),
        reply_evidence: reply_evidence.label().to_owned(),
        proposed_action: proposed_action.or_else(|| verdict.proposed.clone()),
        summary_json,
        summary_text,
    })
}

/// Insert an escalation alert once per `case_id` and keep the table bounded to
/// [`MAX_ESCALATION_ROWS`]. Returns `true` when a new row was inserted.
pub(crate) fn record_escalation(conn: &Connection, rec: &EscalationRecord) -> Result<bool> {
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO manager_playbook_escalations(\
         case_id,at,day,playbook,severity,enforcement,reply_evidence,proposed_action,summary_json,summary_text) \
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            rec.case_id,
            rec.at,
            rec.day,
            rec.playbook,
            rec.severity,
            rec.enforcement,
            rec.reply_evidence,
            rec.proposed_action,
            rec.summary_json,
            rec.summary_text,
        ],
    )?;
    if inserted == 0 {
        return Ok(false);
    }
    let last = conn.last_insert_rowid();
    crate::queue_budget::trim_rows(
        conn,
        "manager_playbook_escalations",
        "playbook_escalations",
        last,
        MAX_ESCALATION_ROWS,
    )?;
    Ok(true)
}

/// Read the newest `limit` escalation alerts (newest first) for read-only bridges and tests.
pub fn recent_escalations(conn: &Connection, limit: usize) -> Result<Vec<EscalationRecord>> {
    let cap = i64::try_from(limit.min(MAX_ESCALATION_ROWS as usize)).unwrap_or(64);
    let mut stmt = conn.prepare(
        "SELECT case_id,at,day,playbook,severity,enforcement,reply_evidence,proposed_action,summary_json,summary_text \
         FROM manager_playbook_escalations ORDER BY at DESC, rowid DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map([cap], |r| {
            Ok(EscalationRecord {
                case_id: r.get(0)?,
                at: r.get(1)?,
                day: r.get(2)?,
                playbook: r.get(3)?,
                severity: r.get(4)?,
                enforcement: r.get(5)?,
                reply_evidence: r.get(6)?,
                proposed_action: r.get(7)?,
                summary_json: r.get(8)?,
                summary_text: r.get(9)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Error::from)?;
    Ok(rows)
}

fn offline_geo_for(geoip: &GeoIp, ip: IpAddr) -> Option<OfflineGeoAsn> {
    let intel = geoip.resolve(ip);
    let location = intel.geo.as_ref().and_then(|g| g.place_label()).map(|s| sanitize_summary_text(&s, "unknown"));
    let asn = intel.asn.as_ref().map(|a| a.asn);
    let isp_owner = intel
        .asn
        .as_ref()
        .and_then(|a| a.org.as_deref())
        .map(|s| sanitize_summary_text(s, "unknown"));
    if location.is_none() && asn.is_none() && isp_owner.is_none() {
        return None;
    }
    Some(OfflineGeoAsn { location, asn, isp_owner, network: None, usage_type: None })
}

fn sanitize_summary_text(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_graphic() || ch == ' ' {
            if out.len() + ch.len_utf8() > spud_intel::alert_summary::MAX_SUMMARY_TEXT_BYTES {
                break;
            }
            out.push(ch);
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        fallback.chars().take(spud_intel::alert_summary::MAX_SUMMARY_TEXT_BYTES).collect()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::playbook::{Answered, Check};
    use spud_store::{OpenOptions, open_rw};

    #[test]
    fn builds_and_persists_high_priority_escalation_card_on_outcome_now() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = spud_store::DbPath::new(dir.path().join("q.sqlite")).unwrap();
        let db = open_rw(&db_path, &OpenOptions::rust_owned()).unwrap();
        db.execute_batch(SCHEMA).unwrap();

        let mut event = Map::new();
        event.insert("event_id".into(), "evt-esc-1".into());
        event.insert("source_format".into(), crate::review_native::GATEWAY_FORMAT.into());
        event.insert("signature_id".into(), "200".into());
        event.insert("signature".into(), "Gateway IPS signature detected".into());
        event.insert("action".into(), "detected".into());
        event.insert("detector_severity".into(), "medium".into());
        event.insert("observed_at".into(), Value::from(1_798_313_102i64));
        event.insert("src_ip".into(), "198.51.100.62".into());
        event.insert("src_port".into(), Value::from(53_643i64));
        event.insert("dst_ip".into(), "192.0.2.223".into());
        event.insert("dst_port".into(), Value::from(8_211i64));
        event.insert("transport".into(), "udp".into());
        let mut ips = Map::new();
        ips.insert("signature_id".into(), "2403496".into());
        ips.insert("signature_name".into(), "ET CINS Active Threat Intelligence Poor Reputation IP".into());
        event.insert("ips".into(), Value::Object(ips));

        let inside = crate::playbook::Inside::of(&crate::site::SiteConfig::default());
        let case = Case::of(&event, &inside, crate::playbook::Kept::NotAgent, None, 1_798_313_180.0).unwrap();
        let verdict = Verdict {
            playbook: "listed_inbound_touch".into(),
            version: 1,
            outcome: Outcome::Now,
            passed: true,
            never_excused: None,
            proposed: Some("pause_game_forward".into()),
            answers: vec![
                Answered { check: Check::NoReplySeen, answer: Answer::No, why: "flow_reply_seen" },
                Answered { check: Check::OpenServicePort, answer: Answer::Yes, why: "declared_open" },
            ],
            reason: "host replied to listed inbound probe".into(),
            capped: false,
            escalated: Some((Check::NoReplySeen, Answer::No)),
        };
        let obs = FlowPairObservation {
            inbound_flows: 2,
            reply_flows: 2,
            reply_packets: 2,
            reply_bytes: 100,
            covering_slots: 2,
            complete_coverage: true,
        };
        let now = Timestamp::from_secs(1_798_313_180).unwrap();
        let geoip = GeoIp::default();
        let rec = build_escalation(EscalationInput {
            case: &case,
            verdict: &verdict,
            event: &event,
            flow_obs: Some(obs),
            geoip: &geoip,
            proposed_action: None,
            day: 20_813,
            now,
        })
            .expect("Outcome::Now must produce escalation record");
        assert_eq!(rec.severity, "high");
        assert_eq!(rec.enforcement, "detected_only_not_blocked");
        assert_eq!(rec.reply_evidence, "reply_observed");
        assert!(rec.summary_text.contains("198.51.100.62"));
        assert!(rec.summary_text.contains("NOT blocked"));
        assert!(rec.summary_text.contains("return traffic"));

        assert!(record_escalation(&db, &rec).unwrap());
        assert!(!record_escalation(&db, &rec).unwrap(), "deduplicated by case_id");
        let list = recent_escalations(&db, 10).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].case_id, "evt-esc-1");
    }
}
