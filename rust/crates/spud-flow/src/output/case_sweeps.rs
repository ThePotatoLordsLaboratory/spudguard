//! What a retained daily network summary says about inside sweeps of one case's two endpoints.
//!
//! Like [`super::case_lookup`] the answer names no address: an endpoint is the alert's source or
//! its destination, and a time is a number of hours from the event's hour. Every sentence is made
//! here from fixed words and checked figures; no text of the file is passed on. It is context
//! (`authority: none`): flow records are unauthenticated, and a match says nothing about whether
//! the alert and the sweep belong together.
//!
//! Any `spudguard.network_summary/v1` document is read, whatever build wrote it. One from before
//! Wave 8N, or made without device profiles, has nothing to say, and that is said.

use super::case_lookup::Incident;
use crate::device_profile::sweeps::{AUTHORITY, BASIS, ManagementFigures, Pattern, PeerFigures, describe};
use crate::model::normalize_ip;
use crate::network_summary::NETWORK_SUMMARY_SCHEMA;
use serde::{Deserialize, Serialize};
use spud_proto::strict::{Limits, validate};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub use crate::network_summary::MAX_SUMMARY_BYTES;
const LIMITS: Limits = Limits {
    max_bytes: MAX_SUMMARY_BYTES,
    max_depth: 16,
    max_string_bytes: 4_096,
    max_container_items: 4_096,
    max_total_values: 300_000,
    allow_floats: true,
};
const HOUR: u64 = 3_600;
const MEANS: &str = "Inside sweeps the daily summary lists for an address of this alert: hours in which that device, against its own past, reached unusually many inside addresses or management services. Read from unauthenticated flow records, it is context for review and grants no action. It does not show that the sweep and the alert belong together, and no finding never means no sweep: devices of one subnet, slow sweeps and devices still learning are not listed.";

// Only what is used is decoded; members this reader does not know are ignored.
#[derive(Deserialize)]
struct Summary {
    schema: String,
    period: Period,
    device_profiles: Option<Profiles>,
    device_deviations: Option<Vec<Deviation>>,
    lateral_sweeps: Option<Sweeps>,
}

#[derive(Deserialize)]
struct Period {
    from_unix: u64,
    to_unix: u64,
}

#[derive(Deserialize)]
struct Profiles {
    #[serde(default)]
    deviations_omitted: u64,
}

#[derive(Deserialize)]
struct Deviation {
    device: IpAddr,
    hour_start_unix: u64,
    severity: String,
    reasons: Vec<String>,
}

#[derive(Deserialize)]
struct Sweeps {
    items: Vec<Sweep>,
    items_omitted: u64,
    hours_not_kept: u64,
}

#[derive(Deserialize)]
struct Sweep {
    device: IpAddr,
    pattern: String,
    severity: String,
    first_hour_start_unix: u64,
    last_hour_start_unix: u64,
    hours: u64,
    hours_folded: u64,
    new_inside_peers: Option<PeerFigures>,
    management: Option<ManagementFigures>,
}

/// One endpoint's sweeps of one pattern.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct CaseSweep {
    endpoint: &'static str,
    pattern: &'static str,
    severity: &'static str,
    first_hours_from_event: i64,
    last_hours_from_event: i64,
    hours: u64,
    hours_folded: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_inside_peers: Option<PeerFigures>,
    #[serde(skip_serializing_if = "Option::is_none")]
    management: Option<ManagementFigures>,
    summary: String,
    authority: &'static str,
}

/// The `lateral_sweeps` part of the report.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct CaseSweeps {
    status: &'static str,
    event_in_summary_period: bool,
    summary_lists_cut: bool,
    findings: Vec<CaseSweep>,
    basis: &'static str,
    authority: &'static str,
    means: &'static str,
}

fn severity(code: &str) -> Result<&'static str, &'static str> {
    match code {
        "low" => Ok("low"),
        "medium" => Ok("medium"),
        _ => Err("summary_invalid"),
    }
}

impl CaseSweeps {
    /// Read `raw` for `incident`. At most one finding for each endpoint and pattern: six.
    pub fn read(raw: &[u8], incident: &Incident) -> Result<CaseSweeps, &'static str> {
        validate(raw, &LIMITS).map_err(|_| "summary_invalid")?;
        let doc: Summary = serde_json::from_slice(raw).map_err(|_| "summary_invalid")?;
        if doc.schema != NETWORK_SUMMARY_SCHEMA {
            return Err("summary_schema_unsupported");
        }
        let event = incident.second();
        let from_event = |hour: u64| -> Result<i64, &'static str> {
            if !hour.is_multiple_of(HOUR) {
                return Err("summary_invalid");
            }
            let hours = |t: u64| i64::try_from(t / HOUR).unwrap_or(i64::MAX);
            Ok(hours(hour).saturating_sub(hours(event)))
        };
        let mut found: BTreeMap<(&'static str, Pattern), CaseSweep> = BTreeMap::new();
        let lists_cut = doc.device_profiles.as_ref().is_some_and(|p| p.deviations_omitted > 0)
            || doc.lateral_sweeps.as_ref().is_some_and(|s| s.items_omitted > 0 || s.hours_not_kept > 0);
        for s in doc.lateral_sweeps.into_iter().flat_map(|s| s.items) {
            let Some(endpoint) = incident.endpoint(normalize_ip(s.device)) else { continue };
            // A pattern of a later build says nothing here.
            let Some(pattern) = Pattern::parse(&s.pattern) else { continue };
            if s.new_inside_peers.is_some_and(|p| !p.possible()) || s.management.as_ref().is_some_and(|m| !m.possible())
            {
                return Err("summary_invalid");
            }
            found.insert(
                (endpoint, pattern),
                CaseSweep {
                    endpoint,
                    pattern: pattern.label(),
                    severity: severity(&s.severity)?,
                    first_hours_from_event: from_event(s.first_hour_start_unix)?,
                    last_hours_from_event: from_event(s.last_hour_start_unix)?,
                    hours: s.hours,
                    hours_folded: s.hours_folded,
                    summary: describe(pattern, s.hours, s.new_inside_peers.as_ref(), s.management.as_ref()),
                    new_inside_peers: s.new_inside_peers,
                    management: s.management,
                    authority: AUTHORITY,
                },
            );
        }
        // Deviations fill in what that list does not hold: it was cut, or the document was written
        // by a Wave 8N build that had no such list.
        let listed: Vec<(&'static str, Pattern)> = found.keys().copied().collect();
        for d in doc.device_deviations.into_iter().flatten() {
            let Some(endpoint) = incident.endpoint(normalize_ip(d.device)) else { continue };
            let Some(pattern) = Pattern::of_reasons(d.reasons.iter()) else { continue };
            let key = (endpoint, pattern);
            if listed.contains(&key) {
                continue;
            }
            let (severity, hour) = (severity(&d.severity)?, from_event(d.hour_start_unix)?);
            let f = found.entry(key).or_insert_with(|| CaseSweep {
                endpoint,
                pattern: pattern.label(),
                severity,
                first_hours_from_event: hour,
                last_hours_from_event: hour,
                hours: 0,
                hours_folded: 0,
                new_inside_peers: None,
                management: None,
                summary: String::new(),
                authority: AUTHORITY,
            });
            if severity == "medium" {
                f.severity = severity;
            }
            f.first_hours_from_event = f.first_hours_from_event.min(hour);
            f.last_hours_from_event = f.last_hours_from_event.max(hour);
            f.hours += 1;
            f.summary = describe(pattern, f.hours, None, None);
        }
        Ok(CaseSweeps {
            status: match (&doc.device_profiles, found.is_empty()) {
                (_, false) => "found",
                (Some(_), true) => "none_listed",
                (None, true) => "no_device_profiles_in_summary",
            },
            event_in_summary_period: (doc.period.from_unix..doc.period.to_unix).contains(&event),
            summary_lists_cut: lists_cut,
            findings: found.into_values().collect(),
            basis: BASIS,
            authority: AUTHORITY,
            means: MEANS,
        })
    }
}
