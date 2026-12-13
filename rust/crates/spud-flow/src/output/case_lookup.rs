//! Read-only, count-only comparison against the two retained record projections.
//! The caller supplies one event from authenticated case custody and its independently recorded digest.

use super::{DetectorLine, FullLine};
use crate::model::{normalize_ip, parse_mac, proto_name};
use serde::Serialize;
use spud_proto::digest::{Sha256Hex, event_id_for, sha256_hex};
use spud_proto::strict::{Limits, parse};
use spud_proto::value::Value;
use std::net::IpAddr;

/// Receipt-second buckets on either side of the gateway receiver's observation.
pub const WINDOW_SECONDS: u64 = 60;
/// Largest normalized event accepted.
pub const MAX_INCIDENT_BYTES: usize = 16 * 1024;
/// Long or cut rows are excluded from evidence.
pub const MAX_ROW_BYTES: usize = 8192;

struct Endpoints {
    src: IpAddr,
    dst: IpAddr,
    sport: Option<u16>,
    dport: Option<u16>,
}

/// Minimal comparison fields of one already selected TCP or UDP class-200 event.
pub struct Incident {
    endpoints: Endpoints,
    protocol: &'static str,
    second: u64,
}

impl Incident {
    /// Match exact file bytes and the event's own normalized identity before using its fields.
    /// The operator must obtain the expected digest independently from authenticated case custody.
    pub fn read(raw: &[u8], expected: &Sha256Hex) -> Result<Self, &'static str> {
        if raw.len() > MAX_INCIDENT_BYTES || &sha256_hex(raw) != expected {
            return Err("incident_file_digest_or_size");
        }
        let event = parse(raw, &Limits::with_max_bytes(MAX_INCIDENT_BYTES)).map_err(|_| "incident_invalid")?;
        let object = event.as_object().ok_or("incident_invalid")?;
        let text = |k| event.get(k).and_then(Value::as_str);
        if text("event_id") != Some(event_id_for(object).as_str())
            || text("source_format") != Some("unifi-cef-v1")
            || text("signature_id") != Some("200")
            || text("action") != Some("detected")
            || text("category") != Some("ips_detection")
            || event.get("schema_version").and_then(Value::as_u64) != Some(1)
        {
            return Err("incident_not_selected_class_200");
        }
        let address = |k| text(k).and_then(|s| s.parse().ok()).map(normalize_ip).ok_or("incident_address_unavailable");
        let port = |k| match event.get(k) {
            Some(Value::Null) => Ok(None),
            Some(v) => v
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| *n != 0)
                .map(Some)
                .ok_or("incident_port_invalid"),
            None => Err("incident_port_invalid"),
        };
        let endpoints = Endpoints {
            src: address("src_ip")?,
            dst: address("dst_ip")?,
            sport: port("src_port")?,
            dport: port("dst_port")?,
        };
        if endpoints.src.is_ipv4() != endpoints.dst.is_ipv4() {
            return Err("incident_address_family");
        }
        let protocol = match text("transport") {
            Some("tcp") => "TCP",
            Some("udp") => "UDP",
            _ => return Err("incident_transport_unavailable"),
        };
        let observed = event
            .get("observed_at")
            .and_then(Value::as_f64)
            .filter(|n| (0.0..=4_102_444_800.0).contains(n))
            .ok_or("incident_time_invalid")?;
        Ok(Self { endpoints, protocol, second: observed as u64 })
    }

    /// Which end of the alert `address` is.
    pub(super) fn endpoint(&self, address: IpAddr) -> Option<&'static str> {
        if address == self.endpoints.src {
            Some("alert_source")
        } else if address == self.endpoints.dst {
            Some("alert_destination")
        } else {
            None
        }
    }

    /// When the gateway receiver observed it, Unix seconds.
    pub(super) fn second(&self) -> u64 {
        self.second
    }
}

struct Observation<'a> {
    endpoints: Endpoints,
    protocol: &'a str,
    received_second: Option<u64>,
    sampling: Option<u32>,
}

impl<'a> Observation<'a> {
    fn read(raw: &'a [u8]) -> Option<Self> {
        let (src, dst, sport, dport, protocol, received_second, sampling) =
            if let Ok(r) = serde_json::from_slice::<DetectorLine<'_>>(raw) {
                parse_mac(&r.src_mac)?;
                (r.src_addr, r.dst_addr, None, r.dst_port, r.proto, None, None)
            } else {
                let r: FullLine<'_> = serde_json::from_slice(raw).ok()?;
                if r.proto != proto_name(r.proto_num) || r.sampler_address.parse::<IpAddr>().is_err() {
                    return None;
                }
                parse_mac(&r.src_mac)?;
                parse_mac(&r.dst_mac)?;
                let interval = r
                    .scoped_sampling_interval
                    .filter(|&n| n > 0)
                    .or_else(|| r.sampling_rate_ie.and((r.sampling_rate > 0).then_some(r.sampling_rate)));
                (
                    r.src_addr,
                    r.dst_addr,
                    Some(r.src_port),
                    r.dst_port,
                    r.proto,
                    (r.time_received_ns > 0).then_some(r.time_received_ns / 1_000_000_000),
                    interval,
                )
            };
        let endpoints = Endpoints {
            src: normalize_ip(src.parse().ok()?),
            dst: normalize_ip(dst.parse().ok()?),
            sport: sport.filter(|&n| n != 0),
            dport: (dport != 0).then_some(dport),
        };
        if endpoints.src.is_ipv4() != endpoints.dst.is_ipv4() {
            return None;
        }
        Some(Self { endpoints, protocol, received_second, sampling })
    }
}

/// Counts of retained compatible rows. No flow or session identity is inferred.
#[derive(Default, Serialize)]
pub struct DirectionCounts {
    within_receive_window_both_ports: u64,
    within_receive_window_ports_incomplete: u64,
    time_unknown_both_ports: u64,
    time_unknown_ports_incomplete: u64,
}

/// A comparison has no independent knowledge of capture, export or retention completeness.
#[derive(Default, Serialize)]
pub struct Matches {
    in_alert_direction: DirectionCounts,
    in_reverse_direction: DirectionCounts,
    direction_ambiguous: DirectionCounts,
    compatible_rows: u64,
    compatible_sampling_reported_above_one: u64,
    compatible_sampling_reported_as_one: u64,
    compatible_sampling_unknown: u64,
    tuple_compatible_outside_receive_window: u64,
    unreadable_rows: u64,
}

impl Matches {
    /// Compare one whole retained row. Distinct known ports must agree. An absent port stays unknown.
    pub fn observe(&mut self, raw: &[u8], incident: &Incident) {
        let Some(row) = (raw.len() <= MAX_ROW_BYTES).then(|| Observation::read(raw)).flatten() else {
            self.unreadable_rows += 1;
            return;
        };
        let r = row.endpoints;
        let i = &incident.endpoints;
        if incident.protocol != row.protocol {
            return;
        }
        let agrees = |a: Option<u16>, b: Option<u16>| a.zip(b).is_none_or(|(x, y)| x == y);
        let forward = r.src == i.src && r.dst == i.dst && agrees(r.sport, i.sport) && agrees(r.dport, i.dport);
        let reverse = r.src == i.dst && r.dst == i.src && agrees(r.sport, i.dport) && agrees(r.dport, i.sport);
        let counts = match (forward, reverse) {
            (true, false) => &mut self.in_alert_direction,
            (false, true) => &mut self.in_reverse_direction,
            (true, true) => &mut self.direction_ambiguous,
            (false, false) => return,
        };
        if row.received_second.is_some_and(|second| incident.second.abs_diff(second) > WINDOW_SECONDS) {
            self.tuple_compatible_outside_receive_window += 1;
            return;
        }
        let both = r.sport.is_some() && r.dport.is_some() && i.sport.is_some() && i.dport.is_some();
        match (row.received_second.is_some(), both) {
            (true, true) => counts.within_receive_window_both_ports += 1,
            (true, false) => counts.within_receive_window_ports_incomplete += 1,
            (false, true) => counts.time_unknown_both_ports += 1,
            (false, false) => counts.time_unknown_ports_incomplete += 1,
        }
        self.compatible_rows += 1;
        match row.sampling {
            None => self.compatible_sampling_unknown += 1,
            Some(1) => self.compatible_sampling_reported_as_one += 1,
            Some(_) => self.compatible_sampling_reported_above_one += 1,
        }
    }
}
