//! The day's inside sweeps in plain words: every device-hour with an `internal_peer_fanout`, a
//! `management_port_sweep` or both ([`super::lateral`]), gathered per device for the daily summary
//! (`lateral_sweeps`) and for `spud-flow-case`.
//!
//! Why apart from the deviations: a sweep can be missing from that list. A deviation of the same
//! group and device within the cooldown folds it into a repeat count without its reasons, an older
//! correlation takes the one `correlation` place, and the list ends at
//! [`super::MAX_RUN_DEVIATIONS`]. Nothing new is raised here and no severity changes: an entry
//! says what the device-hours already scored, and how many of them were folded.
//!
//! Established devices only. A learning device's sweeps stay in `suppressed_learning`, and a day
//! without sweeps has no such member at all.
//!
//! Memory: at most [`MAX_SWEEP_NOTES`] fixed-size notes in a run (under 0.3 MiB) and at most
//! [`MAX_LISTED_SWEEPS`] entries in the document (under 40 KiB).
#![forbid(unsafe_code)]

use super::lateral::{self, LateralHour};
use super::{Character, DeviceLabel, MAX_DEVICES, Reason, Severity};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Device and pattern pairs noted in one run: every pattern of every device.
pub const MAX_SWEEP_NOTES: usize = MAX_DEVICES * Pattern::ALL.len();
/// Entries listed in one document.
pub const MAX_LISTED_SWEEPS: usize = 32;
/// The `basis` of everything here: nobody authenticates a flow record.
pub const BASIS: &str = "unauthenticated_network_flow";
/// The `authority` of everything here.
pub const AUTHORITY: &str = "none";

/// What a device-hour did, strongest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pattern {
    /// Both in one hour.
    ManagementSweep,
    /// Many new inside peers.
    PeerFanout,
    /// Several new management services.
    PortSweep,
}

impl Pattern {
    /// Every pattern.
    pub const ALL: [Pattern; 3] = [Pattern::ManagementSweep, Pattern::PeerFanout, Pattern::PortSweep];

    /// Stable code: the deviation reason, or the correlation of the two.
    pub fn label(self) -> &'static str {
        match self {
            Pattern::ManagementSweep => "internal_sweep_on_management_ports",
            Pattern::PeerFanout => Reason::InternalPeerFanout.label(),
            Pattern::PortSweep => Reason::ManagementPortSweep.label(),
        }
    }

    /// The pattern with a code.
    pub fn parse(code: &str) -> Option<Pattern> {
        Pattern::ALL.into_iter().find(|p| p.label() == code)
    }

    /// The pattern of one device-hour's reason codes.
    pub fn of_reasons(mut codes: impl Iterator<Item = impl AsRef<str>>) -> Option<Pattern> {
        let (mut fanout, mut sweep) = (false, false);
        codes.by_ref().for_each(|c| {
            fanout |= c.as_ref() == Pattern::PeerFanout.label();
            sweep |= c.as_ref() == Pattern::PortSweep.label();
        });
        match (fanout, sweep) {
            (true, true) => Some(Pattern::ManagementSweep),
            (true, false) => Some(Pattern::PeerFanout),
            (false, true) => Some(Pattern::PortSweep),
            (false, false) => None,
        }
    }

    fn fans_out(self) -> bool {
        self != Pattern::PortSweep
    }

    fn sweeps_ports(self) -> bool {
        self != Pattern::PeerFanout
    }
}

/// New inside peers in one hour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerFigures {
    /// Peers.
    pub count: usize,
    /// The count reached its cap: there may be more.
    pub at_least: bool,
}

/// New management services in one hour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementFigures {
    /// Distinct services.
    pub services: usize,
    /// Their TCP ports.
    pub ports: Vec<u16>,
    /// Inside addresses they were tried on.
    pub targets: usize,
    /// That count reached its cap.
    pub targets_at_least: bool,
}

impl PeerFigures {
    /// Whether a writer could have made these.
    pub fn possible(&self) -> bool {
        self.count <= lateral::MAX_HOUR_NEW_PEERS
    }
}

impl ManagementFigures {
    /// Whether a writer could have made these.
    pub fn possible(&self) -> bool {
        self.targets <= lateral::MAX_HOUR_TARGETS
            && self.ports.len() <= lateral::MANAGEMENT_PORTS.len()
            && self.services <= self.ports.len()
            && self.ports.is_sorted_by(|a, b| a < b)
            && self.ports.iter().all(|p| lateral::MANAGEMENT_PORTS.iter().any(|(m, _)| m == p))
    }
}

fn count_of(n: usize, at_least: bool, one: &str, many: &str) -> String {
    let word = if n == 1 && !at_least { one } else { many };
    format!("{n}{} {word}", if at_least { " or more" } else { "" })
}

/// One plain sentence for a pattern, naming no address, then what it is worth. `hours` is how many
/// hours showed the pattern; the figures are those of the busiest one, left out when not known.
pub fn describe(
    pattern: Pattern,
    hours: u64,
    peers: Option<&PeerFigures>,
    management: Option<&ManagementFigures>,
) -> String {
    let lead = if hours > 1 { format!("In the busiest of {hours} such hours") } else { "In one hour".to_owned() };
    let mut did = Vec::new();
    if pattern.fans_out() {
        let n = peers.map_or_else(
            || "unusually many inside addresses".to_owned(),
            |p| count_of(p.count, p.at_least, "inside address", "inside addresses"),
        );
        did.push(format!("to {n} new to it"));
    }
    if pattern.sweeps_ports() {
        did.push(management.map_or_else(
            || "to several management services new to it".to_owned(),
            |m| {
                let ports: Vec<String> = m.ports.iter().map(u16::to_string).collect();
                format!(
                    "to {} new to it (TCP {}) on {}",
                    count_of(m.services, false, "management service", "management services"),
                    ports.join(", "),
                    count_of(m.targets, m.targets_at_least, "inside address", "inside addresses"),
                )
            },
        ));
    }
    format!(
        "{lead} this device sent traffic {}. Flow records are unauthenticated: a reason to look, not proof.",
        did.join(", and ")
    )
}

/// The figures of one device-hour, kept while it is scored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct HourFigures {
    new_peers: usize,
    targets: usize,
    ports: u32,
}

impl HourFigures {
    pub fn of(hour: &LateralHour) -> Self {
        HourFigures { new_peers: hour.reached(), targets: hour.targets(), ports: hour.ports() }
    }

    /// How busy the hour was, for its pattern.
    fn rank(self, pattern: Pattern) -> (usize, u32, usize) {
        let peers = if pattern.fans_out() { self.new_peers } else { 0 };
        (peers, self.ports.count_ones(), self.targets)
    }
}

/// One device-hour with a sweep.
#[derive(Clone, Copy, Debug)]
pub(super) struct SweepHour {
    pub device: IpAddr,
    pub pattern: Pattern,
    pub character: Character,
    pub severity: Severity,
    pub hour: u64,
    pub figures: HourFigures,
    /// Folded into an earlier deviation, so not raised again.
    pub folded: bool,
}

/// The hours of one device and pattern.
#[derive(Clone, Copy, Debug)]
struct Note {
    character: Character,
    severity: Severity,
    first_hour: u64,
    last_hour: u64,
    hours: u64,
    folded: u64,
    figures: HourFigures,
}

/// A run's sweeps.
#[derive(Debug, Default)]
pub(super) struct SweepNotes {
    notes: BTreeMap<(IpAddr, Pattern), Note>,
    hours_not_kept: u64,
}

/// One device's sweeps of one pattern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SweepEntry {
    /// Inside address.
    pub device: String,
    /// Its site network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// `sensor_host` or `unmanaged_lan`.
    pub device_kind: &'static str,
    /// Sensor asset id, when labelled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    /// Friendly label, when labelled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The device's character when first scored.
    pub character: &'static str,
    /// `internal_sweep_on_management_ports`, `internal_peer_fanout` or `management_port_sweep`.
    pub pattern: &'static str,
    /// `low` or `medium`: the highest of its hours.
    pub severity: &'static str,
    /// UTC start of the first such hour.
    pub first_hour_start_unix: u64,
    /// UTC start of the last.
    pub last_hour_start_unix: u64,
    /// Such hours.
    pub hours: u64,
    /// Of those, folded into an earlier deviation of the device (under `device_deviations` they
    /// show only as a repeat, or not at all when the earlier one is of another day).
    pub hours_folded: u64,
    /// New inside peers in the busiest hour.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_inside_peers: Option<PeerFigures>,
    /// New management services in the busiest hour.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub management: Option<ManagementFigures>,
    /// [`describe`].
    pub summary: String,
    /// Always `none`.
    pub authority: &'static str,
}

/// The `lateral_sweeps` part of the document. Absent when there was none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LateralSweeps {
    /// One plain sentence.
    pub statement: String,
    /// Devices with any.
    pub devices: u64,
    /// Devices by pattern.
    pub by_pattern: BTreeMap<&'static str, u64>,
    /// One entry for each device and pattern: medium first, then the strongest pattern, then the
    /// most hours.
    pub items: Vec<SweepEntry>,
    /// Entries left out at [`MAX_LISTED_SWEEPS`].
    pub items_omitted: u64,
    /// Device-hours not gathered at [`MAX_SWEEP_NOTES`].
    pub hours_not_kept: u64,
    /// [`BASIS`].
    pub basis: &'static str,
    /// Always `none`.
    pub authority: &'static str,
    /// What an entry means.
    pub means: &'static str,
}

const MEANS: &str = "Each entry is an established inside device that, in some hour, reached far more inside addresses than it had learned, or several management services new to it, or both. It is a change against the device's own past, read from unauthenticated flow records: context for review, never proof of compromise, and it grants no action. A backup job, a scanner or an administrator can look the same. Devices on one subnet reach each other without crossing the gateway, slow sweeps stay under the floors, and a device still learning is counted only in device_profiles.suppressed_learning: no entry never means no sweep.";

impl SweepNotes {
    pub fn add(&mut self, h: SweepHour) {
        let key = (h.device, h.pattern);
        if self.notes.len() >= MAX_SWEEP_NOTES && !self.notes.contains_key(&key) {
            self.hours_not_kept = self.hours_not_kept.saturating_add(1);
            return;
        }
        let n = self.notes.entry(key).or_insert(Note {
            character: h.character,
            severity: h.severity,
            first_hour: h.hour,
            last_hour: h.hour,
            hours: 0,
            folded: 0,
            figures: h.figures,
        });
        n.severity = n.severity.max(h.severity);
        n.first_hour = n.first_hour.min(h.hour);
        n.last_hour = n.last_hour.max(h.hour);
        n.hours = n.hours.saturating_add(1);
        n.folded = n.folded.saturating_add(u64::from(h.folded));
        if h.figures.rank(h.pattern) > n.figures.rank(h.pattern) {
            n.figures = h.figures;
        }
    }

    /// The document's part, or `None` without a sweep. `about` names a device's network and label.
    pub fn view(self, about: impl Fn(IpAddr) -> (Option<String>, Option<DeviceLabel>)) -> Option<LateralSweeps> {
        if self.notes.is_empty() {
            return None;
        }
        let mut by_pattern = BTreeMap::new();
        for (_, pattern) in self.notes.keys() {
            *by_pattern.entry(pattern.label()).or_insert(0u64) += 1;
        }
        // The keys are in address order.
        let mut addresses: Vec<IpAddr> = self.notes.keys().map(|(a, _)| *a).collect();
        addresses.dedup();
        let devices = addresses.len() as u64;
        let highest = self.notes.values().map(|n| n.severity).max().unwrap_or(Severity::Low);
        let total = self.notes.len() as u64;
        let mut notes: Vec<((IpAddr, Pattern), Note)> = self.notes.into_iter().collect();
        notes.sort_by_key(|((device, pattern), n)| (Reverse(n.severity), *pattern, Reverse(n.hours), *device));
        notes.truncate(MAX_LISTED_SWEEPS);
        let items: Vec<SweepEntry> =
            notes.into_iter().map(|((device, pattern), n)| entry(device, pattern, &n, about(device))).collect();
        let who = if devices == 1 {
            "1 established inside device".to_owned()
        } else {
            format!("{devices} established inside devices")
        };
        Some(LateralSweeps {
            statement: format!(
                "{who} reached unusually many inside addresses or management services new to them (severity {} at most). Flow records are unauthenticated: this is for review and grants no action.",
                highest.label()
            ),
            devices,
            by_pattern,
            items_omitted: total - items.len() as u64,
            items,
            hours_not_kept: self.hours_not_kept,
            basis: BASIS,
            authority: AUTHORITY,
            means: MEANS,
        })
    }
}

fn entry(
    device: IpAddr,
    pattern: Pattern,
    n: &Note,
    (network, label): (Option<String>, Option<DeviceLabel>),
) -> SweepEntry {
    let f = n.figures;
    let new_inside_peers = pattern
        .fans_out()
        .then_some(PeerFigures { count: f.new_peers, at_least: f.new_peers >= lateral::MAX_HOUR_NEW_PEERS });
    let management = pattern.sweeps_ports().then(|| {
        let (services, ports) = lateral::services_of(f.ports);
        ManagementFigures {
            services,
            ports,
            targets: f.targets,
            targets_at_least: f.targets >= lateral::MAX_HOUR_TARGETS,
        }
    });
    SweepEntry {
        device: device.to_string(),
        network,
        device_kind: if label.as_ref().is_some_and(|l| l.asset_id.is_some()) { "sensor_host" } else { "unmanaged_lan" },
        asset_id: label.as_ref().and_then(|l| l.asset_id.clone()),
        label: label.and_then(|l| l.label),
        character: n.character.label(),
        pattern: pattern.label(),
        severity: n.severity.label(),
        first_hour_start_unix: n.first_hour,
        last_hour_start_unix: n.last_hour,
        hours: n.hours,
        hours_folded: n.folded,
        summary: describe(pattern, n.hours, new_inside_peers.as_ref(), management.as_ref()),
        new_inside_peers,
        management,
        authority: AUTHORITY,
    }
}
