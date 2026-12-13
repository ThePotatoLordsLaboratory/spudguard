//! Caps inside each executor (QUARANTINE-AND-REMEDIATION.md §5.7; SPUDGUARD-PLAN.md
//! §4.1 default limits; TEST-PROGRAM.md §4 "boundary at each cap").
//!
//! - Concurrency: 1 target per node (R1–R2; 2 at R3); ≤ 2 concurrently leased
//!   targets lab-wide; ≤ 3 pending approvals; ≤ 2 holds per node; 2 UniFi slots.
//! - Leases: ≤ 60 min each; per-target duty cycle ≤ 4 h per 24 h; ≤ 3 separate
//!   incidents per 24 h with ≥ 10 min **between incidents**. Renewals and
//!   re-activations within the same `case_id` skip the gap and are not a new
//!   incident, but count toward the budget.
//! - Rate: ≤ 6 manifests with valid signatures per minute per executor.
//! - **Exhaustion never blocks release.** [`CapsState::check`] returns `Ok` for
//!   every release request, whatever the state.
//!
//! The defaults are owner-tunable through the signed policy, bounded by the
//! compiled [`CEILINGS`].

use serde::{Deserialize, Serialize};
use spud_proto::Rejected;
use spud_proto::types::{CaseId, LeaseId, LeaseMode};
use std::collections::{BTreeSet, VecDeque};

/// Rolling window for the duty cycle and incident count.
pub const WINDOW_SECS: i64 = crate::DAY_SECS;
/// Rate window.
pub const RATE_WINDOW_SECS: i64 = 60;
/// Bound on retained usage records (refuse new activations beyond; never release).
pub const MAX_RECORDS: usize = 1024;

/// Owner-tunable caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsConfig {
    /// Distinct contained targets per node.
    pub per_node_targets: u32,
    /// Concurrently leased targets lab-wide.
    pub lab_leased_targets: u32,
    /// Pending approvals (desk).
    pub pending_approvals: u32,
    /// Holds per node.
    pub holds_per_node: u32,
    /// UniFi slots (global).
    pub unifi_slots: u32,
    /// Maximum lease seconds.
    pub max_lease_s: u32,
    /// Default lease seconds.
    pub default_lease_s: u32,
    /// Per-target lease budget per 24 h.
    pub daily_budget_s: u32,
    /// Incidents per target per 24 h.
    pub incidents_per_day: u32,
    /// Minimum gap between incidents (seconds).
    pub incident_gap_s: u32,
    /// Valid-signature manifests per minute per executor.
    pub manifests_per_minute: u32,
}

impl Default for CapsConfig {
    fn default() -> Self {
        CapsConfig {
            per_node_targets: 1,
            lab_leased_targets: 2,
            pending_approvals: 3,
            holds_per_node: 2,
            unifi_slots: 2,
            max_lease_s: 3600,
            default_lease_s: 1800,
            daily_budget_s: 4 * 3600,
            incidents_per_day: 3,
            incident_gap_s: 600,
            manifests_per_minute: 6,
        }
    }
}

/// Compiled ceilings: a signed policy cannot exceed these.
pub const CEILINGS: CapsConfig = CapsConfig {
    per_node_targets: 2,
    lab_leased_targets: 2,
    pending_approvals: 3,
    holds_per_node: 2,
    unifi_slots: 2,
    max_lease_s: spud_proto::types::quarantine::MAX_LEASE_SECONDS,
    default_lease_s: spud_proto::types::quarantine::DEFAULT_LEASE_SECONDS,
    daily_budget_s: 4 * 3600,
    incidents_per_day: 3,
    incident_gap_s: 24 * 3600,
    manifests_per_minute: 6,
};

impl CapsConfig {
    /// Bounds: every cap ≥ 1 and ≤ its ceiling; the gap is a **minimum**, so it
    /// may not go below the default 10 min.
    pub fn validate(&self) -> Result<(), Rejected> {
        let c = &CEILINGS;
        let within = |v: u32, max: u32| (1..=max).contains(&v);
        let ok = within(self.per_node_targets, c.per_node_targets)
            && within(self.lab_leased_targets, c.lab_leased_targets)
            && within(self.pending_approvals, c.pending_approvals)
            && within(self.holds_per_node, c.holds_per_node)
            && self.unifi_slots <= c.unifi_slots
            && within(self.max_lease_s, c.max_lease_s)
            && within(self.default_lease_s, self.max_lease_s)
            && self.daily_budget_s >= self.max_lease_s
            && self.daily_budget_s <= c.daily_budget_s
            && within(self.incidents_per_day, c.incidents_per_day)
            && (600..=c.incident_gap_s).contains(&self.incident_gap_s)
            && within(self.manifests_per_minute, c.manifests_per_minute);
        if ok { Ok(()) } else { Err(Rejected::new("policy_caps")) }
    }
}

/// One activation's usage, kept for 24 h after it ends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageRecord {
    /// Lease or hold.
    pub lease_id: LeaseId,
    /// Target.
    pub target_id: String,
    /// Case (incident identity).
    pub case_id: CaseId,
    /// Nodes in scope.
    pub nodes: Vec<String>,
    /// Lease or hold.
    pub mode: LeaseMode,
    /// Uses a UniFi slot.
    pub unifi: bool,
    /// Start (unix seconds).
    pub started_at: i64,
    /// Planned or actual end; `None` for an open hold.
    pub ends_at: Option<i64>,
}

impl UsageRecord {
    fn active(&self, now: i64) -> bool {
        self.ends_at.is_none_or(|e| e > now)
    }

    fn end_or(&self, now: i64) -> i64 {
        self.ends_at.map_or(now, |e| e.min(now))
    }

    fn on_node(&self, node: &str) -> bool {
        self.nodes.iter().any(|n| n.eq_ignore_ascii_case(node))
    }
}

/// What is being admitted.
#[derive(Clone, Debug)]
pub enum CapRequest<'a> {
    /// New activation (lease) or hold placement on a target not yet contained.
    Activate {
        /// Target.
        target_id: &'a str,
        /// Case.
        case_id: &'a CaseId,
        /// Nodes in scope.
        nodes: &'a [String],
        /// Mode.
        mode: LeaseMode,
        /// Lease seconds (`None` for holds).
        seconds: Option<u32>,
        /// Uses a UniFi slot.
        unifi: bool,
        /// Target's own registry maximum.
        target_max_s: u32,
        /// Target's own registry daily budget.
        target_budget_s: u32,
    },
    /// Renewal of an existing lease (same target).
    Renew {
        /// The lease being renewed.
        lease_id: &'a LeaseId,
        /// New seconds from now.
        seconds: u32,
        /// Target's own registry maximum.
        target_max_s: u32,
        /// Target's own registry daily budget.
        target_budget_s: u32,
    },
    /// Upgrade of an active lease to a hold.
    UpgradeToHold {
        /// The lease.
        lease_id: &'a LeaseId,
    },
    /// Any level change, amend, preserve or remediation verb on an existing containment.
    Change,
    /// Release of any kind. Never blocked.
    Release,
}

/// Cap state (pure; persisted by the executor alongside its other state).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsState {
    records: Vec<UsageRecord>,
    signed: VecDeque<i64>,
}

impl CapsState {
    /// Validate executor-owned replay before using it for admission.
    pub fn validate_replay(&self) -> Result<(), Rejected> {
        if self.records.len() > MAX_RECORDS || self.signed.len() > 4096 {
            return Err(Rejected::new("cap_state_capacity"));
        }
        let mut ids = BTreeSet::new();
        for r in &self.records {
            spud_proto::types::text::token(&r.target_id, 128)?;
            if !ids.insert(r.lease_id)
                || r.nodes.is_empty()
                || r.nodes.len() > 8
                || r.nodes.iter().any(|n| !crate::denylist::is_armable_node(n))
                || r.started_at < 0
                || r.ends_at.is_some_and(|e| e < r.started_at)
                || (r.mode == LeaseMode::Lease && r.ends_at.is_none())
            {
                return Err(Rejected::new("cap_state_integrity"));
            }
        }
        if self.signed.iter().any(|t| *t < 0) {
            return Err(Rejected::new("cap_state_integrity"));
        }
        Ok(())
    }

    /// Custody claim view: the immutable pre-reservation snapshot must
    /// match every record except one added/extended reservation. Current signature
    /// charges are retained. Never written back to the durable journal.
    pub fn reservation_view(&self, before: &Self, lease: &LeaseId) -> Result<Self, Rejected> {
        let changed = self.records.iter().filter(|r| !before.records.contains(r)).count();
        if changed > 1
            || self.records.iter().any(|r| !before.records.contains(r) && &r.lease_id != lease)
            || before.records.iter().any(|r| {
                !self.records.iter().any(|n| {
                    n == r
                        || (n.lease_id == r.lease_id
                            && n.target_id == r.target_id
                            && n.case_id == r.case_id
                            && n.nodes == r.nodes
                            && n.mode == r.mode
                            && n.unifi == r.unifi
                            && n.started_at == r.started_at
                            && n.ends_at >= r.ends_at)
                })
            })
        {
            return Err(Rejected::new("caps_reservation_changed"));
        }
        Ok(Self { records: before.records.clone(), signed: self.signed.clone() })
    }
    /// Empty state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records (for persistence and display).
    pub fn records(&self) -> &[UsageRecord] {
        &self.records
    }

    /// Drop records that ended more than a window (plus the maximum gap) ago.
    pub fn prune(&mut self, now: i64) {
        let horizon = now.saturating_sub(WINDOW_SECS).saturating_sub(i64::from(CEILINGS.incident_gap_s));
        self.records.retain(|r| r.ends_at.is_none_or(|e| e > horizon));
        // After a clock step back a charge can be dated in the future. It counts from now, so
        // it still leaves the window in a minute and cannot hold the queue (and the cap) up.
        for t in &mut self.signed {
            *t = (*t).min(now);
        }
        while self.signed.front().is_some_and(|t| *t <= now.saturating_sub(RATE_WINDOW_SECS)) {
            self.signed.pop_front();
        }
    }

    /// Count a manifest whose signature verified (only those count; Q&R §5.7).
    pub fn note_valid_signature(&mut self, now: i64) {
        self.prune(now);
        if self.signed.len() < 4096 {
            self.signed.push_back(now);
        }
    }

    /// Valid-signature manifests in the last minute. One dated after `now` (the clock stepped
    /// back) counts: ignoring it would hand out the whole rate again.
    pub fn recent_signed(&self, now: i64) -> usize {
        self.signed.iter().filter(|t| **t > now.saturating_sub(RATE_WINDOW_SECS)).count()
    }

    fn used_budget(&self, target_id: &str, now: i64, exclude: Option<&LeaseId>) -> i64 {
        let from = now.saturating_sub(WINDOW_SECS);
        self.records
            .iter()
            .filter(|r| r.target_id == target_id && r.mode == LeaseMode::Lease)
            .map(|r| {
                // For a renewal the lease counts up to now only; its remainder is replaced.
                let end = if exclude == Some(&r.lease_id) { r.end_or(now) } else { r.ends_at.unwrap_or(now) };
                end.saturating_sub(r.started_at.max(from)).max(0)
            })
            .sum()
    }

    /// Check a request (Q&R §5.7). Codes: `cap_manifest_rate`, `cap_lease_seconds`,
    /// `target_already_contained`, `cap_node_concurrency`, `cap_node_holds`,
    /// `cap_lab_leases`, `cap_unifi_slots`, `cap_daily_budget`,
    /// `cap_incidents_per_day`, `cap_incident_gap`, `cap_state_capacity`,
    /// `unknown_lease`.
    pub fn check(&self, cfg: &CapsConfig, req: &CapRequest<'_>, now: i64) -> Result<(), Rejected> {
        if matches!(req, CapRequest::Release) {
            return Ok(());
        }
        if self.recent_signed(now) > cfg.manifests_per_minute as usize {
            return Err(Rejected::new("cap_manifest_rate"));
        }
        match req {
            CapRequest::Release => Ok(()),
            CapRequest::Change => Ok(()),
            CapRequest::UpgradeToHold { lease_id } => {
                let r = self.active_record(lease_id, now)?;
                let holds = self.distinct_targets(
                    now,
                    |o| o.mode == LeaseMode::Hold && r.nodes.iter().any(|n| o.on_node(n)),
                    &r.target_id,
                );
                if holds.saturating_add(1) > cfg.holds_per_node as usize {
                    return Err(Rejected::new("cap_node_holds"));
                }
                Ok(())
            }
            CapRequest::Renew { lease_id, seconds, target_max_s, target_budget_s } => {
                let r = self.active_record(lease_id, now)?;
                if *seconds == 0 || *seconds > cfg.max_lease_s.min(*target_max_s) {
                    return Err(Rejected::new("cap_lease_seconds"));
                }
                let budget = i64::from(cfg.daily_budget_s.min(*target_budget_s));
                if self.used_budget(&r.target_id, now, Some(lease_id)).saturating_add(i64::from(*seconds)) > budget {
                    return Err(Rejected::new("cap_daily_budget"));
                }
                Ok(())
            }
            CapRequest::Activate { target_id, case_id, nodes, mode, seconds, unifi, target_max_s, target_budget_s } => {
                if self.records.len() >= MAX_RECORDS {
                    return Err(Rejected::new("cap_state_capacity"));
                }
                if *mode == LeaseMode::Lease {
                    match seconds {
                        Some(s) if *s >= 1 && *s <= cfg.max_lease_s.min(*target_max_s) => {}
                        _ => return Err(Rejected::new("cap_lease_seconds")),
                    }
                }
                if self.records.iter().any(|r| r.target_id == *target_id && r.active(now)) {
                    return Err(Rejected::new("target_already_contained"));
                }
                for node in nodes.iter() {
                    let on_node = self.distinct_targets(now, |o| o.on_node(node), target_id);
                    if on_node.saturating_add(1) > cfg.per_node_targets as usize {
                        return Err(Rejected::new("cap_node_concurrency"));
                    }
                    if *mode == LeaseMode::Hold {
                        let holds =
                            self.distinct_targets(now, |o| o.mode == LeaseMode::Hold && o.on_node(node), target_id);
                        if holds.saturating_add(1) > cfg.holds_per_node as usize {
                            return Err(Rejected::new("cap_node_holds"));
                        }
                    }
                }
                if *mode == LeaseMode::Lease {
                    let leased = self.distinct_targets(now, |o| o.mode == LeaseMode::Lease, target_id);
                    if leased.saturating_add(1) > cfg.lab_leased_targets as usize {
                        return Err(Rejected::new("cap_lab_leases"));
                    }
                }
                if *unifi {
                    let slots = self.records.iter().filter(|o| o.unifi && o.active(now)).count();
                    if slots.saturating_add(1) > cfg.unifi_slots as usize {
                        return Err(Rejected::new("cap_unifi_slots"));
                    }
                }
                if *mode == LeaseMode::Lease {
                    let s = i64::from(seconds.unwrap_or(0));
                    let budget = i64::from(cfg.daily_budget_s.min(*target_budget_s));
                    if self.used_budget(target_id, now, None).saturating_add(s) > budget {
                        return Err(Rejected::new("cap_daily_budget"));
                    }
                    let from = now.saturating_sub(WINDOW_SECS);
                    let mine: Vec<&UsageRecord> = self
                        .records
                        .iter()
                        .filter(|r| r.target_id == *target_id && r.mode == LeaseMode::Lease)
                        .collect();
                    let same_case = mine.iter().any(|r| r.case_id == **case_id && r.end_or(now) > from);
                    if !same_case {
                        let incidents: BTreeSet<&CaseId> =
                            mine.iter().filter(|r| r.end_or(now) > from).map(|r| &r.case_id).collect();
                        if incidents.len().saturating_add(1) > cfg.incidents_per_day as usize {
                            return Err(Rejected::new("cap_incidents_per_day"));
                        }
                        let last_end = mine.iter().map(|r| r.end_or(now)).max();
                        if last_end.is_some_and(|e| now.saturating_sub(e) < i64::from(cfg.incident_gap_s)) {
                            return Err(Rejected::new("cap_incident_gap"));
                        }
                    }
                }
                Ok(())
            }
        }
    }

    fn active_record(&self, lease_id: &LeaseId, now: i64) -> Result<&UsageRecord, Rejected> {
        self.records.iter().find(|r| &r.lease_id == lease_id && r.active(now)).ok_or(Rejected::new("unknown_lease"))
    }

    fn distinct_targets(&self, now: i64, pred: impl Fn(&UsageRecord) -> bool, except: &str) -> usize {
        self.records
            .iter()
            .filter(|r| r.active(now) && r.target_id != except && pred(r))
            .map(|r| r.target_id.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// Record an admitted activation.
    pub fn record_activation(&mut self, record: UsageRecord) {
        self.records.push(record);
    }

    /// Record a renewal (new planned end).
    pub fn record_renewal(&mut self, lease_id: &LeaseId, new_end: i64) -> Result<(), Rejected> {
        let r = self.records.iter_mut().find(|r| &r.lease_id == lease_id).ok_or(Rejected::new("unknown_lease"))?;
        r.ends_at = Some(new_end);
        Ok(())
    }

    /// Record an upgrade to hold (no expiry).
    pub fn record_upgrade_to_hold(&mut self, lease_id: &LeaseId) -> Result<(), Rejected> {
        let r = self.records.iter_mut().find(|r| &r.lease_id == lease_id).ok_or(Rejected::new("unknown_lease"))?;
        r.mode = LeaseMode::Hold;
        r.ends_at = None;
        Ok(())
    }

    /// Record the actual end (release, expiry, drift). Never fails for unknown leases.
    pub fn record_end(&mut self, lease_id: &LeaseId, at: i64) {
        if let Some(r) = self.records.iter_mut().find(|r| &r.lease_id == lease_id) {
            r.ends_at = Some(r.ends_at.map_or(at, |e| e.min(at)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_800_000_000;

    fn case(n: u8) -> CaseId {
        CaseId::parse(&format!("00000000-0000-4000-8000-0000000000{n:02x}")).unwrap()
    }

    fn activate<'a>(target: &'a str, case_id: &'a CaseId, nodes: &'a [String], seconds: u32) -> CapRequest<'a> {
        CapRequest::Activate {
            target_id: target,
            case_id,
            nodes,
            mode: LeaseMode::Lease,
            seconds: Some(seconds),
            unifi: false,
            target_max_s: 3600,
            target_budget_s: 4 * 3600,
        }
    }

    fn record(
        target: &str,
        case_id: &CaseId,
        node: &str,
        start: i64,
        end: Option<i64>,
        mode: LeaseMode,
    ) -> UsageRecord {
        UsageRecord {
            lease_id: LeaseId::new_v4(),
            target_id: target.into(),
            case_id: case_id.clone(),
            nodes: vec![node.into()],
            mode,
            unifi: false,
            started_at: start,
            ends_at: end,
        }
    }

    #[test]
    fn defaults_validate_and_ceilings_hold() {
        crate::denylist::enable_test_site();
        CapsConfig::default().validate().unwrap();
        CEILINGS.validate().unwrap();
        let c = CapsConfig { max_lease_s: 3601, ..CapsConfig::default() };
        assert!(c.validate().is_err());
        let c = CapsConfig { incident_gap_s: 599, ..CapsConfig::default() };
        assert!(c.validate().is_err());
        let c = CapsConfig { manifests_per_minute: 7, ..CapsConfig::default() };
        assert!(c.validate().is_err());
        let c = CapsConfig { daily_budget_s: 4 * 3600 + 1, ..CapsConfig::default() };
        assert!(c.validate().is_err());
    }

    #[test]
    fn lease_seconds_boundary() {
        crate::denylist::enable_test_site();
        let s = CapsState::new();
        let cfg = CapsConfig::default();
        let nodes = vec!["hv2.example.test".to_string()];
        let c = case(1);
        assert!(s.check(&cfg, &activate("t", &c, &nodes, 3600), T0).is_ok());
        assert_eq!(s.check(&cfg, &activate("t", &c, &nodes, 3601), T0).unwrap_err().code(), "cap_lease_seconds");
        assert_eq!(s.check(&cfg, &activate("t", &c, &nodes, 0), T0).unwrap_err().code(), "cap_lease_seconds");
    }

    #[test]
    fn per_node_and_lab_concurrency_boundaries() {
        crate::denylist::enable_test_site();
        let cfg = CapsConfig::default();
        let mut s = CapsState::new();
        let (c1, c2) = (case(1), case(2));
        s.record_activation(record("a", &c1, "hv2.example.test", T0, Some(T0 + 600), LeaseMode::Lease));
        let test_node_a = vec!["hv2.example.test".to_string()];
        let test_node_b = vec!["hv5.example.test".to_string()];
        let pve = vec!["hv1.example.test".to_string()];
        assert_eq!(
            s.check(&cfg, &activate("b", &c2, &test_node_a, 600), T0 + 1).unwrap_err().code(),
            "cap_node_concurrency"
        );
        assert_eq!(
            s.check(&cfg, &activate("a", &c1, &test_node_a, 600), T0 + 1).unwrap_err().code(),
            "target_already_contained"
        );
        assert!(s.check(&cfg, &activate("b", &c2, &test_node_b, 600), T0 + 1).is_ok());
        s.record_activation(record("b", &c2, "hv5.example.test", T0, Some(T0 + 600), LeaseMode::Lease));
        assert_eq!(s.check(&cfg, &activate("c", &case(3), &pve, 600), T0 + 1).unwrap_err().code(), "cap_lab_leases");
        // After both expire, capacity returns.
        assert!(s.check(&cfg, &activate("c", &case(3), &pve, 600), T0 + 600).is_ok());
    }

    #[test]
    fn holds_per_node_boundary() {
        crate::denylist::enable_test_site();
        let cfg = CapsConfig { per_node_targets: 2, ..CapsConfig::default() };
        let mut s = CapsState::new();
        s.record_activation(record("a", &case(1), "hv5.example.test", T0, None, LeaseMode::Hold));
        s.record_activation(record("b", &case(2), "hv5.example.test", T0, None, LeaseMode::Hold));
        let nodes = vec!["hv5.example.test".to_string()];
        let c = case(3);
        let req = CapRequest::Activate {
            target_id: "c",
            case_id: &c,
            nodes: &nodes,
            mode: LeaseMode::Hold,
            seconds: None,
            unifi: false,
            target_max_s: 3600,
            target_budget_s: 14_400,
        };
        // per-node concurrency (2) trips first; with 3 allowed it would be the hold cap.
        assert_eq!(s.check(&cfg, &req, T0 + 10).unwrap_err().code(), "cap_node_concurrency");
        let mut s = CapsState::new();
        s.record_activation(record("a", &case(1), "hv5.example.test", T0, None, LeaseMode::Hold));
        s.record_activation(record("b", &case(2), "hv5.example.test", T0, None, LeaseMode::Hold));
        let mut wide = cfg;
        wide.holds_per_node = 2;
        // Holds never expire: still counted a week later.
        assert!(s.check(&wide, &req, T0 + 7 * 86_400).is_err());
    }

    #[test]
    fn a_clock_step_back_neither_resets_nor_disables_the_signature_rate() {
        crate::denylist::enable_test_site();
        let cfg = CapsConfig::default();
        let (c, nodes) = (case(1), vec!["hv2.example.test".to_string()]);
        let refused = |s: &CapsState, now: i64| {
            s.check(&cfg, &activate("t", &c, &nodes, 600), now).is_err_and(|e| e.code() == "cap_manifest_rate")
        };
        let mut s = CapsState::new();
        for _ in 0..=cfg.manifests_per_minute {
            s.note_valid_signature(T0);
        }
        assert!(refused(&s, T0));
        // A step back does not hand out the rate again.
        assert!(refused(&s, T0 - 3600));
        s.note_valid_signature(T0 - 3600);
        assert!(refused(&s, T0 - 3600));
        // It does not hold the cap for the whole hour either: a minute on, the window is empty.
        s.note_valid_signature(T0 - 3600 + RATE_WINDOW_SECS);
        assert_eq!(s.recent_signed(T0 - 3600 + RATE_WINDOW_SECS), 1);
        assert!(!refused(&s, T0 - 3600 + RATE_WINDOW_SECS));
        // A full queue of future charges still counts new ones instead of dropping them all.
        let mut s = CapsState::new();
        for _ in 0..4096 {
            s.note_valid_signature(T0);
        }
        s.note_valid_signature(T0 - 3600);
        let later = T0 - 3600 + RATE_WINDOW_SECS;
        for _ in 0..=cfg.manifests_per_minute {
            s.note_valid_signature(later);
        }
        assert!(refused(&s, later));
    }

    #[test]
    fn duty_cycle_budget_and_same_case_renewal() {
        crate::denylist::enable_test_site();
        let cfg = CapsConfig::default();
        let mut s = CapsState::new();
        let c = case(1);
        let nodes = vec!["hv2.example.test".to_string()];
        // Three hours used in the window by the same case.
        for i in 0..3 {
            s.record_activation(record(
                "t",
                &c,
                "hv2.example.test",
                T0 + i * 3600,
                Some(T0 + (i + 1) * 3600),
                LeaseMode::Lease,
            ));
        }
        let now = T0 + 3 * 3600 + 1;
        // Same case: gap-exempt; 1 h left in the budget.
        assert!(s.check(&cfg, &activate("t", &c, &nodes, 3599), now).is_ok());
        assert!(s.check(&cfg, &activate("t", &c, &nodes, 3600), now).is_ok());
        assert_eq!(s.check(&cfg, &activate("t", &c, &nodes, 3601), now).unwrap_err().code(), "cap_lease_seconds");
        s.record_activation(record("t", &c, "hv2.example.test", now, Some(now + 1800), LeaseMode::Lease));
        let lid = s.records().last().unwrap().lease_id;
        // Renewal: counts up to now plus the new seconds.
        let renew =
            |secs| CapRequest::Renew { lease_id: &lid, seconds: secs, target_max_s: 3600, target_budget_s: 14_400 };
        assert!(s.check(&cfg, &renew(3599), now + 1).is_ok());
        assert_eq!(s.check(&cfg, &renew(3600), now + 1).unwrap_err().code(), "cap_daily_budget");
        // The window rolls: a day later the budget is back.
        s.record_end(&lid, now + 10);
        assert!(s.check(&cfg, &activate("t", &c, &nodes, 3600), now + 86_400).is_ok());
    }

    #[test]
    fn incidents_per_day_and_gap() {
        crate::denylist::enable_test_site();
        let cfg = CapsConfig::default();
        let mut s = CapsState::new();
        let nodes = vec!["hv2.example.test".to_string()];
        s.record_activation(record("t", &case(1), "hv2.example.test", T0, Some(T0 + 600), LeaseMode::Lease));
        // A different case 9:59 after the end: gap refused; same case: exempt.
        assert_eq!(
            s.check(&cfg, &activate("t", &case(2), &nodes, 600), T0 + 1199).unwrap_err().code(),
            "cap_incident_gap"
        );
        assert!(s.check(&cfg, &activate("t", &case(1), &nodes, 600), T0 + 601).is_ok());
        assert!(s.check(&cfg, &activate("t", &case(2), &nodes, 600), T0 + 1200).is_ok());
        s.record_activation(record("t", &case(2), "hv2.example.test", T0 + 1200, Some(T0 + 1800), LeaseMode::Lease));
        s.record_activation(record("t", &case(3), "hv2.example.test", T0 + 2400, Some(T0 + 3000), LeaseMode::Lease));
        assert_eq!(
            s.check(&cfg, &activate("t", &case(4), &nodes, 600), T0 + 3600).unwrap_err().code(),
            "cap_incidents_per_day"
        );
        // A known case is not a new incident.
        assert!(s.check(&cfg, &activate("t", &case(3), &nodes, 600), T0 + 3600).is_ok());
        // 24 h after the first incident ended it drops out of the window.
        assert!(s.check(&cfg, &activate("t", &case(4), &nodes, 600), T0 + 600 + 86_400).is_ok());
    }

    #[test]
    fn rate_cap_counts_only_valid_signatures_and_never_blocks_release() {
        crate::denylist::enable_test_site();
        let cfg = CapsConfig::default();
        let mut s = CapsState::new();
        let nodes = vec!["hv2.example.test".to_string()];
        let c = case(1);
        for i in 0..6 {
            s.note_valid_signature(T0 + i);
        }
        assert!(s.check(&cfg, &activate("t", &c, &nodes, 600), T0 + 6).is_ok());
        s.note_valid_signature(T0 + 6);
        assert_eq!(s.check(&cfg, &activate("t", &c, &nodes, 600), T0 + 6).unwrap_err().code(), "cap_manifest_rate");
        assert!(s.check(&cfg, &CapRequest::Release, T0 + 6).is_ok());
        assert!(s.check(&cfg, &activate("t", &c, &nodes, 600), T0 + 61).is_ok());
    }

    #[test]
    fn unifi_slots_and_state_capacity() {
        crate::denylist::enable_test_site();
        let cfg = CapsConfig { per_node_targets: 2, ..CapsConfig::default() };
        let mut s = CapsState::new();
        for (t, n) in [("a", "hv2.example.test"), ("b", "hv5.example.test")] {
            let mut r = record(t, &case(1), n, T0, None, LeaseMode::Hold);
            r.unifi = true;
            s.record_activation(r);
        }
        let nodes = vec!["hv1.example.test".to_string()];
        let c = case(9);
        let req = CapRequest::Activate {
            target_id: "c",
            case_id: &c,
            nodes: &nodes,
            mode: LeaseMode::Hold,
            seconds: None,
            unifi: true,
            target_max_s: 3600,
            target_budget_s: 14_400,
        };
        assert_eq!(s.check(&cfg, &req, T0).unwrap_err().code(), "cap_unifi_slots");
        let mut full = CapsState::new();
        for _ in 0..MAX_RECORDS {
            full.record_activation(record("x", &case(1), "hv6.example.test", T0 - 10, Some(T0 - 5), LeaseMode::Lease));
        }
        assert_eq!(full.check(&cfg, &activate("t", &c, &nodes, 60), T0).unwrap_err().code(), "cap_state_capacity");
        assert!(full.check(&cfg, &CapRequest::Release, T0).is_ok());
    }

    proptest::proptest! {
        #[test]
        fn release_is_never_blocked(n in 0usize..64, now in 0i64..4_000_000_000) {
        crate::denylist::enable_test_site();
            let mut s = CapsState::new();
            for i in 0..n {
                s.note_valid_signature(now);
                s.record_activation(record(&format!("t{i}"), &case(1), "hv2.example.test", now - 5, None, LeaseMode::Hold));
            }
            proptest::prop_assert!(s.check(&CapsConfig::default(), &CapRequest::Release, now).is_ok());
        }

        #[test]
        fn budget_is_never_exceeded(lengths in proptest::collection::vec(1u32..3600, 1..12)) {
            let cfg = CapsConfig::default();
            let mut s = CapsState::new();
            let nodes = vec!["hv2.example.test".to_string()];
            let c = case(1);
            let mut now = T0;
            let mut used = 0i64;
            for len in lengths {
                if s.check(&cfg, &activate("t", &c, &nodes, len), now).is_ok() {
                    s.record_activation(record("t", &c, "hv2.example.test", now, Some(now + i64::from(len)), LeaseMode::Lease));
                    used += i64::from(len);
                }
                now += i64::from(len);
            }
            proptest::prop_assert!(used <= i64::from(cfg.daily_budget_s));
        }
    }
}
