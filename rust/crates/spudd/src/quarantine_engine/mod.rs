//! The quarantine coordinator (Wave 35F): playbook decision → network host → ledger → Line 3.
//!
//! [`QuarantineCoordinator::evaluate_and_execute`] takes one case's evidence and:
//!
//! 1. reads the owner's configuration from the state directory (operating mode, allowlist,
//!    network hosts, playbooks; missing files read as their safe defaults: `Trial`, an EMPTY
//!    allowlist, no network hosts, the built-in playbooks) and the circuit breaker's history
//!    from the ledger, so a restart forgets nothing;
//! 2. evaluates the enabled playbooks in file order (the first is the highest priority) with
//!    `spud_response::action_playbooks::evaluate_action_playbook`; the first decision that is not
//!    suppressed wins;
//! 3. `Suppressed` changes nothing anywhere; `DryRunWouldAct` (`Learning`) only records a
//!    `dry_run` lease and its audit row; `Execute` (`Live`) checks again (emergency stop,
//!    protected infrastructure, an active lease on the host, the breaker), records the lease
//!    *before* the network host is asked (one active lease per host, enforced by the ledger),
//!    reads and journals what an exact release needs, dispatches the quarantine, and only when
//!    the network host affirmatively confirmed it and an advisor and an executor are given and
//!    the plan offers Line 3 verbs, runs one bounded session bound to this case, host and
//!    lease, and keeps its transcript and undo handles. An unconfirmed quarantine is
//!    `pending_reconciliation` (no Line 3). The lease then waits for the owner or its end
//!    ([`QuarantineCoordinator::expire_due_leases`]).
//!
//! A release counts only when the network host confirms it; otherwise the lease is
//! `pending_release` with its error and is tried again. The emergency stop is latched in memory
//! and saved in the allowlist at once, without waiting for a running operation (a Line 3
//! session sees it within [`spud_ai::quarantine_repair::HALT_POLL`] and before every tool call),
//! then every active lease is released. Every coordinator of this process on one state
//! directory (the console's, each upkeep pass's) shares one operation lock and one stop latch,
//! and the stop is checked once more after the original state is journaled, right before the
//! network host is asked. Nothing here relaxes a check made upstream: every
//! decision is the response crate's, and every release is recorded with who and why.

pub mod drivers;
pub mod repair_door;
pub mod repair_runner;
pub mod site_facts;
pub mod store;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests;

pub use drivers::{
    BackendFuture, NetworkHostBackend, ProviderSafetyCapabilities, QuarantineDispatchOutcome, UniversalNetworkHostDriver,
    provider_safety_capabilities,
};
pub use repair_runner::{LocalConfinedExecutor, SshForcedCommandToolExecutor};
pub use store::{LeaseMode, LeaseState, LeaseUpdate, QuarantineLease, QuarantineStore, RepairSessionRecord};

use serde::Serialize;
use serde_json::json;
use spud_ai::quarantine_repair::{
    ConfinedToolExecutor, MAX_SESSION_TURNS, QUARANTINE_SESSION_SCHEMA, QuarantineRepairOutcome, QuarantineSessionRequest,
    QuarantineStepAdvisor, QuarantineToolCall, QuarantineToolResult, RepairToolVerb, SessionTiming,
    run_quarantine_session_with_halt,
};
use spud_execd::quarantine_host::QuarantineTarget;
use spud_proto::digest::sha256_hex;
use spud_response::action_playbooks::{AttackEvidence, PlannedAction, PlaybookDecision, PlaybookStepKind, evaluate_action_playbook};
use spud_response::allowlist::{
    ActionCircuitBreaker, AllowedActionHost, CIRCUIT_BREAKER_WINDOW_SECS, ProtectedInfrastructure, SiteOperatingMode,
};
use spud_response::action_playbooks::ActionPlaybook;
use spud_response::network_host::{NetworkHostConfig, MAX_QUARANTINE_LEASE_SECS, MIN_QUARANTINE_LEASE_SECS};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

/// The system actor written on automatic rows.
pub const COORDINATOR_ACTOR: &str = "spudguard-quarantine";
/// How many recent leases and sessions a summary shows.
const SUMMARY_RECENT: u32 = 25;
/// Reasons that say only that a playbook did not apply, so a more specific one is preferred.
const GENERIC_REASONS: [&str; 3] = ["insufficient_attack_evidence", "playbook_disabled", "playbook_invalid"];

/// Where the manager itself is, so every quarantine keeps it reachable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineSiteSettings {
    /// The manager's address as seen by quarantined hosts.
    pub manager_ip: IpAddr,
    /// TCP ports on the manager a quarantined host may still reach (telemetry, repair door).
    pub manager_allowed_ports: Vec<u16>,
}

/// What the console shows.
#[derive(Clone, Debug, Serialize)]
pub struct QuarantineStateSummary {
    /// The site's mode.
    pub operating_mode: SiteOperatingMode,
    /// What the mode means.
    pub operating_mode_summary: String,
    /// Whether the emergency stop is on (saved or latched).
    pub emergency_stop: bool,
    /// The breaker's limit.
    pub max_quarantines_per_hour: u32,
    /// Live quarantines opened in the last hour.
    pub quarantines_last_hour: usize,
    /// The network hosts (digests only, never secrets).
    pub network_hosts: Vec<NetworkHostConfig>,
    /// What each network host can promise (native expiry, a verified manager escape hatch), by
    /// network host id.
    pub network_host_capabilities: BTreeMap<String, ProviderSafetyCapabilities>,
    /// The allowlisted hosts.
    pub allowlisted_hosts: Vec<AllowedActionHost>,
    /// The playbooks, in priority order.
    pub action_playbooks: Vec<ActionPlaybook>,
    /// Hosts quarantined now.
    pub active_leases: Vec<QuarantineLease>,
    /// The newest leases of any state.
    pub recent_leases: Vec<QuarantineLease>,
    /// The newest Line 3 sessions.
    pub recent_repair_sessions: Vec<RepairSessionRecord>,
    /// Rows in the audit chain, or why it does not verify.
    pub audit_chain: Result<u64, String>,
}

/// What [`QuarantineCoordinator::evaluate_and_execute`] did.
#[derive(Clone, Debug)]
pub enum CoordinateResult {
    /// Nothing happened, for this reason.
    Suppressed {
        /// Stable reason code.
        reason: String,
    },
    /// `Learning`: recorded as "would act".
    DryRun {
        /// The `dry_run` lease.
        lease_id: String,
        /// What would have run.
        plan: PlannedAction,
    },
    /// `Live`: the host was quarantined.
    Executed {
        /// The lease.
        lease_id: String,
        /// What ran.
        plan: PlannedAction,
        /// What the network host answered (confirmed).
        dispatch: QuarantineDispatchOutcome,
        /// What this network host can promise.
        capabilities: ProviderSafetyCapabilities,
        /// The Line 3 session, when one ran.
        repair: Option<Box<QuarantineRepairOutcome>>,
        /// Why Line 3 did not run although the plan offered it, if so.
        line3_refused: Option<String>,
    },
    /// `Live`: the network host was asked but did not affirmatively confirm the quarantine (or
    /// failed after its original state was journaled). The lease is `pending_reconciliation`:
    /// the host may or may not be isolated; Line 3 does not run, and the lease's end (or the
    /// owner) releases it.
    PendingReconciliation {
        /// The lease.
        lease_id: String,
        /// What the network host answered, if anything.
        dispatch: Option<QuarantineDispatchOutcome>,
        /// Why it is not confirmed.
        error: String,
    },
    /// `Live`, but the chosen plan holds no quarantine step (a forensic-only playbook won):
    /// nothing for this engine to do.
    NoQuarantineStep {
        /// The plan.
        plan: PlannedAction,
        /// Why the higher-priority quarantining playbooks did not apply, if any were tried.
        quarantine_reason: Option<String>,
    },
    /// A check made after the decision refused it.
    Refused {
        /// Stable reason code.
        reason: String,
    },
    /// Reading the network host's original state failed before anything was changed; the lease
    /// is `failed`.
    Failed {
        /// The lease.
        lease_id: String,
        /// The failure.
        error: String,
    },
}

/// The orchestrator.
pub struct QuarantineCoordinator {
    state_dir: PathBuf,
    store: QuarantineStore,
    backend: Arc<dyn NetworkHostBackend>,
    site: QuarantineSiteSettings,
    timing: SessionTiming,
    /// The operation lock and emergency-stop latch, shared by every coordinator of this process
    /// on the same state directory (the console's and each upkeep pass's).
    shared: Arc<SharedControl>,
    counter: AtomicU64,
}

/// What every coordinator on one state directory shares in this process: one operation at a
/// time, and one emergency-stop latch, so a stop latched by the console is seen at once by the
/// upkeep worker (and the reverse), and a start-up reconciliation never races an operation.
#[derive(Debug, Default)]
struct SharedControl {
    op_lock: tokio::sync::Mutex<()>,
    /// Orders the emergency stop's fast path against a resume; held only for short, synchronous
    /// file and ledger writes, never across an await.
    stop_lock: std::sync::Mutex<()>,
    emergency_latched: AtomicBool,
}

/// The shared control of each state directory (by its canonical path) of this process.
static SHARED_CONTROLS: std::sync::LazyLock<std::sync::Mutex<BTreeMap<PathBuf, Arc<SharedControl>>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(BTreeMap::new()));

fn shared_control(state_dir: &Path) -> Arc<SharedControl> {
    let key = state_dir.canonicalize().unwrap_or_else(|_| state_dir.to_owned());
    let mut all = SHARED_CONTROLS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(all.entry(key).or_default())
}

/// What [`QuarantineCoordinator::emergency_stop_and_release_all`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct EmergencyStopReport {
    /// Leases whose release the network host confirmed.
    pub released: Vec<String>,
    /// Leases still `pending_release` (or otherwise not released), with why.
    pub pending: Vec<(String, String)>,
}

/// What [`QuarantineCoordinator::reconcile_on_startup`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ReconcileReport {
    /// Leases interrupted mid-operation and the state they were moved to.
    pub reconciled: Vec<(String, String)>,
    /// Leases released (their end had come, or a release was pending).
    pub released: Vec<String>,
    /// Leases still waiting for a confirmed release, with why.
    pub pending: Vec<(String, String)>,
}

impl std::fmt::Debug for QuarantineCoordinator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantineCoordinator").field("state_dir", &self.state_dir).field("site", &self.site).finish_non_exhaustive()
    }
}

/// What one Line 3 session is asked to do, besides its lease.
struct Line3Session<'a> {
    session_id: String,
    severity: spud_proto::types::Severity,
    positive_tags: &'a [String],
    allow_repair: bool,
    verbs: Vec<RepairToolVerb>,
}

/// The Line 3 verbs a lease's playbook allows on `host`, cut exactly as
/// `evaluate_action_playbook` cuts them: to the host's permissions, read-only verbs only with the
/// inspect step, repair verbs only with the repair step and a network-host quarantine. Returns
/// the verbs and whether repairs may run.
fn permitted_line3(playbook: &ActionPlaybook, host: &AllowedActionHost) -> (Vec<RepairToolVerb>, bool) {
    let steps: Vec<PlaybookStepKind> = playbook
        .steps
        .iter()
        .copied()
        .filter(|step| step.required_permission().is_none_or(|p| host.allows(p)))
        .collect();
    let has_step = |s: PlaybookStepKind| steps.contains(&s);
    let repair = has_step(PlaybookStepKind::Line3QuarantineRepair) && has_step(PlaybookStepKind::QuarantineViaNetworkHost);
    let verbs = playbook
        .allowed_line3_verbs
        .iter()
        .copied()
        .filter(|v| v.permitted_by(&host.allowed_permissions))
        .filter(|v| if v.is_read_only() { has_step(PlaybookStepKind::Line3QuarantineInspect) } else { repair })
        .filter_map(|v| RepairToolVerb::parse(v.code()).ok())
        .collect();
    (verbs, repair)
}

fn clean_signal(tag: &str) -> Option<String> {
    let ok = (3..=64).contains(&tag.len()) && tag.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'));
    ok.then(|| tag.to_owned())
}

impl QuarantineCoordinator {
    /// A coordinator with the real network-host driver, loading key files from `keys_dir`.
    pub fn open(state_dir: &Path, keys_dir: PathBuf, site: QuarantineSiteSettings) -> Result<Self, String> {
        Self::with_backend(state_dir, Arc::new(UniversalNetworkHostDriver::new(keys_dir)), site)
    }

    /// A coordinator with any backend.
    pub fn with_backend(state_dir: &Path, backend: Arc<dyn NetworkHostBackend>, site: QuarantineSiteSettings) -> Result<Self, String> {
        let store = QuarantineStore::open(state_dir)?;
        Ok(QuarantineCoordinator {
            state_dir: state_dir.to_owned(),
            store,
            backend,
            site,
            timing: SessionTiming::default(),
            shared: shared_control(state_dir),
            counter: AtomicU64::new(0),
        })
    }

    /// Bound Line 3 sessions differently (never above the runner's own ceiling).
    pub fn with_session_timing(mut self, timing: SessionTiming) -> Self {
        self.timing = timing;
        self
    }

    /// The ledger.
    pub fn store(&self) -> &QuarantineStore {
        &self.store
    }

    /// The state directory.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    fn new_lease_id(&self, case_id: &str, host_id: &str, now: i64) -> String {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let seed = format!("{case_id}\u{0}{host_id}\u{0}{now}\u{0}{n}\u{0}{nanos}\u{0}{}", std::process::id());
        let digest = sha256_hex(seed.as_bytes());
        format!("ql-{}-{}", now.max(0), digest.as_str().get(..12).unwrap_or_default())
    }

    fn breaker(&self, now: i64) -> Result<ActionCircuitBreaker, String> {
        Ok(ActionCircuitBreaker::from_history(self.store.live_opens_since(now.saturating_sub(CIRCUIT_BREAKER_WINDOW_SECS))?))
    }

    /// Everything the console's quarantine page shows.
    pub fn load_state_summary(&self) -> Result<QuarantineStateSummary, String> {
        let dir = &self.state_dir;
        let mode = store::load_operating_mode(dir)?;
        let allowlist = store::load_action_allowlist(dir)?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX)).unwrap_or(0);
        let network_hosts = store::load_network_hosts(dir)?.hosts;
        let network_host_capabilities = network_hosts.iter().map(|h| (h.id.clone(), self.backend.capabilities(h))).collect();
        Ok(QuarantineStateSummary {
            operating_mode: mode,
            operating_mode_summary: mode.summary().to_owned(),
            emergency_stop: allowlist.emergency_stop || self.shared.emergency_latched.load(Ordering::SeqCst),
            max_quarantines_per_hour: allowlist.max_quarantines_per_hour,
            quarantines_last_hour: self.breaker(now)?.in_window(now),
            network_hosts,
            network_host_capabilities,
            allowlisted_hosts: allowlist.hosts,
            action_playbooks: store::load_action_playbooks(dir)?,
            active_leases: self.store.list_active_leases()?,
            recent_leases: self.store.list_recent_leases(SUMMARY_RECENT)?,
            recent_repair_sessions: self.store.list_recent_repair_sessions(SUMMARY_RECENT)?,
            audit_chain: self.store.verify_audit_chain(),
        })
    }

    /// Change the site's mode (recorded).
    pub fn set_operating_mode(&self, mode: SiteOperatingMode, actor: &str, now: i64) -> Result<(), String> {
        let before = store::load_operating_mode(&self.state_dir)?;
        store::save_operating_mode(&self.state_dir, mode)?;
        self.store.append_audit(now, actor, "operating_mode", None, &json!({"from": before.code(), "to": mode.code()}))?;
        Ok(())
    }

    /// The target a network host is asked to quarantine or release.
    fn target(&self, lease_id: &str, host: &AllowedActionHost, lease_secs: u32, reason_code: &str, protected: &ProtectedInfrastructure) -> Result<QuarantineTarget, String> {
        let target = QuarantineTarget {
            lease_id: lease_id.to_owned(),
            host_id: host.host_id.clone(),
            target_ip: host.parsed_ip(),
            target_mac: host.target_mac.clone(),
            proxmox_vmid: host.proxmox_vmid,
            proxmox_node: host.proxmox_node.clone(),
            lease_secs,
            manager_ip: self.site.manager_ip,
            manager_allowed_ports: self.site.manager_allowed_ports.clone(),
            protected_ips: protected.protected_ips.clone(),
            protected_vmids: protected.protected_vmids.clone(),
            reason_code: reason_code.to_owned(),
        };
        target.validate().map_err(str::to_owned)?;
        Ok(target)
    }

    /// The target of an existing lease, for its release.
    fn target_from_lease(&self, lease: &QuarantineLease) -> Result<QuarantineTarget, String> {
        let node = store::load_action_allowlist(&self.state_dir)
            .ok()
            .and_then(|a| a.hosts.iter().find(|h| h.host_id == lease.host_id).and_then(|h| h.proxmox_node.clone()));
        let span = lease.expires_at.saturating_sub(lease.created_at);
        let lease_secs = u32::try_from(span.clamp(i64::from(MIN_QUARANTINE_LEASE_SECS), i64::from(MAX_QUARANTINE_LEASE_SECS)))
            .unwrap_or(MIN_QUARANTINE_LEASE_SECS);
        let target = QuarantineTarget {
            lease_id: lease.lease_id.clone(),
            host_id: lease.host_id.clone(),
            target_ip: lease.target_ip.as_deref().and_then(|s| s.parse().ok()),
            target_mac: lease.target_mac.clone(),
            proxmox_vmid: lease.proxmox_vmid,
            proxmox_node: node,
            lease_secs,
            manager_ip: self.site.manager_ip,
            manager_allowed_ports: self.site.manager_allowed_ports.clone(),
            protected_ips: Vec::new(),
            protected_vmids: Vec::new(),
            reason_code: lease.reason_code.clone(),
        };
        target.validate().map_err(str::to_owned)?;
        Ok(target)
    }

    /// Decide for one case and act within the decision. See the module documentation.
    pub async fn evaluate_and_execute(
        &self,
        evidence: &AttackEvidence,
        protected: &ProtectedInfrastructure,
        advisor: Option<&dyn QuarantineStepAdvisor>,
        executor: Option<&dyn ConfinedToolExecutor>,
        now: i64,
    ) -> Result<CoordinateResult, String> {
        let _guard = self.shared.op_lock.lock().await;
        let dir = &self.state_dir;
        let mode = store::load_operating_mode(dir)?;
        let mut allowlist = store::load_action_allowlist(dir)?;
        if self.shared.emergency_latched.load(Ordering::SeqCst) {
            allowlist.emergency_stop = true;
        }
        let network_hosts = store::load_network_hosts(dir)?;
        let playbooks = store::load_action_playbooks(dir)?;
        let breaker = self.breaker(now)?;

        let mut reasons: Vec<&'static str> = Vec::new();
        let mut chosen: Option<(PlaybookDecision, &ActionPlaybook)> = None;
        for playbook in playbooks.iter().filter(|p| p.enabled) {
            match evaluate_action_playbook(mode, &allowlist, &network_hosts, protected, &breaker, now, playbook, evidence) {
                PlaybookDecision::Suppressed { reason } => reasons.push(reason),
                decision => {
                    chosen = Some((decision, playbook));
                    break;
                }
            }
        }
        let most_specific = reasons.iter().find(|r| !GENERIC_REASONS.contains(r)).or_else(|| reasons.first()).copied();
        let Some((decision, playbook)) = chosen else {
            let reason = most_specific.unwrap_or("no_enabled_playbooks");
            return Ok(CoordinateResult::Suppressed { reason: reason.to_owned() });
        };

        match decision {
            PlaybookDecision::Suppressed { reason } => Ok(CoordinateResult::Suppressed { reason: reason.to_owned() }),
            PlaybookDecision::DryRunWouldAct(plan) => {
                let host = allowlist.find_enabled(&evidence.host_id).ok_or_else(|| "host_not_allowlisted".to_owned())?;
                let kind = network_hosts.find(&plan.network_host_id).map_or("none", |nh| nh.kind.code());
                let lease_id = self.new_lease_id(&evidence.case_id, &plan.host_id, now);
                let lease = QuarantineLease {
                    lease_id: lease_id.clone(),
                    case_id: evidence.case_id.clone(),
                    host_id: plan.host_id.clone(),
                    network_host_id: plan.network_host_id.clone(),
                    provider_kind: kind.to_owned(),
                    playbook_id: playbook.id.clone(),
                    mode: LeaseMode::LearningDryRun,
                    state: LeaseState::DryRun,
                    target_ip: host.target_ip.clone(),
                    target_mac: host.target_mac.clone(),
                    proxmox_vmid: host.proxmox_vmid,
                    provider_ref: None,
                    created_at: now,
                    expires_at: now.saturating_add(i64::from(plan.lease_secs)),
                    released_at: None,
                    release_actor: None,
                    release_reason: None,
                    reason_code: playbook.id.clone(),
                    require_owner_release: plan.require_owner_release,
                    last_error: None,
                };
                self.store.record_dry_run(&lease, COORDINATOR_ACTOR, now)?;
                Ok(CoordinateResult::DryRun { lease_id, plan })
            }
            PlaybookDecision::Execute(plan) => {
                if !plan.quarantines() {
                    let quarantine_reason = most_specific.map(str::to_owned);
                    return Ok(CoordinateResult::NoQuarantineStep { plan, quarantine_reason });
                }
                self.execute_plan(evidence, protected, advisor, executor, &allowlist, &network_hosts, playbook, plan, now).await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_plan(
        &self,
        evidence: &AttackEvidence,
        protected: &ProtectedInfrastructure,
        advisor: Option<&dyn QuarantineStepAdvisor>,
        executor: Option<&dyn ConfinedToolExecutor>,
        allowlist: &spud_response::allowlist::HostActionAllowlist,
        network_hosts: &spud_response::network_host::NetworkHostsConfig,
        playbook: &ActionPlaybook,
        plan: PlannedAction,
        now: i64,
    ) -> Result<CoordinateResult, String> {
        // Checked again here, after the decision and under the operation lock.
        if allowlist.emergency_stop || self.shared.emergency_latched.load(Ordering::SeqCst) {
            return Ok(CoordinateResult::Refused { reason: "emergency_stop_active".to_owned() });
        }
        if !plan.quarantines() {
            return Ok(CoordinateResult::NoQuarantineStep { plan, quarantine_reason: None });
        }
        let Some(host) = allowlist.find_enabled(&plan.host_id) else {
            return Ok(CoordinateResult::Refused { reason: "host_not_allowlisted".to_owned() });
        };
        if let Some(reason) = protected.is_protected(&evidence.host_id, None, None) {
            return Ok(CoordinateResult::Refused { reason: reason.to_owned() });
        }
        if let Some(reason) = protected.is_protected(&host.host_id, host.parsed_ip(), host.proxmox_vmid) {
            return Ok(CoordinateResult::Refused { reason: reason.to_owned() });
        }
        let Some(nh) = network_hosts.find(&plan.network_host_id) else {
            return Ok(CoordinateResult::Refused { reason: "network_host_missing".to_owned() });
        };
        if self.store.active_lease_for_host(&host.host_id)?.is_some() {
            return Ok(CoordinateResult::Refused { reason: "host_already_quarantined".to_owned() });
        }
        let mut breaker = self.breaker(now)?;
        if !breaker.check_and_record(now, allowlist.max_quarantines_per_hour) {
            return Ok(CoordinateResult::Refused { reason: "circuit_breaker_open".to_owned() });
        }
        let lease_id = self.new_lease_id(&evidence.case_id, &host.host_id, now);
        let target = match self.target(&lease_id, host, plan.lease_secs, &playbook.id, protected) {
            Ok(t) => t,
            Err(reason) => return Ok(CoordinateResult::Refused { reason }),
        };

        // The lease is on record before the network host is asked: a crash in between leaves a
        // lease that its end will release (a harmless release if nothing was applied).
        let lease = QuarantineLease {
            lease_id: lease_id.clone(),
            case_id: evidence.case_id.clone(),
            host_id: host.host_id.clone(),
            network_host_id: nh.id.clone(),
            provider_kind: nh.kind.code().to_owned(),
            playbook_id: playbook.id.clone(),
            mode: LeaseMode::Live,
            state: LeaseState::Quarantined,
            target_ip: target.target_ip.map(|ip| ip.to_canonical().to_string()),
            target_mac: target.target_mac.clone(),
            proxmox_vmid: target.proxmox_vmid,
            provider_ref: None,
            created_at: now,
            expires_at: now.saturating_add(i64::from(plan.lease_secs)),
            released_at: None,
            release_actor: None,
            release_reason: None,
            reason_code: playbook.id.clone(),
            require_owner_release: plan.require_owner_release,
            last_error: None,
        };
        // The ledger refuses a second active lease for the host (checked in the same
        // transaction, and by a partial unique index).
        if let Err(e) = self.store.insert_lease(&lease, COORDINATOR_ACTOR, now) {
            if e == "host_already_quarantined" {
                return Ok(CoordinateResult::Refused { reason: e });
            }
            return Err(e);
        }
        let capabilities = self.backend.capabilities(nh);

        // What an exact release needs is read, validated and journaled before any change.
        let prepared = match self.backend.prepare_quarantine(nh, &target, now).await {
            Ok(p) => p.provider_ref,
            Err(error) => {
                let update = LeaseUpdate { last_error: Some(error.clone()), ..LeaseUpdate::default() };
                self.store.update_lease_state(&lease_id, LeaseState::Failed, COORDINATOR_ACTOR, &update, now)?;
                return Ok(CoordinateResult::Failed { lease_id, error });
            }
        };
        if let Some(journal) = prepared.as_deref() {
            self.store.journal_provider_state(&lease_id, COORDINATOR_ACTOR, journal, now)?;
        }

        // The last check before the network host is asked to change anything: an emergency stop
        // latched (by any coordinator on this state directory) or saved while the original state
        // was read ends here, with nothing dispatched.
        if self.emergency_stop_on() {
            let error = "emergency_stop_active".to_owned();
            let update = LeaseUpdate { last_error: Some(error.clone()), ..LeaseUpdate::default() };
            self.store.update_lease_state(&lease_id, LeaseState::Failed, COORDINATOR_ACTOR, &update, now)?;
            self.store.append_audit(now, COORDINATOR_ACTOR, "dispatch_aborted_emergency_stop", Some(&lease_id), &json!({}))?;
            return Ok(CoordinateResult::Refused { reason: error });
        }

        // From here the network host may have changed something: nothing but an affirmative
        // confirmation counts, and anything else waits for reconciliation and its release.
        let dispatch = match self.backend.quarantine(nh, &target, prepared.as_deref(), now).await {
            Ok(d) if d.confirmed && d.applied => d,
            Ok(d) => {
                let error = format!("quarantine_unconfirmed: {}", d.detail);
                let update = LeaseUpdate {
                    last_error: Some(error.clone()),
                    provider_ref: d.provider_ref.clone(),
                    ..LeaseUpdate::default()
                };
                self.store.update_lease_state(&lease_id, LeaseState::PendingReconciliation, COORDINATOR_ACTOR, &update, now)?;
                return Ok(CoordinateResult::PendingReconciliation { lease_id, dispatch: Some(d), error });
            }
            Err(error) => {
                let update = LeaseUpdate { last_error: Some(error.clone()), ..LeaseUpdate::default() };
                self.store.update_lease_state(&lease_id, LeaseState::PendingReconciliation, COORDINATOR_ACTOR, &update, now)?;
                return Ok(CoordinateResult::PendingReconciliation { lease_id, dispatch: None, error });
            }
        };
        let update = LeaseUpdate { provider_ref: dispatch.provider_ref.clone(), ..LeaseUpdate::default() };

        let verbs: Vec<RepairToolVerb> =
            plan.allowed_line3_verbs.iter().filter_map(|v| RepairToolVerb::parse(v.code()).ok()).collect();
        let wants_line3 = (plan.steps.contains(&PlaybookStepKind::Line3QuarantineInspect)
            || plan.steps.contains(&PlaybookStepKind::Line3QuarantineRepair))
            && !verbs.is_empty();
        let mut repair = None;
        let mut line3_refused = None;
        match (advisor, executor) {
            (Some(advisor), Some(executor)) if wants_line3 => {
                let request = match self.line3_request(evidence, &lease, &plan, verbs, executor) {
                    Ok(r) => r,
                    Err(reason) => {
                        self.store.update_lease_state(&lease_id, LeaseState::AwaitingRelease, COORDINATOR_ACTOR, &update, now)?;
                        self.store.append_audit(now, COORDINATOR_ACTOR, "line3_refused", Some(&lease_id), &json!({ "reason": reason }))?;
                        return Ok(CoordinateResult::Executed { lease_id, plan, dispatch, capabilities, repair, line3_refused: Some(reason) });
                    }
                };
                self.store.update_lease_state(&lease_id, LeaseState::Repairing, COORDINATOR_ACTOR, &update, now)?;
                let (outcome, secs) = self.run_line3(&request, advisor, executor, now).await;
                let finished = now.saturating_add(i64::try_from(secs).unwrap_or(i64::MAX));
                let record = RepairSessionRecord {
                    session_id: outcome.session_id.clone(),
                    lease_id: lease_id.clone(),
                    case_id: lease.case_id.clone(),
                    host_id: lease.host_id.clone(),
                    provider_label: outcome.provider_label.clone(),
                    status: outcome.status.code().to_owned(),
                    stop_code: Some(outcome.stop_code.clone()),
                    summary: outcome.summary.clone(),
                    why: outcome.why.clone(),
                    recommend_release: outcome.recommend_release,
                    turns_json: serde_json::to_string(&outcome.turns).map_err(|_| "repair_turns_unserialisable")?,
                    undo_ids_json: serde_json::to_string(&outcome.undo_snapshot_ids).map_err(|_| "repair_undo_unserialisable")?,
                    started_at: now,
                    finished_at: finished,
                };
                self.store.save_repair_session(&record, finished)?;
                // An emergency release may already have ended the lease while the session wound
                // down; that is not an error here.
                match self.store.update_lease_state(&lease_id, LeaseState::AwaitingRelease, COORDINATOR_ACTOR, &LeaseUpdate::default(), finished) {
                    Ok(_) => {}
                    Err(e) if e == "lease_already_ended" => {}
                    Err(e) => return Err(e),
                }
                repair = Some(Box::new(outcome));
            }
            _ => {
                if wants_line3 {
                    line3_refused = Some("line3_not_configured".to_owned());
                }
                self.store.update_lease_state(&lease_id, LeaseState::AwaitingRelease, COORDINATOR_ACTOR, &update, now)?;
            }
        }
        Ok(CoordinateResult::Executed { lease_id, plan, dispatch, capabilities, repair, line3_refused })
    }

    /// The Line 3 request for a lease the coordinator just quarantined, bound to that lease's
    /// case, host and id, with the case's own attack signals (never a made-up one), and the
    /// executor bound to the same lease.
    fn line3_request(
        &self,
        evidence: &AttackEvidence,
        lease: &QuarantineLease,
        plan: &PlannedAction,
        verbs: Vec<RepairToolVerb>,
        executor: &dyn ConfinedToolExecutor,
    ) -> Result<QuarantineSessionRequest, String> {
        if self.shared.emergency_latched.load(Ordering::SeqCst) {
            return Err("emergency_stop_active".to_owned());
        }
        if evidence.case_id != lease.case_id || evidence.host_id != lease.host_id || plan.host_id != lease.host_id {
            return Err("line3_binding_mismatch".to_owned());
        }
        if plan.network_host_id != lease.network_host_id {
            return Err("line3_binding_mismatch".to_owned());
        }
        let session = Line3Session {
            session_id: format!("qs-{}", lease.lease_id),
            severity: evidence.severity,
            positive_tags: &evidence.positive_tags,
            allow_repair: plan.steps.contains(&PlaybookStepKind::Line3QuarantineRepair),
            verbs,
        };
        self.line3_session_request(lease, session, executor)
    }

    /// The Line 3 request for one session on `lease`: refused while the emergency stop is on,
    /// for anything but a live lease, and without at least one of the case's own attack signals
    /// (never a made-up one); the executor is bound to the same lease before anything runs.
    fn line3_session_request(
        &self,
        lease: &QuarantineLease,
        session: Line3Session<'_>,
        executor: &dyn ConfinedToolExecutor,
    ) -> Result<QuarantineSessionRequest, String> {
        if self.shared.emergency_latched.load(Ordering::SeqCst) {
            return Err("emergency_stop_active".to_owned());
        }
        if lease.mode != LeaseMode::Live {
            return Err("line3_binding_mismatch".to_owned());
        }
        let mut signals: Vec<String> = Vec::new();
        for tag in session.positive_tags.iter().filter_map(|t| clean_signal(t)) {
            if !signals.contains(&tag) && signals.len() < 16 {
                signals.push(tag);
            }
        }
        if signals.is_empty() {
            return Err("line3_no_attack_signals".to_owned());
        }
        executor.bind_lease(&lease.lease_id).map_err(|e| format!("line3_executor_refused: {e}"))?;
        Ok(QuarantineSessionRequest {
            schema: QUARANTINE_SESSION_SCHEMA.to_owned(),
            session_id: session.session_id,
            case_id: lease.case_id.clone(),
            host_id: lease.host_id.clone(),
            network_host_id: lease.network_host_id.clone(),
            quarantine_lease_id: lease.lease_id.clone(),
            lease_expires_at: lease.expires_at,
            severity: session.severity.as_str().to_owned(),
            positive_signals: signals,
            allow_repair_verbs: session.allow_repair,
            allowed_verbs: session.verbs,
            max_turns: MAX_SESSION_TURNS,
        })
    }

    /// One bounded Line 3 session, halted at once by the emergency stop or the lease's end.
    /// Returns the outcome and its running time in seconds.
    async fn run_line3(
        &self,
        request: &QuarantineSessionRequest,
        advisor: &dyn QuarantineStepAdvisor,
        executor: &dyn ConfinedToolExecutor,
        now: i64,
    ) -> (QuarantineRepairOutcome, u64) {
        let start = Instant::now();
        let clock = move || now.saturating_add(i64::try_from(start.elapsed().as_secs()).unwrap_or(i64::MAX));
        let latch = &self.shared.emergency_latched;
        let halt = move || latch.load(Ordering::SeqCst).then_some("emergency_stop_active");
        let outcome = run_quarantine_session_with_halt(request, advisor, executor, self.timing, &clock, &halt).await;
        (outcome, start.elapsed().as_secs())
    }

    /// Line 3's bounded session on a lease that already holds its host, asked for by the owner
    /// (Wave 35H). Only a live lease that holds its host now (`quarantined` or
    /// `awaiting_release`, not past its end) is inspected, never while the emergency stop is on,
    /// and only with the verbs its playbook allows on the host's allowlist entry, cut exactly as
    /// the decision cuts them ([`permitted_line3`]). The request is bound to the lease's case,
    /// host and id, carries only the case's own attack signals (none refuses), and the executor
    /// must bind to the same lease (Wave 36B), all before the lease changes. The lease is
    /// `repairing` while the session runs (halted at once by the emergency stop or the lease's
    /// end) and `awaiting_release` after it; the session is kept under its own id, so an earlier
    /// session of the lease is never overwritten. `severity` and `positive_tags` describe the
    /// lease's case, as the caller read it.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_line3_for_lease(
        &self,
        lease_id: &str,
        severity: spud_proto::types::Severity,
        positive_tags: &[String],
        advisor: &dyn QuarantineStepAdvisor,
        executor: &dyn ConfinedToolExecutor,
        actor: &str,
        now: i64,
    ) -> Result<(QuarantineRepairOutcome, RepairSessionRecord), String> {
        let _guard = self.shared.op_lock.lock().await;
        let allowlist = store::load_action_allowlist(&self.state_dir)?;
        if allowlist.emergency_stop || self.shared.emergency_latched.load(Ordering::SeqCst) {
            return Err("emergency_stop_active".to_owned());
        }
        let lease = self.store.get_lease(lease_id)?.ok_or_else(|| "lease_unknown".to_owned())?;
        if lease.mode != LeaseMode::Live || !matches!(lease.state, LeaseState::Quarantined | LeaseState::AwaitingRelease) {
            return Err("lease_not_active".to_owned());
        }
        if lease.expires_at <= now {
            return Err("lease_expired".to_owned());
        }
        let host = allowlist.find_enabled(&lease.host_id).ok_or_else(|| "host_not_allowlisted".to_owned())?;
        let playbooks = store::load_action_playbooks(&self.state_dir)?;
        let playbook = playbooks.iter().find(|p| p.id == lease.playbook_id).ok_or_else(|| "playbook_missing".to_owned())?;
        let (verbs, allow_repair) = permitted_line3(playbook, host);
        if verbs.is_empty() {
            return Err("no_line3_verbs_permitted".to_owned());
        }
        let session = Line3Session { session_id: format!("qs-{lease_id}-r{}", now.max(0)), severity, positive_tags, allow_repair, verbs };
        let request = self.line3_session_request(&lease, session, executor)?;
        self.store.update_lease_state(lease_id, LeaseState::Repairing, actor, &LeaseUpdate::default(), now)?;
        let (outcome, took) = self.run_line3(&request, advisor, executor, now).await;
        let finished = now.saturating_add(i64::try_from(took).unwrap_or(i64::MAX));
        let record = RepairSessionRecord {
            session_id: outcome.session_id.clone(),
            lease_id: lease_id.to_owned(),
            case_id: lease.case_id.clone(),
            host_id: lease.host_id.clone(),
            provider_label: outcome.provider_label.clone(),
            status: outcome.status.code().to_owned(),
            stop_code: Some(outcome.stop_code.clone()),
            summary: outcome.summary.clone(),
            why: outcome.why.clone(),
            recommend_release: outcome.recommend_release,
            turns_json: serde_json::to_string(&outcome.turns).map_err(|_| "repair_turns_unserialisable")?,
            undo_ids_json: serde_json::to_string(&outcome.undo_snapshot_ids).map_err(|_| "repair_undo_unserialisable")?,
            started_at: now,
            finished_at: finished,
        };
        let saved = self.store.save_repair_session(&record, finished);
        // Whatever happened to the transcript, the lease leaves `repairing`: it waits for the
        // owner or its end again. A lease that has already ended is not an error here.
        match self.store.update_lease_state(lease_id, LeaseState::AwaitingRelease, actor, &LeaseUpdate::default(), finished) {
            Ok(_) => {}
            Err(e) if e == "lease_already_ended" => {}
            Err(e) => return Err(e),
        }
        saved?;
        Ok((outcome, record))
    }

    /// Release one lease on its network host. Only a confirmed release records `state`; anything
    /// else leaves the lease `pending_release` with its error (written only when it changed), to
    /// be tried again.
    async fn release_one(&self, lease: &QuarantineLease, state: LeaseState, actor: &str, reason: &str, now: i64) -> Result<(), String> {
        let hosts = store::load_network_hosts(&self.state_dir)?;
        let result = match hosts.find(&lease.network_host_id) {
            None => Err("network_host_missing".to_owned()),
            Some(nh) => match self.target_from_lease(lease) {
                Ok(target) => match self.backend.release(nh, &target, lease.provider_ref.as_deref(), now).await {
                    Ok(d) if d.confirmed && !d.applied => Ok(()),
                    Ok(d) => Err(format!("release_unconfirmed: {}", d.detail)),
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            },
        };
        match result {
            Ok(()) => {
                let update = LeaseUpdate { reason: Some(reason.to_owned()), ..LeaseUpdate::default() };
                self.store.update_lease_state(&lease.lease_id, state, actor, &update, now)?;
                Ok(())
            }
            Err(e) => {
                if lease.state != LeaseState::PendingRelease {
                    let update = LeaseUpdate { last_error: Some(e.clone()), ..LeaseUpdate::default() };
                    self.store.update_lease_state(&lease.lease_id, LeaseState::PendingRelease, actor, &update, now)?;
                } else if lease.last_error.as_deref() != Some(e.as_str()) {
                    self.store.note_lease_error(&lease.lease_id, actor, &e, now)?;
                }
                Err(e)
            }
        }
    }

    /// Release every active lease whose end has come and that does not wait for the owner, and
    /// every lease whose release is pending. Returns the leases released; a release that is not
    /// confirmed stays `pending_release` with its error and is tried again next time.
    pub async fn expire_due_leases(&self, now: i64) -> Vec<String> {
        let _guard = self.shared.op_lock.lock().await;
        self.release_due(now).await.0
    }

    async fn release_due(&self, now: i64) -> (Vec<String>, Vec<(String, String)>) {
        let Ok(due) = self.store.list_due_leases(now) else { return (Vec::new(), Vec::new()) };
        let mut released = Vec::new();
        let mut pending = Vec::new();
        for lease in due {
            match self.release_one(&lease, LeaseState::Expired, COORDINATOR_ACTOR, "lease_ended", now).await {
                Ok(()) => released.push(lease.lease_id),
                Err(e) => pending.push((lease.lease_id, e)),
            }
        }
        (released, pending)
    }

    /// An operator releases one lease (a `dry_run` row is just closed).
    pub async fn release_lease(&self, lease_id: &str, actor: &str, reason: &str, now: i64) -> Result<(), String> {
        let _guard = self.shared.op_lock.lock().await;
        let lease = self.store.get_lease(lease_id)?.ok_or_else(|| "lease_unknown".to_owned())?;
        if lease.state == LeaseState::DryRun {
            let update = LeaseUpdate { reason: Some(reason.to_owned()), ..LeaseUpdate::default() };
            self.store.update_lease_state(lease_id, LeaseState::Released, actor, &update, now)?;
            return Ok(());
        }
        if !lease.state.is_active() {
            return Err("lease_not_active".to_owned());
        }
        self.release_one(&lease, LeaseState::Released, actor, reason, now).await
    }

    /// Latch the emergency stop in memory at once, for every coordinator of this process on the
    /// same state directory, before any file is read: nothing is dispatched after this returns
    /// (an operation already past its last check halts at the next one), and a running Line 3
    /// session stops before its next tool call. Saving it is [`Self::emergency_stop_and_release_all`].
    pub fn latch_emergency_stop(&self) {
        self.shared.emergency_latched.store(true, Ordering::SeqCst);
    }

    /// Whether the emergency stop is latched in memory (by this or another coordinator on the
    /// same state directory).
    pub fn emergency_latched(&self) -> bool {
        self.shared.emergency_latched.load(Ordering::SeqCst)
    }

    /// Whether the emergency stop is on, latched or saved. An allowlist that cannot be read
    /// counts as on: nothing is dispatched on a stop that cannot be checked.
    fn emergency_stop_on(&self) -> bool {
        self.emergency_latched() || !store::load_action_allowlist(&self.state_dir).is_ok_and(|a| !a.emergency_stop)
    }

    /// Latch and save the emergency stop, with its audit row, without waiting for any running
    /// operation.
    fn persist_emergency_stop(&self, actor: &str, now: i64) -> Result<(), String> {
        let _stop = self.shared.stop_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        self.shared.emergency_latched.store(true, Ordering::SeqCst);
        let saved = store::load_action_allowlist(&self.state_dir).and_then(|mut a| {
            a.emergency_stop = true;
            store::save_action_allowlist(&self.state_dir, &a)
        });
        let active = self.store.list_active_leases().map(|l| l.len()).unwrap_or(0);
        self.store.append_audit(
            now,
            actor,
            "emergency_stop",
            None,
            &json!({"active_leases": active, "saved": saved.is_ok(), "error": saved.as_ref().err()}),
        )?;
        saved.map_err(|e| format!("emergency_stop_not_saved: {e}"))
    }

    /// Stop everything: latch and save the emergency stop at once (a running Line 3 session
    /// halts before its next tool call), then, once the running operation has let go, release
    /// every active lease. The stop stays on either way; leases whose release the network host
    /// did not confirm stay `pending_release` and are listed in the report.
    pub async fn emergency_stop_and_release_all(&self, actor: &str, now: i64) -> Result<EmergencyStopReport, String> {
        let persisted = self.persist_emergency_stop(actor, now);
        let _guard = self.shared.op_lock.lock().await;
        let active = self.store.list_active_leases()?;
        let mut report = EmergencyStopReport::default();
        for lease in &active {
            match self.release_one(lease, LeaseState::EmergencyReleased, actor, "emergency_stop", now).await {
                Ok(()) => report.released.push(lease.lease_id.clone()),
                Err(e) => report.pending.push((lease.lease_id.clone(), e)),
            }
        }
        if !report.pending.is_empty() {
            let failed: Vec<_> = report.pending.iter().map(|(id, e)| json!({"lease_id": id, "error": e})).collect();
            self.store.append_audit(now, actor, "emergency_release_failed", None, &json!({ "failed": failed }))?;
        }
        persisted?;
        Ok(report)
    }

    /// Turn the emergency stop off again (recorded). Serialized with every other operation, and
    /// refused while any lease may still hold a host (`pending_release`, quarantined…).
    pub async fn resume_from_emergency_stop(&self, actor: &str, now: i64) -> Result<(), String> {
        let _guard = self.shared.op_lock.lock().await;
        let _stop = self.shared.stop_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = self.store.list_active_leases()?;
        if !active.is_empty() {
            let ids: Vec<&str> = active.iter().map(|l| l.lease_id.as_str()).collect();
            self.store.append_audit(now, actor, "emergency_resume_refused", None, &json!({ "active_leases": ids }))?;
            return Err("emergency_release_incomplete".to_owned());
        }
        let mut allowlist = store::load_action_allowlist(&self.state_dir)?;
        allowlist.emergency_stop = false;
        store::save_action_allowlist(&self.state_dir, &allowlist)?;
        self.shared.emergency_latched.store(false, Ordering::SeqCst);
        self.store.append_audit(now, actor, "emergency_resume", None, &json!({}))?;
        Ok(())
    }

    /// After a restart: settle leases an interrupted run left mid-operation, then release what
    /// is due or pending. A `repairing` lease (its session died with the process) waits for
    /// release; a `quarantined` lease (the dispatch was interrupted) is checked on its network
    /// host and waits for release only when the quarantine is confirmed in force, otherwise it
    /// is `pending_reconciliation`.
    pub async fn reconcile_on_startup(&self, now: i64) -> Result<ReconcileReport, String> {
        let _guard = self.shared.op_lock.lock().await;
        let mut report = ReconcileReport::default();
        let hosts = store::load_network_hosts(&self.state_dir)?;
        for lease in self.store.list_active_leases()? {
            let next = match lease.state {
                LeaseState::Repairing => (LeaseState::AwaitingRelease, "line3_session_interrupted".to_owned()),
                LeaseState::Quarantined => {
                    let status = match (hosts.find(&lease.network_host_id), self.target_from_lease(&lease)) {
                        (Some(nh), Ok(target)) => self.backend.status(nh, &target, lease.provider_ref.as_deref(), now).await,
                        (None, _) => Err("network_host_missing".to_owned()),
                        (_, Err(e)) => Err(e),
                    };
                    match status {
                        Ok(d) if d.confirmed && d.applied => (LeaseState::AwaitingRelease, "dispatch_interrupted_confirmed".to_owned()),
                        Ok(d) => (LeaseState::PendingReconciliation, format!("dispatch_interrupted_unconfirmed: {}", d.detail)),
                        Err(e) => (LeaseState::PendingReconciliation, format!("dispatch_interrupted_unconfirmed: {e}")),
                    }
                }
                _ => continue,
            };
            let update = LeaseUpdate { last_error: Some(next.1.clone()), ..LeaseUpdate::default() };
            self.store.update_lease_state(&lease.lease_id, next.0, COORDINATOR_ACTOR, &update, now)?;
            report.reconciled.push((lease.lease_id, next.0.code().to_owned()));
        }
        let (released, pending) = self.release_due(now).await;
        report.released = released;
        report.pending = pending;
        Ok(report)
    }

    /// Undo one repair of a lease's Line 3 session exactly, on the owner's word. The session
    /// must belong to this lease (its case, host and id), the lease must still hold its host,
    /// the undo handle must be this lease's, and the executor must bind to the same lease.
    pub fn undo_repair(
        &self,
        lease_id: &str,
        undo_id: &str,
        executor: &dyn ConfinedToolExecutor,
        actor: &str,
        now: i64,
    ) -> Result<QuarantineToolResult, String> {
        let lease = self.store.get_lease(lease_id)?.ok_or_else(|| "lease_unknown".to_owned())?;
        if lease.mode != LeaseMode::Live || !lease.state.is_active() {
            return Err("lease_not_active".to_owned());
        }
        let session = self.store.get_repair_session_for_lease(lease_id)?.ok_or_else(|| "repair_session_unknown".to_owned())?;
        if session.lease_id != lease.lease_id || session.case_id != lease.case_id || session.host_id != lease.host_id {
            return Err("repair_binding_mismatch".to_owned());
        }
        let own_prefix = format!("undo-{lease_id}-");
        if !undo_id.starts_with(&own_prefix) || !session.undo_ids().iter().any(|u| u == undo_id) {
            return Err("unknown_undo_snapshot".to_owned());
        }
        executor.bind_lease(lease_id).map_err(|e| format!("repair_executor_refused: {e}"))?;
        let call = QuarantineToolCall::new(RepairToolVerb::ExactUndoRepair, Some(undo_id), "The owner asked for an exact undo of this repair.");
        call.validate(true, &[RepairToolVerb::ExactUndoRepair]).map_err(str::to_owned)?;
        let result = executor.execute(&call);
        self.store.append_audit(
            now,
            actor,
            "repair_undo",
            Some(lease_id),
            &json!({"undo_id": undo_id, "ok": result.ok, "code": result.code}),
        )?;
        Ok(result)
    }

    /// Reach a configured network host without changing anything.
    pub async fn test_network_host(&self, network_host_id: &str, now: i64) -> Result<QuarantineDispatchOutcome, String> {
        let hosts = store::load_network_hosts(&self.state_dir)?;
        let nh = hosts.find(network_host_id).ok_or_else(|| "network_host_missing".to_owned())?;
        self.backend.test_connection(nh, now).await
    }
}
