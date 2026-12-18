//! Actions & Quarantine for the console (Wave 35H-Wire): the console's
//! [`spud_console::bridges::QuarantineActionsUiBridge`] over the manager's quarantine engine
//! ([`crate::quarantine_engine::QuarantineCoordinator`]), in the manager's own state directory.
//!
//! **Off unless the console names `allow_quarantine_actions`** (which needs `operator_store`):
//! [`crate::live_console::ui_bridges`] wires nothing otherwise. The console calls every method
//! that changes something only after a signed-in session, its CSRF token, the `Origin` check and
//! a live admin unlock, and writes its own audit row first; each change is then written here in
//! the engine's hash-chained ledger (`quarantine-actions.sqlite`) with the actor.
//!
//! - **Protected infrastructure is refused before anything is saved**: a machine of the allowlist
//!   that is the manager, a gateway, a name server, a time source, the owner's address, a network
//!   host's own endpoint or one of SpudGuard's names is never saved or switched on
//!   (`protected_infrastructure`), whatever the form says ([`QuarantineSiteFacts::protected`]).
//! - **A network host's secret is kept by the manager alone**: written once, owner-only (`0600`),
//!   content-addressed in `model_keys_dir` as `<sha256>.key` (the name the network-host driver
//!   reads and checks), never over a file already there, the typed text wiped from memory, and
//!   never given back. The configuration names its digest only.
//! - **Nothing waits without end**: every call that reaches a network host or Line 3 runs on a
//!   thread of its own within the console's time for the request; the emergency stop is saved
//!   before any release is asked, so it holds even when the releases outlast the request.
//! - **Line 3 touches a quarantined machine only through its repair door** (`repair_doors` of
//!   [`crate::quarantine_engine::site_facts::QUARANTINE_SITE_FILE`]: the machine's own
//!   forced-command helper over SSH): never this machine's files. Line 3 is the console's external
//!   agent when one is in force and signs (HMAC), else the file's `line3_model`.

use super::{line3_in_force, on_own_thread, on_own_thread_within, unix_now, LINE3_CALL_SECONDS};
use crate::console_changes::ConsoleChangesSection;
use crate::live_console::LiveReader;
use crate::quarantine_engine::site_facts::{QuarantineSiteFacts, load_site_file};
use crate::quarantine_engine::{
    LeaseMode, LeaseState, LeaseUpdate, NetworkHostBackend, QuarantineCoordinator, QuarantineLease, RepairSessionRecord,
    SshForcedCommandToolExecutor, UniversalNetworkHostDriver, store,
};
use crate::{Error, Result};
use serde_json::json;
use spud_ai::quarantine_repair::{
    ConfinedToolExecutor, HttpModelQuarantineAdvisor, QuarantineStepAdvisor, QuarantineTurnRecord, SessionTiming, WebhookQuarantineAdvisor,
};
use spud_console::bridges::{
    AllowedActionHost, BridgeError, NetworkHostAuth, NetworkHostConfig, QuarantineDashboardSnapshot, QuarantineLeaseView, RepairSessionView,
    RepairTurnView, SiteOperatingMode,
};
use spud_response::network_host::{NETWORK_HOSTS_SCHEMA, NetworkHostsConfig};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use zeroize::Zeroizing;

/// Longest one step of Line 3 may take when the console asks for a repair.
pub(crate) const REPAIR_STEP_SECONDS: u64 = 8;
/// Longest the whole session may take: within [`LINE3_CALL_SECONDS`], itself within the
/// console's time for the request.
pub(crate) const REPAIR_SESSION_SECONDS: u64 = 15;
const _: () = assert!(REPAIR_STEP_SECONDS < REPAIR_SESSION_SECONDS && REPAIR_SESSION_SECONDS < LINE3_CALL_SECONDS);
/// Longest one request to a network host may take from the console.
pub(crate) const NETWORK_HOST_SECONDS: u64 = 8;
/// Longest the leases that are due are released for while a page is drawn.
const SNAPSHOT_EXPIRY_SECONDS: u64 = 3;
/// Longest an emergency stop's releases are waited for; they go on after that.
const EMERGENCY_WAIT_SECONDS: u64 = super::UI_CALL_SECONDS;
/// Largest secret typed for a network host.
const MAX_SECRET_BYTES: usize = 4096;
/// Most leases whose repair sessions a snapshot reads.
const MAX_VIEWED_SESSIONS: usize = 50;

/// Codes the engine answers with, given back as they are; anything else is named by its kind.
const KNOWN_CODES: [&str; 72] = [
    "auth_not_http",
    "emergency_release_incomplete",
    "executor_bound_to_other_lease",
    "line3_binding_mismatch",
    "line3_no_attack_signals",
    "proxmox_original_state_missing",
    "quarantine_engine_busy",
    "repair_binding_mismatch",
    "undo_snapshot_other_lease",
    "circuit_breaker_open",
    "emergency_stop_active",
    "endpoint_invalid",
    "endpoint_local_not_allowed",
    "host_already_quarantined",
    "host_id_invalid",
    "host_not_allowlisted",
    "lease_already_ended",
    "lease_expired",
    "lease_id_invalid",
    "lease_not_active",
    "lease_secs_out_of_range",
    "lease_unknown",
    "manager_escape_hatch_required",
    "manager_ip_invalid",
    "mikrotik_release_needs_entry_id",
    "mikrotik_reply_invalid",
    "network_host_client_failed",
    "network_host_connect_failed",
    "network_host_disabled",
    "network_host_missing",
    "network_host_reply_too_large",
    "network_host_request_failed",
    "network_host_timeout",
    "no_line3_verbs_permitted",
    "pfsense_alias_not_found",
    "pfsense_needs_alias_id",
    "pfsense_reply_invalid",
    "playbook_missing",
    "program_spawn_failed",
    "program_timeout",
    "proxmox_node_missing",
    "proxmox_vmid_missing",
    "proxmox_vmid_protected",
    "pve_nic_already_on_quarantine_vlan",
    "pve_nic_firewall_off",
    "pve_original_nic_unknown",
    "quarantine_store_sql",
    "reason_code_invalid",
    "repair_session_unknown",
    "secret_digest_mismatch",
    "secret_empty",
    "secret_not_text",
    "secret_sha256_invalid",
    "secret_sha256_required",
    "ssh_endpoint_invalid",
    "ssh_helper_refused",
    "target_ip_is_manager",
    "target_ip_protected",
    "target_selector_missing",
    "ubus_login_failed",
    "ubus_reply_invalid",
    "ubus_rpc_error",
    "unknown_undo_snapshot",
    "webhook_refused",
    "undo_already_restored",
    "undo_target_exists",
    "undo_vault_unwritable",
    "undo_snapshot_invalid",
    "refused_protected_target",
    "refused_symlink",
    "target_missing",
    "unit_verbs_need_live_root",
];

/// The engine's error as a stable code: a known code as it is, a configuration file's error by
/// the file, a key file's by its kind, anything else `quarantine_action_failed`. Never the text.
pub(crate) fn engine_code(error: &str) -> &'static str {
    if let Some(code) = KNOWN_CODES.iter().find(|c| **c == error) {
        return code;
    }
    let by_kind: [(&str, &'static str); 13] = [
        ("line3_executor_refused", "line3_executor_refused"),
        ("repair_executor_refused", "repair_executor_refused"),
        ("release_unconfirmed", "release_unconfirmed"),
        ("quarantine_unconfirmed", "quarantine_unconfirmed"),
        (store::NETWORK_HOSTS_FILE, "network_hosts_invalid"),
        (store::ACTION_ALLOWLIST_FILE, "allowlist_invalid"),
        (store::ACTION_PLAYBOOKS_FILE, "playbooks_invalid"),
        (store::OPERATING_MODE_FILE, "operating_mode_invalid"),
        ("quarantine_site", "quarantine_site_invalid"),
        ("emergency_stop_not_saved", "emergency_stop_not_saved"),
        ("keys_dir_", "network_host_keys_dir_not_private"),
        ("key_file_", "network_host_key_unavailable"),
        ("network_host_http", "network_host_http_error"),
    ];
    by_kind.iter().find(|(part, _)| error.contains(part)).map_or("quarantine_action_failed", |(_, code)| code)
}

fn failed(error: String) -> BridgeError {
    BridgeError(engine_code(&error))
}

/// How Line 3 reaches a quarantined machine.
pub(crate) trait RepairExecutors: Send + Sync {
    /// The confined executor for the machine `lease` holds, or why there is none.
    fn executor(&self, lease: &QuarantineLease) -> std::result::Result<Box<dyn ConfinedToolExecutor>, &'static str>;
}

/// Who Line 3 is when the console asks it to inspect or repair.
pub(crate) trait Line3Advisors: Send + Sync {
    /// Line 3, made for one session, or why there is none.
    fn advisor(&self) -> std::result::Result<Box<dyn QuarantineStepAdvisor>, &'static str>;
}

/// The repair doors of [`crate::quarantine_engine::site_facts::QUARANTINE_SITE_FILE`]: the
/// machine's forced-command helper over SSH, with its content-addressed key and the pinned
/// `known_hosts` of `model_keys_dir`.
struct RepairDoors {
    state: PathBuf,
    keys_dir: Option<PathBuf>,
}

impl RepairExecutors for RepairDoors {
    fn executor(&self, lease: &QuarantineLease) -> std::result::Result<Box<dyn ConfinedToolExecutor>, &'static str> {
        let file = load_site_file(&self.state).map_err(|e| engine_code(&e))?.ok_or("repair_door_not_configured")?;
        let door = file.door(&lease.host_id).ok_or("repair_door_not_configured")?;
        let keys = self.keys_dir.as_deref().ok_or("model_keys_off")?;
        let key = keys.join(format!("{}.key", door.key_sha256));
        let known_hosts = keys.join(crate::quarantine_engine::drivers::SSH_KNOWN_HOSTS_FILE);
        let executor = SshForcedCommandToolExecutor::new(&door.endpoint, key, known_hosts).map_err(|e| match e.as_str() {
            "ssh_endpoint_invalid" => "ssh_endpoint_invalid",
            _ => "repair_door_key_unavailable",
        })?;
        Ok(Box::new(executor))
    }
}

/// Line 3 as the site names it: the console's external agent in force (it must sign with
/// HMAC), else the site file's own model.
struct SiteAdvisors {
    reader: LiveReader,
    section: Arc<ConsoleChangesSection>,
}

/// Where an agent takes quarantine steps: its escalation address's sibling `/quarantine-step`
/// when the address ends in `/escalate` (as FXBot's does), else the address as configured.
pub(crate) fn quarantine_step_url(url: &str) -> String {
    let (base, query) = url.split_once('?').map_or((url, None), |(b, q)| (b, Some(q)));
    let base = match base.strip_suffix("/escalate") {
        Some(stem) => format!("{stem}/quarantine-step"),
        None => base.to_owned(),
    };
    query.map_or_else(|| base.clone(), |q| format!("{base}?{q}"))
}

impl Line3Advisors for SiteAdvisors {
    fn advisor(&self) -> std::result::Result<Box<dyn QuarantineStepAdvisor>, &'static str> {
        use spud_console::owner_requests::Line3Target;
        let roots = || spud_ai::inference::http::custom::system_roots().map_err(|_| "tls_roots_unavailable");
        if self.section.allow_line3_agent
            && let Some(Line3Target::External(agent)) = line3_in_force(&self.reader)
        {
            let keys = self.section.model_keys_dir.as_deref().ok_or("model_keys_off")?;
            let mut config = crate::console_changes::extensions::agent_config(&agent, keys)?;
            config.url = quarantine_step_url(&config.url);
            config.timeout_secs = config.timeout_secs.min(REPAIR_STEP_SECONDS);
            let advisor = WebhookQuarantineAdvisor::new(config, roots()?).map_err(|e| e.code())?;
            return Ok(Box::new(advisor));
        }
        let file = load_site_file(self.reader.state()).map_err(|e| engine_code(&e))?;
        if let Some(mut model) = file.and_then(|f| f.line3_model) {
            model.timeout_secs = model.timeout_secs.min(REPAIR_STEP_SECONDS);
            let advisor = HttpModelQuarantineAdvisor::new(model, roots()?).map_err(|e| e.code())?;
            return Ok(Box::new(advisor));
        }
        Err("line3_advisor_not_configured")
    }
}

/// The console's Actions & Quarantine, over the manager's quarantine engine.
pub struct UiQuarantineActions {
    reader: LiveReader,
    facts: QuarantineSiteFacts,
    keys_dir: Option<PathBuf>,
    coordinator: Arc<QuarantineCoordinator>,
    executors: Arc<dyn RepairExecutors>,
    advisors: Arc<dyn Line3Advisors>,
    /// One configuration change at a time (read, change, save).
    config: Mutex<()>,
}

impl std::fmt::Debug for UiQuarantineActions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UiQuarantineActions").field("state", &self.reader.state()).finish_non_exhaustive()
    }
}

impl UiQuarantineActions {
    /// Over the manager's state, with the real network-host driver (its keys in the site's
    /// `model_keys_dir`), the site's repair doors and Line 3. `gateway_hint` is the console's
    /// sensor gateway when it names an address: the manager's address, unless the site file names
    /// one. An invalid quarantine site file refuses the console's start.
    pub(in crate::live_console) fn open(reader: &LiveReader, section: Arc<ConsoleChangesSection>, gateway_hint: Option<std::net::IpAddr>) -> Result<Self> {
        let state = reader.state().to_owned();
        let file = load_site_file(&state).map_err(|e| Error::new(engine_code(&e)))?;
        let facts = (*reader.quarantine_site).clone().with_file(file.as_ref()).with_manager_hint(gateway_hint).discover_manager_ip();
        let keys_dir = section.model_keys_dir.clone();
        if keys_dir.is_some() {
            section.check_keys_dir(&state)?;
        }
        // Without a keys folder a host that needs a secret is refused by the driver itself.
        let driver = UniversalNetworkHostDriver::new(keys_dir.clone().unwrap_or_else(|| state.join(".no-model-keys")))
            .with_http_timeout_secs(NETWORK_HOST_SECONDS);
        let executors = Arc::new(RepairDoors { state, keys_dir: keys_dir.clone() });
        let advisors = Arc::new(SiteAdvisors { reader: reader.clone(), section });
        Self::with_parts(reader, facts, keys_dir, Arc::new(driver), executors, advisors)
    }

    /// From its parts (the drills give their own backend, executor and Line 3).
    pub(crate) fn with_parts(
        reader: &LiveReader,
        facts: QuarantineSiteFacts,
        keys_dir: Option<PathBuf>,
        backend: Arc<dyn NetworkHostBackend>,
        executors: Arc<dyn RepairExecutors>,
        advisors: Arc<dyn Line3Advisors>,
    ) -> Result<Self> {
        let timing = SessionTiming { step_timeout: Duration::from_secs(REPAIR_STEP_SECONDS), session_deadline: Duration::from_secs(REPAIR_SESSION_SECONDS) };
        let coordinator = QuarantineCoordinator::with_backend(reader.state(), backend, facts.settings())
            .map_err(|e| Error::new(engine_code(&e)))?
            .with_session_timing(timing);
        Ok(UiQuarantineActions {
            reader: reader.clone(),
            facts,
            keys_dir,
            coordinator: Arc::new(coordinator),
            executors,
            advisors,
            config: Mutex::new(()),
        })
    }

    fn state(&self) -> &Path {
        self.reader.state()
    }

    fn audit(&self, actor: &str, kind: &str, lease: Option<&str>, detail: &serde_json::Value) -> std::result::Result<(), BridgeError> {
        self.coordinator.store().append_audit(unix_now(), actor, kind, lease, detail).map(|_| ()).map_err(failed)
    }

    fn network_hosts(&self) -> std::result::Result<NetworkHostsConfig, BridgeError> {
        store::load_network_hosts(self.state()).map_err(failed)
    }

    /// The reason `host` may never be acted on, if it is protected infrastructure.
    fn protected_reason(&self, host_id: &str, ip: Option<std::net::IpAddr>, vmid: Option<u32>) -> std::result::Result<Option<&'static str>, BridgeError> {
        Ok(self.facts.protected(&self.network_hosts()?).is_protected(host_id, ip, vmid))
    }

    fn refuse_protected(&self, actor: &str, host_id: &str, reason: &str) -> BridgeError {
        // Recorded where the engine records; the refusal stands whether or not the row is.
        let _ = self.audit(actor, "allowlist_refused_protected", None, &json!({"host_id": host_id, "reason": reason}));
        BridgeError("protected_infrastructure")
    }

    /// Release the leases that are due, briefly, so a page never shows an ended lease as held.
    fn expire_due(&self, now: i64) {
        if self.coordinator.store().list_due_leases(now).is_ok_and(|due| !due.is_empty()) {
            let _ = on_own_thread_within(SNAPSHOT_EXPIRY_SECONDS, self.coordinator.expire_due_leases(now));
        }
    }

    fn session_of(&self, lease_id: &str) -> Option<RepairSessionView> {
        self.coordinator.store().get_repair_session_for_lease(lease_id).ok().flatten().as_ref().map(session_view)
    }

    /// The severity of a lease's case and the attack tags its alert carries, as the console
    /// reads the case. A case that cannot be read is `high` with no tags.
    fn case_facts(&self, case_id: &str) -> (spud_proto::types::Severity, Vec<String>) {
        use spud_console::live::{LiveReading, LiveSource};
        match self.reader.case(case_id) {
            LiveReading::Available(Some(case)) => {
                let severity = case.severity.as_deref().and_then(spud_proto::types::Severity::parse).unwrap_or(spud_proto::types::Severity::High);
                let field = |label: &str| case.fields.iter().find(|(l, _)| *l == label).map_or("", |(_, v)| v.as_str());
                let tags = crate::live::quarantine_upkeep::attack_tags(&[field("Category"), field("Signature")]);
                (severity, tags)
            }
            _ => (spud_proto::types::Severity::High, Vec::new()),
        }
    }
}

/// Write `secret` to `<keys>/<sha256>.key` (owner-only, atomically) unless a file of that name
/// is already there, which must then be owner-only and hold exactly those bytes. The digest.
pub(crate) fn keep_network_secret(keys: &Path, secret: &str) -> std::result::Result<String, &'static str> {
    spud_store::fs::check_private_dir(keys).map_err(|_| "console_files_dir_not_private")?;
    let bytes = Zeroizing::new(secret.as_bytes().to_vec());
    if bytes.is_empty() || bytes.len() > MAX_SECRET_BYTES || secret.chars().any(char::is_control) {
        return Err("network_host_secret_invalid");
    }
    let digest = spud_proto::digest::sha256_hex(&bytes).as_str().to_owned();
    let path = keys.join(format!("{digest}.key"));
    match spud_store::fs::read_private_file_bounded(&path, 16 * 1024, spud_store::fs::ModeRule::OwnerOnly) {
        Ok(kept) => {
            let kept = Zeroizing::new(kept);
            if spud_proto::digest::sha256_hex(&kept).as_str() == digest {
                return Ok(digest);
            }
            Err("network_host_key_conflict")
        }
        Err(spud_store::StoreError::Missing) => {
            spud_store::fs::write_private_file_atomic(&path, &bytes).map_err(|_| "network_host_key_unwritable")?;
            Ok(digest)
        }
        Err(_) => Err("network_host_key_conflict"),
    }
}

/// Translate ledger lease state for the console. In `quarantine_engine`, `LeaseState::Quarantined`
/// is only held while provider dispatch is in flight or interrupted before confirmation (once
/// confirmed, the coordinator transitions immediately to `Repairing` or `AwaitingRelease`), so
/// expose it conservatively as `pending_reconciliation` rather than confirmed `active`.
fn lease_state_code(state: LeaseState) -> &'static str {
    match state {
        LeaseState::Quarantined => "pending_reconciliation",
        other => other.code(),
    }
}

fn lease_view(lease: &QuarantineLease, repair: Option<RepairSessionView>) -> QuarantineLeaseView {
    QuarantineLeaseView {
        lease_id: lease.lease_id.clone(),
        case_id: lease.case_id.clone(),
        host_id: lease.host_id.clone(),
        network_host_id: lease.network_host_id.clone(),
        provider_kind: lease.provider_kind.clone(),
        playbook_id: lease.playbook_id.clone(),
        mode: match lease.mode {
            LeaseMode::Live => "live".to_owned(),
            LeaseMode::LearningDryRun => "learning".to_owned(),
        },
        state: lease_state_code(lease.state).to_owned(),
        target_ip: lease.target_ip.clone(),
        created_at: lease.created_at,
        expires_at: lease.expires_at,
        released_at: lease.released_at,
        reason_code: lease.reason_code.clone(),
        require_owner_release: lease.require_owner_release,
        repair,
    }
}

fn session_view(record: &RepairSessionRecord) -> RepairSessionView {
    let turns: Vec<QuarantineTurnRecord> = serde_json::from_str(&record.turns_json).unwrap_or_default();
    RepairSessionView {
        session_id: record.session_id.clone(),
        provider_label: record.provider_label.clone(),
        status: record.status.clone(),
        stop_code: record.stop_code.clone(),
        summary: record.summary.clone(),
        why: record.why.clone(),
        recommend_release: record.recommend_release,
        turns: turns
            .into_iter()
            .map(|t| RepairTurnView {
                turn: t.turn,
                verb: t.verb.code().to_owned(),
                target: t.target,
                why: t.why,
                ok: t.ok,
                code: t.code,
                output_preview: t.output_preview,
                undo_snapshot_id: t.undo_snapshot_id,
                at: t.at,
            })
            .collect(),
        undo_snapshot_ids: record.undo_ids(),
    }
}

/// A connection test's outcome as a code.
fn tested_code(detail: &str) -> String {
    if let Some(status) = detail.split("HTTP ").nth(1).and_then(|s| s.split_whitespace().next()).filter(|s| s.bytes().all(|b| b.is_ascii_digit())) {
        return format!("reachable_http_{status}");
    }
    if detail.starts_with("local nft") {
        return "reachable_local_nft".to_owned();
    }
    if detail.starts_with("SSH helper") {
        return "reachable_ssh_helper".to_owned();
    }
    "reachable".to_owned()
}

impl spud_console::bridges::QuarantineActionsUiBridge for UiQuarantineActions {
    fn enabled(&self) -> bool {
        true
    }

    fn snapshot(&self) -> std::result::Result<QuarantineDashboardSnapshot, BridgeError> {
        let now = unix_now();
        self.expire_due(now);
        let summary = self.coordinator.load_state_summary().map_err(failed)?;
        let hosts = NetworkHostsConfig { schema: NETWORK_HOSTS_SCHEMA.to_owned(), hosts: summary.network_hosts.clone() };
        let protected = self.facts.protected(&hosts);
        let mut protected_hosts = protected.protected_hosts.clone();
        protected_hosts.extend(protected.protected_ips.iter().map(ToString::to_string));
        let mut viewed = 0usize;
        let mut view = |lease: &QuarantineLease| {
            viewed += 1;
            let repair = (viewed <= MAX_VIEWED_SESSIONS).then(|| self.session_of(&lease.lease_id)).flatten();
            lease_view(lease, repair)
        };
        let active_leases = summary.active_leases.iter().map(&mut view).collect();
        let recent_leases = summary.recent_leases.iter().filter(|l| !l.state.is_active()).map(&mut view).collect();
        Ok(QuarantineDashboardSnapshot {
            operating_mode: summary.operating_mode,
            emergency_stop: summary.emergency_stop,
            max_quarantines_per_hour: summary.max_quarantines_per_hour,
            network_hosts: summary.network_hosts,
            allowlist_hosts: summary.allowlisted_hosts,
            protected_hosts,
            action_playbooks: summary.action_playbooks,
            active_leases,
            recent_leases,
        })
    }

    fn set_operating_mode(&self, mode: SiteOperatingMode, actor: &str) -> std::result::Result<(), BridgeError> {
        // Live opens quarantines, and a quarantine keeps the manager reachable only when its
        // address is known.
        if mode == SiteOperatingMode::Live && !self.facts.manager_known() {
            return Err(BridgeError("manager_address_unknown"));
        }
        let _config = self.config.lock().unwrap_or_else(PoisonError::into_inner);
        self.coordinator.set_operating_mode(mode, actor, unix_now()).map_err(failed)
    }

    fn set_emergency_stop(&self, stop: bool, actor: &str) -> std::result::Result<Vec<String>, BridgeError> {
        let now = unix_now();
        if !stop {
            // Serialized with every operation of the engine and refused while any lease may still
            // hold a machine (`emergency_release_incomplete`): the owner retries the releases from
            // the emergency stop first. A resume that cannot have its turn in time changes nothing.
            let _config = self.config.lock().unwrap_or_else(PoisonError::into_inner);
            let resumed = on_own_thread(self.coordinator.resume_from_emergency_stop(actor, now));
            resumed.ok_or(BridgeError("quarantine_engine_busy"))?.map_err(failed)?;
            return Ok(Vec::new());
        }
        // Latched first, before any file is read or lock waited for: from here no coordinator on
        // this state directory (this console's, or the upkeep worker's) dispatches a quarantine.
        self.coordinator.latch_emergency_stop();
        {
            // Saved before any release is asked: the stop holds even when a release hangs.
            let _config = self.config.lock().unwrap_or_else(PoisonError::into_inner);
            let mut allowlist = store::load_action_allowlist(self.state()).map_err(failed)?;
            if !allowlist.emergency_stop {
                allowlist.emergency_stop = true;
                store::save_action_allowlist(self.state(), &allowlist).map_err(failed)?;
            }
        }
        // The engine latches the stop in memory at once (a running Line 3 session halts before its
        // next tool call), then the releases run to their end on a thread of their own; the page
        // waits a while. The machines released are those the network host confirmed; a release
        // it did not confirm stays `pending_release` and the page counts it from the snapshot.
        let coordinator = Arc::clone(&self.coordinator);
        let actor = actor.to_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("spud-emergency-stop".to_owned())
            .spawn(move || {
                let released = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| "emergency_runtime".to_owned())
                    .and_then(|rt| rt.block_on(coordinator.emergency_stop_and_release_all(&actor, now)));
                let _ = tx.send(released);
            })
            .map_err(|_| BridgeError("emergency_stop_thread"))?;
        match rx.recv_timeout(Duration::from_secs(EMERGENCY_WAIT_SECONDS)) {
            Ok(report) => report.map(|r| r.released).map_err(failed),
            Err(_) => Err(BridgeError("emergency_stop_on_releases_continuing")),
        }
    }

    fn upsert_network_host(&self, host: NetworkHostConfig, secret_plain: Option<&str>, actor: &str) -> std::result::Result<(), BridgeError> {
        let mut host = host;
        let typed = secret_plain.filter(|s| !s.is_empty());
        let _config = self.config.lock().unwrap_or_else(PoisonError::into_inner);
        match typed {
            Some(secret) => {
                let keys = self.keys_dir.as_deref().ok_or(BridgeError("model_keys_off"))?;
                host.secret_sha256 = Some(keep_network_secret(keys, secret).map_err(BridgeError)?);
            }
            None if host.auth == NetworkHostAuth::None => host.secret_sha256 = None,
            None => {
                // A digest without its key file could never be used: refused now, not at the
                // first quarantine.
                let keys = self.keys_dir.as_deref().ok_or(BridgeError("model_keys_off"))?;
                let digest = host.secret_sha256.as_deref().ok_or(BridgeError("network_host_secret_missing"))?;
                let digest_ok = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                let present = digest_ok && spud_store::fs::check_private_file(&keys.join(format!("{digest}.key")), spud_store::fs::ModeRule::OwnerOnly).is_ok();
                if !present {
                    return Err(BridgeError("network_host_secret_missing"));
                }
            }
        }
        // The management escape hatch is never a form's to turn off.
        host.keep_manager_access = true;
        host.validate().map_err(BridgeError)?;
        let mut hosts = self.network_hosts()?;
        match hosts.hosts.iter_mut().find(|h| h.id == host.id) {
            Some(kept) => *kept = host.clone(),
            None => hosts.hosts.push(host.clone()),
        }
        hosts.validate().map_err(BridgeError)?;
        store::save_network_hosts(self.state(), &hosts).map_err(failed)?;
        let detail = json!({"id": host.id, "kind": host.kind.code(), "enabled": host.enabled, "secret_typed": typed.is_some()});
        self.audit(actor, "network_host_saved", None, &detail)
    }

    fn toggle_network_host(&self, id: &str, enabled: bool, actor: &str) -> std::result::Result<(), BridgeError> {
        let _config = self.config.lock().unwrap_or_else(PoisonError::into_inner);
        let mut hosts = self.network_hosts()?;
        let host = hosts.hosts.iter_mut().find(|h| h.id == id).ok_or(BridgeError("network_host_missing"))?;
        host.enabled = enabled;
        store::save_network_hosts(self.state(), &hosts).map_err(failed)?;
        self.audit(actor, "network_host_toggled", None, &json!({"id": id, "enabled": enabled}))
    }

    fn test_network_host(&self, id: &str, actor: &str) -> std::result::Result<String, BridgeError> {
        let now = unix_now();
        let tested = on_own_thread(self.coordinator.test_network_host(id, now)).unwrap_or_else(|| Err("network_host_timeout".to_owned()));
        let outcome = tested.map(|d| tested_code(&d.detail)).map_err(|e| engine_code(&e));
        let detail = match &outcome {
            Ok(code) => json!({"id": id, "ok": true, "code": code}),
            Err(code) => json!({"id": id, "ok": false, "code": code}),
        };
        self.audit(actor, "network_host_tested", None, &detail)?;
        outcome.map_err(BridgeError)
    }

    fn upsert_allowlist_host(&self, host: AllowedActionHost, actor: &str) -> std::result::Result<(), BridgeError> {
        let _config = self.config.lock().unwrap_or_else(PoisonError::into_inner);
        // Before anything else, whatever the entry says of itself.
        if let Some(reason) = self.protected_reason(&host.host_id, host.parsed_ip(), host.proxmox_vmid)? {
            return Err(self.refuse_protected(actor, &host.host_id, reason));
        }
        host.validate().map_err(BridgeError)?;
        let network_hosts = self.network_hosts()?;
        let mut allowlist = store::load_action_allowlist(self.state()).map_err(failed)?;
        match allowlist.hosts.iter_mut().find(|h| h.host_id == host.host_id) {
            Some(kept) => *kept = host.clone(),
            None => allowlist.hosts.push(host.clone()),
        }
        allowlist.validate().map_err(BridgeError)?;
        allowlist.validate_bindings(&network_hosts).map_err(BridgeError)?;
        store::save_action_allowlist(self.state(), &allowlist).map_err(failed)?;
        let permissions: Vec<&str> = host.allowed_permissions.iter().map(|p| p.code()).collect();
        let detail = json!({"host_id": host.host_id, "network_host_id": host.network_host_id, "enabled": host.enabled, "permissions": permissions});
        self.audit(actor, "allowlist_saved", None, &detail)
    }

    fn toggle_allowlist_host(&self, host_id: &str, enabled: bool, actor: &str) -> std::result::Result<(), BridgeError> {
        let _config = self.config.lock().unwrap_or_else(PoisonError::into_inner);
        let mut allowlist = store::load_action_allowlist(self.state()).map_err(failed)?;
        let host = allowlist.hosts.iter_mut().find(|h| h.host_id == host_id).ok_or(BridgeError("host_not_allowlisted"))?;
        // Switching off is always allowed; switching on is refused for protected infrastructure.
        if enabled && let Some(reason) = self.protected_reason(&host.host_id, host.parsed_ip(), host.proxmox_vmid)? {
            return Err(self.refuse_protected(actor, host_id, reason));
        }
        host.enabled = enabled;
        store::save_action_allowlist(self.state(), &allowlist).map_err(failed)?;
        self.audit(actor, "allowlist_toggled", None, &json!({"host_id": host_id, "enabled": enabled}))
    }

    fn toggle_action_playbook(&self, playbook_id: &str, enabled: bool, actor: &str) -> std::result::Result<(), BridgeError> {
        let _config = self.config.lock().unwrap_or_else(PoisonError::into_inner);
        let mut playbooks = store::load_action_playbooks(self.state()).map_err(failed)?;
        let playbook = playbooks.iter_mut().find(|p| p.id == playbook_id).ok_or(BridgeError("playbook_missing"))?;
        playbook.enabled = enabled;
        store::save_action_playbooks(self.state(), &playbooks).map_err(failed)?;
        self.audit(actor, "action_playbook_toggled", None, &json!({"playbook_id": playbook_id, "enabled": enabled}))
    }

    fn release_quarantine(&self, lease_id: &str, actor: &str) -> std::result::Result<(), BridgeError> {
        let released = on_own_thread(self.coordinator.release_lease(lease_id, actor, "owner_released", unix_now()));
        released.ok_or(BridgeError("network_host_timeout"))?.map_err(failed)
    }

    fn undo_repair(&self, lease_id: &str, undo_id: &str, actor: &str) -> std::result::Result<String, BridgeError> {
        let lease = self.coordinator.store().get_lease(lease_id).map_err(failed)?.ok_or(BridgeError("lease_unknown"))?;
        let executor = self.executors.executor(&lease).map_err(BridgeError)?;
        let result = self.coordinator.undo_repair(lease_id, undo_id, executor.as_ref(), actor, unix_now()).map_err(failed)?;
        if result.ok { Ok(result.code) } else { Err(BridgeError(engine_code(&result.code))) }
    }

    fn run_line3_repair(&self, lease_id: &str, actor: &str) -> std::result::Result<RepairSessionView, BridgeError> {
        let lease = self.coordinator.store().get_lease(lease_id).map_err(failed)?.ok_or(BridgeError("lease_unknown"))?;
        let target_ip = lease.target_ip.as_deref().and_then(|ip| ip.parse().ok());
        if let Some(reason) = self.protected_reason(&lease.host_id, target_ip, lease.proxmox_vmid)? {
            return Err(self.refuse_protected(actor, &lease.host_id, reason));
        }
        let (severity, tags) = self.case_facts(&lease.case_id);
        let advisor = self.advisors.advisor().map_err(BridgeError)?;
        let executor = self.executors.executor(&lease).map_err(BridgeError)?;
        let now = unix_now();
        let ran = on_own_thread_within(
            LINE3_CALL_SECONDS,
            self.coordinator.run_line3_for_lease(lease_id, severity, &tags, advisor.as_ref(), executor.as_ref(), actor, now),
        );
        match ran {
            Some(Ok((_, record))) => Ok(session_view(&record)),
            Some(Err(e)) => Err(failed(e)),
            None => {
                // A tool that outlasted the session's own deadline: only transition back to
                // `AwaitingRelease` if this lease actually entered `Repairing` (never promote an
                // unconfirmed lease that timed out waiting on the lock before validation).
                let _ = self.coordinator.store().update_lease_state_if(
                    lease_id,
                    LeaseState::Repairing,
                    LeaseState::AwaitingRelease,
                    actor,
                    &LeaseUpdate::default(),
                    unix_now(),
                );
                Err(BridgeError("line3_repair_timeout"))
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
#[path = "live_console_quarantine_tests.rs"]
mod tests;
