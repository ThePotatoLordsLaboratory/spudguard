//! The manager's side of the quarantine engine (Wave 35H-Wire): leases end on time, and a
//! suspicious high-severity case on an allowlisted machine is put to the action playbooks.
//!
//! Nothing happens here unless the engine's ledger (`quarantine-actions.sqlite`) is in the state
//! directory: it is made when the console's Actions & Quarantine is first opened. Then, every
//! [`UPKEEP_EVERY_SECONDS`], on a thread of its own and within [`JOB_SECONDS`] (the manager's
//! loop never waits for a network host):
//!
//! 0. once, on the worker's first pass after the manager starts (and again on the next pass
//!    until it succeeds), leases an interrupted run left mid-operation are settled
//!    ([`QuarantineCoordinator::reconcile_on_startup`], Wave 36B): a `repairing` lease whose
//!    session died with the process waits for release, a `quarantined` lease whose dispatch was
//!    interrupted waits for release only when its network host confirms the quarantine, else it
//!    is `pending_reconciliation`; what is due or pending is then released;
//! 1. every lease whose end has come and that does not wait for the owner is released
//!    ([`QuarantineCoordinator::expire_due_leases`]), even while the manager stands back under
//!    pressure, so a quarantine always ends when it said it would; a release the network host
//!    does not confirm stays `pending_release` and is tried again on the next pass;
//! 2. in `Learning` or `Live` (never in `Trial`), and not while the manager stands back, the cases
//!    line 2 has read as `suspicious` since the last pass, of `high` or `critical` severity, whose
//!    machine is on the allowlist (by its name or its address), are each evaluated once with
//!    [`QuarantineCoordinator::evaluate_and_execute`]: a dry run in `Learning`, a quarantine in
//!    `Live`. No Line 3 session runs from here: inspecting or repairing a quarantined machine is
//!    the owner's press in the console. A live quarantine is never opened while the manager's own
//!    address is unknown ([`QuarantineSiteFacts::manager_known`]). A case is given only the
//!    attack tags its own alert shows ([`attack_tags`]), never a made-up one: a case without any
//!    is evaluated as it is, and the playbooks never quarantine it. A quarantine the network host
//!    does not affirmatively confirm is counted as a failure (`quarantine_unconfirmed`).
//!
//! Every failure is counted and shown in the health record (`quarantine_upkeep`) and never stops
//! the reading of alerts or the work on cases. Cases older than the worker's start are never
//! evaluated; nor are those that arrive in `Trial`.

use crate::quarantine_engine::site_facts::{QuarantineSiteFacts, load_site_file};
use crate::quarantine_engine::store::{self, QUARANTINE_DB_FILE};
use crate::quarantine_engine::{CoordinateResult, QuarantineCoordinator};
use serde_json::json;
use spud_proto::types::Severity;
use spud_response::action_playbooks::AttackEvidence;
use spud_response::allowlist::{HostActionAllowlist, SiteOperatingMode};
use spud_store::rusqlite::{Connection, OptionalExtension};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How often the worker runs.
pub(crate) const UPKEEP_EVERY_SECONDS: f64 = 30.0;
/// Longest one pass may take; what is left is done on the next.
pub(crate) const JOB_SECONDS: u64 = 25;
/// Most cases one pass evaluates.
const MAX_CASES_PER_PASS: usize = 16;
/// Case ids remembered as evaluated.
const MAX_REMEMBERED: usize = 1024;
/// Longest a read of the queue waits for its lock.
const QUEUE_WAIT: Duration = Duration::from_millis(500);
/// Machine-name keys of an alert, at its top level or in its `source_metadata`.
const HOST_KEYS: [&str; 6] = ["host", "hostname", "host_name", "agent_name", "agent_name_claim", "collector_id"];

/// Words of an alert's category or signature and the attack tag each shows, lower case.
const TAG_WORDS: [(&str, &str); 30] = [
    ("trojan", "malware_exec"),
    ("malware", "malware_exec"),
    ("shellcode", "malware_exec"),
    ("exploit-kit", "malware_exec"),
    ("exploit kit", "malware_exec"),
    ("ransomware", "malware_exec"),
    ("dropper", "malware_exec"),
    ("executable code was detected", "malware_exec"),
    ("command-and-control", "c2_beacon"),
    ("command and control", "c2_beacon"),
    ("domain-c2", "c2_beacon"),
    ("c2 ", "c2_beacon"),
    (" c2", "c2_beacon"),
    ("beacon", "c2_beacon"),
    ("cobalt strike", "c2_beacon"),
    ("credential-theft", "credential_access"),
    ("credential theft", "credential_access"),
    ("credential dump", "credential_access"),
    ("mimikatz", "credential_access"),
    ("successful-admin", "privilege_escalation"),
    ("successful-user", "privilege_escalation"),
    ("privilege gain", "privilege_escalation"),
    ("privilege escalation", "privilege_escalation"),
    ("persistence", "persistence"),
    ("crontab", "persistence"),
    ("autorun", "persistence"),
    ("lateral movement", "lateral_movement"),
    ("psexec", "lateral_movement"),
    ("wmiexec", "lateral_movement"),
    ("pass-the-hash", "lateral_movement"),
];

/// The attack tags an alert's texts (its category, its signature) show, each once, in a fixed
/// order; none when they show none (never a made-up tag). Pure.
pub(crate) fn attack_tags(texts: &[&str]) -> Vec<String> {
    let lower: Vec<String> = texts.iter().map(|t| format!(" {} ", t.to_ascii_lowercase())).collect();
    let mut tags: Vec<String> = Vec::new();
    for (word, tag) in TAG_WORDS {
        if lower.iter().any(|t| t.contains(word)) && !tags.iter().any(|t| t == tag) {
            tags.push(tag.to_owned());
        }
    }
    tags
}

/// What one pass did.
#[derive(Debug, Default)]
struct PassReport {
    /// Whether this pass settled the leases an interrupted run left (it was asked to).
    reconciled: bool,
    /// Leases the start-up reconciliation moved on.
    reconciled_leases: usize,
    expired: usize,
    evaluated: Vec<String>,
    watermark: f64,
    dry_runs: u64,
    executed: u64,
    refused: u64,
    suppressed: u64,
    failed: u64,
    error: Option<&'static str>,
}

/// What a pass is given.
struct PassInput {
    state: PathBuf,
    keys_dir: Option<PathBuf>,
    facts: QuarantineSiteFacts,
    watermark: f64,
    remembered: Vec<String>,
    scan: bool,
    /// Settle interrupted leases first ([`QuarantineCoordinator::reconcile_on_startup`]).
    reconcile: bool,
    now: f64,
}

/// The worker, kept by [`crate::live::LiveManager`] and ticked from its upkeep.
#[derive(Debug)]
pub(crate) struct QuarantineUpkeep {
    state: PathBuf,
    keys_dir: Option<PathBuf>,
    facts: QuarantineSiteFacts,
    next_at: f64,
    watermark: f64,
    remembered: VecDeque<String>,
    job: Option<std::thread::JoinHandle<PassReport>>,
    /// Whether the start-up reconciliation has run to its end.
    reconciled: bool,
    reconciled_leases: u64,
    passes: u64,
    expired: u64,
    dry_runs: u64,
    executed: u64,
    refused: u64,
    suppressed: u64,
    failed: u64,
    last_error: Option<&'static str>,
}

impl QuarantineUpkeep {
    /// For the manager's `state`, with what the site file says; cases answered before `now` are
    /// never evaluated.
    pub(crate) fn new(state: &Path, site: &crate::site::SiteConfig, now: f64) -> Self {
        QuarantineUpkeep {
            state: state.to_owned(),
            keys_dir: site.console_changes().model_keys_dir.clone(),
            facts: QuarantineSiteFacts::from_site(site),
            next_at: now,
            watermark: now,
            remembered: VecDeque::new(),
            job: None,
            reconciled: false,
            reconciled_leases: 0,
            passes: 0,
            expired: 0,
            dry_runs: 0,
            executed: 0,
            refused: 0,
            suppressed: 0,
            failed: 0,
            last_error: None,
        }
    }

    /// Collect a finished pass and start the next one when it is due. Never waits and never
    /// fails: `paused` (the manager stands back) lets leases end but evaluates no case.
    pub(crate) fn tick(&mut self, now: f64, paused: bool) {
        if let Some(job) = self.job.take() {
            if !job.is_finished() {
                self.job = Some(job);
                return;
            }
            self.collect(job);
        }
        if now < self.next_at {
            return;
        }
        self.next_at = now + UPKEEP_EVERY_SECONDS;
        if !self.state.join(QUARANTINE_DB_FILE).exists() {
            return;
        }
        let input = PassInput {
            state: self.state.clone(),
            keys_dir: self.keys_dir.clone(),
            facts: self.facts.clone(),
            watermark: self.watermark,
            remembered: self.remembered.iter().cloned().collect(),
            scan: !paused,
            reconcile: !self.reconciled,
            now,
        };
        match std::thread::Builder::new().name("spud-quarantine".to_owned()).spawn(move || run_pass(input)) {
            Ok(job) => self.job = Some(job),
            Err(_) => {
                self.failed = self.failed.saturating_add(1);
                self.last_error = Some("quarantine_upkeep_thread");
            }
        }
    }

    /// Wait for the pass under way, then collect it. For tests.
    #[cfg(test)]
    pub(crate) fn finish(&mut self) {
        if let Some(job) = self.job.take() {
            self.collect(job);
        }
    }

    fn collect(&mut self, job: std::thread::JoinHandle<PassReport>) {
        match job.join() {
            Ok(report) => self.absorb(report),
            Err(_) => {
                self.failed = self.failed.saturating_add(1);
                self.last_error = Some("quarantine_upkeep_panicked");
            }
        }
    }

    fn absorb(&mut self, report: PassReport) {
        self.passes = self.passes.saturating_add(1);
        self.reconciled |= report.reconciled;
        self.reconciled_leases = self.reconciled_leases.saturating_add(report.reconciled_leases as u64);
        self.expired = self.expired.saturating_add(report.expired as u64);
        self.dry_runs = self.dry_runs.saturating_add(report.dry_runs);
        self.executed = self.executed.saturating_add(report.executed);
        self.refused = self.refused.saturating_add(report.refused);
        self.suppressed = self.suppressed.saturating_add(report.suppressed);
        self.failed = self.failed.saturating_add(report.failed);
        self.last_error = report.error;
        self.watermark = self.watermark.max(report.watermark);
        for id in report.evaluated {
            if !self.remembered.contains(&id) {
                self.remembered.push_back(id);
            }
        }
        while self.remembered.len() > MAX_REMEMBERED {
            self.remembered.pop_front();
        }
    }

    /// The health record's `quarantine_upkeep`, once a pass has run.
    pub(crate) fn health(&self) -> Option<serde_json::Value> {
        (self.passes > 0 || self.last_error.is_some()).then(|| {
            json!({
                "passes": self.passes,
                "startup_reconciled": self.reconciled,
                "leases_reconciled": self.reconciled_leases,
                "leases_expired": self.expired,
                "dry_runs": self.dry_runs,
                "quarantines_opened": self.executed,
                "refused": self.refused,
                "suppressed": self.suppressed,
                "failures": self.failed,
                "last_error": self.last_error,
                "running": self.job.is_some(),
            })
        })
    }
}

/// One pass, on its own thread with a runtime of its own.
fn run_pass(input: PassInput) -> PassReport {
    let mut report = PassReport { watermark: input.watermark, ..PassReport::default() };
    let file = match load_site_file(&input.state) {
        Ok(file) => file,
        Err(_) => {
            // The site's own protections still hold; the owner's additions could not be read,
            // so nothing new is acted on this pass.
            report.error = Some("quarantine_site_invalid");
            None
        }
    };
    let file_ok = report.error.is_none();
    let facts = input.facts.clone().with_file(file.as_ref()).discover_manager_ip();
    let keys = input.keys_dir.clone().unwrap_or_else(|| input.state.join(".no-model-keys"));
    let coordinator = match QuarantineCoordinator::open(&input.state, keys, facts.settings()) {
        Ok(c) => c,
        Err(_) => {
            report.failed = 1;
            report.error = Some("quarantine_ledger_unavailable");
            return report;
        }
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
        report.failed = 1;
        report.error = Some("quarantine_runtime");
        return report;
    };
    let now = input.now as i64;
    let work = async {
        if input.reconcile {
            // Once after a start, before anything else: what an interrupted run left is settled
            // (and what is due released) before a lease is relied on.
            match coordinator.reconcile_on_startup(now).await {
                Ok(settled) => {
                    report.reconciled = true;
                    report.reconciled_leases = settled.reconciled.len();
                    report.expired = settled.released.len();
                }
                Err(_) => {
                    report.failed += 1;
                    report.error = Some("quarantine_reconcile_failed");
                    report.expired = coordinator.expire_due_leases(now).await.len();
                }
            }
        } else {
            report.expired = coordinator.expire_due_leases(now).await.len();
        }
        let mode = match store::load_operating_mode(&input.state) {
            Ok(mode) => mode,
            Err(_) => {
                report.failed += 1;
                report.error = Some("operating_mode_invalid");
                return;
            }
        };
        // In Trial (or standing back) nothing is evaluated, and what arrives meanwhile never is.
        if mode == SiteOperatingMode::Trial || !input.scan || !file_ok {
            report.watermark = report.watermark.max(input.now);
            return;
        }
        let (allowlist, network_hosts) = match (store::load_action_allowlist(&input.state), store::load_network_hosts(&input.state)) {
            (Ok(a), Ok(n)) => (a, n),
            _ => {
                report.failed += 1;
                report.error = Some("quarantine_config_invalid");
                return;
            }
        };
        let (cases, watermark) = match suspicious_cases(&input.state, input.watermark, &input.remembered, &allowlist) {
            Ok(found) => found,
            Err(code) => {
                report.failed += 1;
                report.error = Some(code);
                return;
            }
        };
        report.watermark = report.watermark.max(watermark);
        let protected = facts.protected(&network_hosts);
        for evidence in cases {
            report.evaluated.push(evidence.case_id.clone());
            if mode == SiteOperatingMode::Live && !facts.manager_known() {
                report.refused += 1;
                report.error = Some("manager_address_unknown");
                continue;
            }
            match coordinator.evaluate_and_execute(&evidence, &protected, None, None, now).await {
                Ok(CoordinateResult::DryRun { .. }) => report.dry_runs += 1,
                Ok(CoordinateResult::Executed { .. }) => report.executed += 1,
                Ok(CoordinateResult::Suppressed { .. } | CoordinateResult::NoQuarantineStep { .. }) => report.suppressed += 1,
                Ok(CoordinateResult::Refused { .. }) => report.refused += 1,
                Ok(CoordinateResult::Failed { .. }) => {
                    report.failed += 1;
                    report.error = Some("network_host_failed");
                }
                Ok(CoordinateResult::PendingReconciliation { .. }) => {
                    report.failed += 1;
                    report.error = Some("quarantine_unconfirmed");
                }
                Err(_) => {
                    report.failed += 1;
                    report.error = Some("quarantine_evaluate_failed");
                }
            }
        }
    };
    // The timer is made inside the runtime: it needs its clock.
    if runtime.block_on(async { tokio::time::timeout(Duration::from_secs(JOB_SECONDS), work).await }).is_err() {
        report.failed += 1;
        report.error = Some("quarantine_upkeep_timeout");
    }
    report
}

fn has_table(c: &Connection, name: &str) -> spud_store::rusqlite::Result<bool> {
    Ok(c.query_row("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1", [name], |_| Ok(())).optional()?.is_some())
}

/// The allowlisted machine an alert is about: by a machine name it carries, or by one of its
/// addresses. The other address, when it is a public one, is the remote attacker's.
fn allowlisted_host(body: &serde_json::Value, allowlist: &HostActionAllowlist) -> Option<(String, Option<IpAddr>)> {
    fn text(v: Option<&serde_json::Value>) -> Option<&str> {
        v.and_then(serde_json::Value::as_str).map(str::trim).filter(|s| !s.is_empty() && *s != "unspecified")
    }
    let meta = body.get("source_metadata");
    let names: Vec<&str> = HOST_KEYS.iter().flat_map(|k| [text(body.get(*k)), text(meta.and_then(|m| m.get(*k)))]).flatten().collect();
    let addresses: Vec<IpAddr> = ["src_ip", "dst_ip"].iter().filter_map(|k| text(body.get(*k))?.parse().ok()).collect();
    let host = allowlist.hosts.iter().filter(|h| h.enabled).find(|h| {
        names.iter().any(|n| n.eq_ignore_ascii_case(&h.host_id)) || h.parsed_ip().is_some_and(|ip| addresses.contains(&ip))
    })?;
    let remote = addresses.iter().copied().find(|ip| Some(*ip) != host.parsed_ip() && is_public(*ip));
    Some((host.host_id.clone(), remote))
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()),
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80),
    }
}

/// The cases line 2 read as `suspicious` since `watermark` (not yet `remembered`), of `high` or
/// `critical` severity, on an allowlisted machine, the owner not having ruled them routine, as
/// the evidence the playbooks are given; and the newest answer's time seen. Read-only, within a
/// short wait for the queue's lock.
fn suspicious_cases(
    state: &Path,
    watermark: f64,
    remembered: &[String],
    allowlist: &HostActionAllowlist,
) -> Result<(Vec<AttackEvidence>, f64), &'static str> {
    let path = spud_store::DbPath::new(state.join(crate::live_console::QUEUE)).map_err(|_| "queue_path")?;
    let options = spud_store::OpenOptions { busy_timeout: QUEUE_WAIT, ..spud_store::OpenOptions::read_only() };
    let db = match spud_store::open_ro(&path, &options) {
        Ok(db) => db,
        Err(spud_store::StoreError::Missing) => return Ok((Vec::new(), watermark)),
        Err(_) => return Err("queue_unavailable"),
    };
    let c = db.conn();
    if !has_table(c, "manager_reviews").map_err(|_| "queue_unavailable")? || !has_table(c, "events").map_err(|_| "queue_unavailable")? {
        return Ok((Vec::new(), watermark));
    }
    let owner_checks = has_table(c, "manager_owner_checks").map_err(|_| "queue_unavailable")?;
    let mut stmt = c
        .prepare(
            "SELECT r.case_id, r.answered_at, r.confidence, CAST(e.body AS TEXT) FROM manager_reviews r JOIN events e ON e.id=r.case_id \
             WHERE r.answered_at IS NOT NULL AND r.answered_at>=?1 AND r.disposition='suspicious' AND COALESCE(r.abstained,0)=0 \
             ORDER BY r.answered_at ASC LIMIT ?2",
        )
        .map_err(|_| "queue_unavailable")?;
    let limit = i64::try_from(MAX_CASES_PER_PASS * 4).unwrap_or(64);
    let rows = stmt
        .query_map(spud_store::rusqlite::params![watermark, limit], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?))
        })
        .map_err(|_| "queue_unavailable")?;
    let mut found = Vec::new();
    let mut newest = watermark;
    for row in rows {
        let (case_id, answered_at, confidence, body) = row.map_err(|_| "queue_unavailable")?;
        if found.len() >= MAX_CASES_PER_PASS {
            break;
        }
        newest = newest.max(answered_at);
        if remembered.contains(&case_id) {
            continue;
        }
        let Some(body) = body.and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok()) else { continue };
        let severity = body.get("detector_severity").and_then(serde_json::Value::as_str).and_then(Severity::parse);
        let Some(severity) = severity.filter(|s| *s >= Severity::High) else { continue };
        let Some((host_id, remote)) = allowlisted_host(&body, allowlist) else { continue };
        let owner_ruled_safe = owner_checks
            && c.query_row(
                &format!(
                    "SELECT 1 FROM manager_owner_checks WHERE case_id=?1 AND wrong='model_misread_routine' AND {} LIMIT 1",
                    crate::owner_checks::HUMAN_ONLY
                ),
                [&case_id],
                |_| Ok(()),
            )
            .optional()
            .map_err(|_| "queue_unavailable")?
            .is_some();
        let words = |k: &str| body.get(k).and_then(serde_json::Value::as_str).unwrap_or_default().to_owned();
        let high_confidence = confidence.as_deref() == Some("high");
        found.push(AttackEvidence {
            case_id,
            host_id,
            severity,
            // The sensor's alert and line 2's reading agree; line 2's high confidence is a third.
            corroborated_signals: 2 + u8::from(high_confidence),
            positive_tags: attack_tags(&[&words("category"), &words("signature")]),
            ai_confirmed_attack: true,
            high_confidence_sensor: severity == Severity::Critical,
            owner_ruled_safe,
            remote_attacker_ip: remote,
        });
    }
    Ok((found, newest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_words_become_attack_tags_once_each() {
        let tags = attack_tags(&["A Network Trojan was detected", "ET MALWARE Cobalt Strike Beacon observed"]);
        assert_eq!(tags, vec!["malware_exec".to_owned(), "c2_beacon".to_owned()]);
        assert_eq!(attack_tags(&["Misc activity", "ET POLICY curl user agent"]), Vec::<String>::new());
        assert_eq!(attack_tags(&["", "Possible lateral movement via PsExec"]), vec!["lateral_movement".to_owned()]);
    }

    #[test]
    fn only_public_addresses_are_remote_attackers() {
        assert!(is_public("203.0.113.7".parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))));
        assert!(!is_public(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)));
        assert!(!is_public("fe80::1".parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))));
    }
}
