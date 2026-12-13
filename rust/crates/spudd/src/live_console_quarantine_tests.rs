//! Actions & Quarantine and the community case share, end to end over a made-up manager state:
//! the console's bridges, the manager's upkeep worker and the quarantine engine's ledger, with a
//! loopback webhook as the only network host. Every address is RFC 5737, every name
//! `.example.test` or synthetic, every secret made up and put together at run time.

use super::*;
use crate::live::quarantine_upkeep::QuarantineUpkeep;
use crate::live_console::{Budget, LiveReader};
use crate::quarantine_engine::LocalConfinedExecutor;
use crate::quarantine_engine::site_facts::{QUARANTINE_SITE_FILE, QUARANTINE_SITE_SCHEMA};
use spud_ai::quarantine_repair::{Line3StepReply, QuarantineStepPacket, QuarantineToolCall, RepairOutcomeStatus, RepairToolVerb, StepFuture};
use spud_console::bridges::{CaseExportUiBridge, CommunityExportRequest, QuarantineActionsUiBridge, community_artifact_refusal};
use spud_proto::{Map, Value};
use spud_response::allowlist::HostActionPermission;
use spud_response::network_host::NetworkHostKind;
use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex as StdMutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MANAGER: &str = "198.51.100.10";
const GATEWAY: &str = "198.51.100.1";
const TARGET: &str = "192.0.2.50";
const REMOTE: &str = "203.0.113.66";
const DEVICE_NAME: &str = "files.example.test";

/// Made-up secrets, put together at run time so no line of this source is shaped like one.
fn join(parts: &[&str]) -> String {
    parts.concat()
}

fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

struct Lab {
    _dir: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    keys: PathBuf,
    site: crate::site::SiteConfig,
    manager: crate::runtime::Manager,
}

impl Lab {
    /// A live-shadow manager state with the queue, line 2's tables and the owner's checks, a
    /// private folder of keys, and a site with one gateway and one enrolled machine.
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let state = root.join("shadow-manager-quarantine");
        private_dir(&state);
        let keys = root.join("keys");
        private_dir(&keys);
        let manager = crate::runtime::Manager::open_shadow_live(&state, spud_detect::Config::default()).unwrap();
        {
            let conn = manager.queue.0.db().conn();
            crate::review_store::prepare(conn).unwrap();
            conn.execute_batch(crate::owner_checks::SCHEMA).unwrap();
        }
        let site = crate::site::SiteConfig::from_toml_str(&format!(
            "schema = 1\n[console_changes]\ninbox = {:?}\nmodel_keys_dir = {keys:?}\nallow_console_exports_and_verify = true\n\
             [feeds.agents]\npath = {:?}\nack = {:?}\n[feeds.agents.devices.\"{}\"]\nagent_id = \"001\"\nname = \"{DEVICE_NAME}\"\n\
             [actions]\nown_networks = [\"192.0.2.0/24\"]\ngateways = [\"{GATEWAY}\"]\nname_servers = []\ntime_sources = []\n\
             notification_route = []\nmanagement = []\napproved_machines = []\nowner_addresses = []\n",
            root.join("changes.sqlite"),
            root.join("export.jsonl"),
            root.join("ack").join("consumer-ack.json"),
            "a1".repeat(32),
        ))
        .unwrap();
        Lab { _dir: dir, root, state, keys, site, manager }
    }

    fn reader(&self) -> LiveReader {
        LiveReader::open(&self.state, Budget::default()).unwrap().with_site(&self.site)
    }

    /// The owner's site file: the manager's address and the port a quarantined machine keeps.
    fn site_file(&self) {
        let file = serde_json::json!({"schema": QUARANTINE_SITE_SCHEMA, "manager_ip": MANAGER, "manager_allowed_ports": [8443]});
        private_file(&self.state.join(QUARANTINE_SITE_FILE), file.to_string().as_bytes());
    }

    /// A case in the hot queue, and line 2's reading of it.
    fn case(&self, n: u32, severity: &str, category: &str, extra: &[(&str, &str)], disposition: &str, answered_at: f64) -> String {
        let case = format!("evt-{n:064x}");
        let mut e = Map::new();
        e.insert("event_id".into(), case.as_str().into());
        e.insert("source_format".into(), "wazuh-alert".into());
        e.insert("signature_id".into(), "100200".into());
        e.insert("signature".into(), "Synthetic persistence: a crontab entry was added".into());
        e.insert("category".into(), category.into());
        e.insert("detector_severity".into(), severity.into());
        e.insert("src_ip".into(), TARGET.into());
        e.insert("dst_ip".into(), REMOTE.into());
        for (k, v) in extra {
            e.insert((*k).into(), (*v).into());
        }
        let value = Value::Object(e);
        let body = spud_proto::canonical::to_string(&value);
        let digest = spud_proto::digest::digest_value(&value).as_str().to_owned();
        let conn = self.manager.queue.0.db().conn();
        conn.execute(
            "INSERT INTO events(id,body,body_digest,priority,created,updated,state,attempts,result) VALUES(?1,?2,?3,0,?4,?4,'needs_review',0,NULL)",
            spud_store::rusqlite::params![case, body, digest, answered_at - 1.0],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO manager_reviews(case_id,kind,asked_at,answered_at,outcome,disposition,confidence,abstained,day) \
             VALUES(?1,'review',?2,?3,'answered',?4,'high',0,0)",
            spud_store::rusqlite::params![case, answered_at - 1.0, answered_at, disposition],
        )
        .unwrap();
        case
    }
}

// ------------------------------------------------------------------ a loopback webhook

type Seen = Arc<StdMutex<Vec<(String, String, bool)>>>;
/// What the webhook answers to an action other than the default (the change asked for, confirmed
/// for the request's own lease), by action.
type Answers = Arc<StdMutex<std::collections::HashMap<String, String>>>;

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A hand-made HTTP/1.1 webhook on loopback confirming each change for the request's lease
/// (`{"ok":true,"lease_id":…,"status":"quarantined"|"released"}`); it keeps each request's path,
/// body and whether it carried a signature header.
async fn webhook() -> (String, Seen) {
    let (base, seen, _) = webhook_answering().await;
    (base, seen)
}

/// [`webhook`], answering each action as its [`Answers`] say at the time of the request.
async fn webhook_answering() -> (String, Seen, Answers) {
    let answers: Answers = Arc::new(StdMutex::new(std::collections::HashMap::new()));
    let script = answers.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Seen = Arc::new(StdMutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = log.clone();
            let script = script.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let end = loop {
                    let Ok(n) = sock.read(&mut tmp).await else { return };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(i) = find(&buf, b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while buf.len() < end + len {
                    let Ok(n) = sock.read(&mut tmp).await else { break };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let path = head.split_whitespace().nth(1).unwrap_or_default().to_owned();
                let body = String::from_utf8_lossy(&buf[end..(end + len).min(buf.len())]).into_owned();
                let signed = head.lines().any(|l| l.contains("signature") && l.contains("sha256"));
                let request = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
                let action = request["action"].as_str().unwrap_or_default().to_owned();
                let state = match action.as_str() {
                    "release" => "released",
                    _ => "quarantined",
                };
                let confirmed = json!({"ok": true, "lease_id": request["lease_id"], "status": state}).to_string();
                log.lock().unwrap().push((path, body, signed));
                let reply = script.lock().unwrap().get(&action).cloned().unwrap_or(confirmed);
                let text = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}", reply.len());
                let _ = sock.write_all(text.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), seen, answers)
}

fn actions_of(seen: &Seen) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .filter_map(|(_, body, _)| serde_json::from_str::<serde_json::Value>(body).ok()?.get("action")?.as_str().map(str::to_owned))
        .collect()
}

// ------------------------------------------------------------------ Line 3, scripted

struct Scripted {
    replies: StdMutex<VecDeque<Line3StepReply>>,
}

impl QuarantineStepAdvisor for Scripted {
    fn provider_label(&self) -> String {
        "scripted line 3".to_owned()
    }
    fn next_step<'a>(&'a self, _packet: &'a QuarantineStepPacket, _now: i64) -> StepFuture<'a> {
        let reply = self.replies.lock().unwrap().pop_front();
        Box::pin(async move {
            Ok(reply.unwrap_or(Line3StepReply::Finish {
                status: RepairOutcomeStatus::CannotTell,
                summary: "out of script".to_owned(),
                why: "no more steps".to_owned(),
                recommend_release: false,
            }))
        })
    }
}

/// Line 3 hashes the dropper, moves it into the undo vault, checks the folder and recommends
/// release.
struct ScriptedLine3;

impl Line3Advisors for ScriptedLine3 {
    fn advisor(&self) -> std::result::Result<Box<dyn QuarantineStepAdvisor>, &'static str> {
        let tool = |verb, target: &str, why: &str| Line3StepReply::RunTool(QuarantineToolCall::new(verb, Some(target), why));
        Ok(Box::new(Scripted {
            replies: StdMutex::new(VecDeque::from(vec![
                tool(RepairToolVerb::CheckFileSha256, "/opt/evil/dropper.sh", "Hash the suspected dropper."),
                tool(RepairToolVerb::QuarantineFileWithBackup, "/opt/evil/dropper.sh", "Move the dropper away, with a backup."),
                // A repair is reported only after a read-only check of what it changed.
                tool(RepairToolVerb::InspectRecentFileChanges, "/opt/evil", "Check the folder after the repair."),
                Line3StepReply::Finish {
                    status: RepairOutcomeStatus::RepairedAwaitingRelease,
                    summary: "The dropper sits in the undo vault.".to_owned(),
                    why: "Its hash matched the alert.".to_owned(),
                    recommend_release: true,
                },
            ])),
        }))
    }
}

/// The quarantined machine as a drill folder, never this machine's files. Each executor is
/// unbound: the engine binds it to the lease it serves, once (Wave 36B).
struct Drill {
    root: PathBuf,
    vault: PathBuf,
}

impl RepairExecutors for Drill {
    fn executor(&self, lease: &QuarantineLease) -> std::result::Result<Box<dyn ConfinedToolExecutor>, &'static str> {
        let _ = lease;
        let executor = LocalConfinedExecutor::for_next_lease(self.root.clone(), self.vault.clone()).map_err(|_| "drill")?;
        Ok(Box::new(executor))
    }
}

struct NoLine3;

impl Line3Advisors for NoLine3 {
    fn advisor(&self) -> std::result::Result<Box<dyn QuarantineStepAdvisor>, &'static str> {
        Err("line3_advisor_not_configured")
    }
}

impl RepairExecutors for NoLine3 {
    fn executor(&self, _lease: &QuarantineLease) -> std::result::Result<Box<dyn ConfinedToolExecutor>, &'static str> {
        Err("repair_door_not_configured")
    }
}

fn allowed(host_id: &str, network_host_id: &str, ip: &str) -> AllowedActionHost {
    AllowedActionHost {
        host_id: host_id.to_owned(),
        network_host_id: network_host_id.to_owned(),
        target_ip: Some(ip.to_owned()),
        target_mac: None,
        proxmox_vmid: None,
        proxmox_node: None,
        allowed_permissions: vec![
            HostActionPermission::Quarantine,
            HostActionPermission::CollectEvidence,
            HostActionPermission::Line3QuarantineInspect,
            HostActionPermission::Line3QuarantineRepair,
        ],
        max_lease_secs: 1800,
        require_owner_release: false,
        opt_in_reason: "synthetic drill host".to_owned(),
        enabled: true,
    }
}

/// A bridge call on a thread of its own, as the console's request handler makes it.
async fn call<T: Send + 'static>(bridge: &Arc<UiQuarantineActions>, f: impl FnOnce(&UiQuarantineActions) -> T + Send + 'static) -> T {
    let bridge = Arc::clone(bridge);
    tokio::task::spawn_blocking(move || f(&bridge)).await.unwrap()
}

/// One pass of the manager's quarantine worker at `now`, waited for.
async fn upkeep_pass(upkeep: QuarantineUpkeep, now: f64) -> QuarantineUpkeep {
    tokio::task::spawn_blocking(move || {
        let mut upkeep = upkeep;
        upkeep.tick(now, false);
        upkeep.finish();
        upkeep
    })
    .await
    .unwrap()
}

// ------------------------------------------------------------------ the round trip

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trial_learning_live_quarantine_repair_undo_release_and_emergency_stop_end_to_end() {
    let lab = Lab::new();
    lab.site_file();
    let reader = lab.reader();
    let file = crate::quarantine_engine::site_facts::load_site_file(&lab.state).unwrap();
    let facts = (*reader.quarantine_site).clone().with_file(file.as_ref());
    assert!(facts.manager_known());
    let drill = lab.root.join("drill-root");
    fs::create_dir_all(drill.join("opt/evil")).unwrap();
    let dropper = drill.join("opt/evil/dropper.sh");
    let content = format!("#!/bin/sh\necho synthetic-dropper {REMOTE}\n").into_bytes();
    fs::write(&dropper, &content).unwrap();
    fs::set_permissions(&dropper, fs::Permissions::from_mode(0o755)).unwrap();
    let executors = Arc::new(Drill { root: drill.clone(), vault: lab.root.join("undo-vault") });
    let driver = Arc::new(UniversalNetworkHostDriver::new(lab.keys.clone()).with_http_timeout_secs(5));
    let bridge = Arc::new(UiQuarantineActions::with_parts(&reader, facts, Some(lab.keys.clone()), driver, executors, Arc::new(ScriptedLine3)).unwrap());
    let start = unix_now() as f64;
    let mut upkeep = QuarantineUpkeep::new(&lab.state, &lab.site, start - 60.0);

    // Trial: the page shows the protected machines; nothing is evaluated.
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    assert_eq!(snap.operating_mode, SiteOperatingMode::Trial);
    assert!(!snap.emergency_stop);
    for protected in [MANAGER, GATEWAY, "spudguard-manager", "spudguard-gateway"] {
        assert!(snap.protected_hosts.iter().any(|h| h == protected), "{protected} in {:?}", snap.protected_hosts);
    }

    // A webhook network host: its secret kept once, owner-only, content-addressed.
    let (base, seen) = webhook().await;
    let secret = join(&["synthetic-", "hook-", "secret-", "0123456789"]);
    let host = NetworkHostConfig {
        id: "hook".to_owned(),
        label: "Drill webhook".to_owned(),
        kind: NetworkHostKind::Webhook,
        endpoint: base.clone(),
        auth: NetworkHostAuth::HmacSha256,
        secret_sha256: None,
        site_or_node: None,
        quarantine_vlan_or_group: None,
        default_lease_secs: 1800,
        keep_manager_access: false,
        tls_pin_sha256: None,
        enabled: true,
    };
    let (h, s) = (host.clone(), secret.clone());
    call(&bridge, move |b| b.upsert_network_host(h, Some(&s), "owner")).await.unwrap();
    let digest = spud_proto::digest::sha256_hex(secret.as_bytes()).as_str().to_owned();
    let key = lab.keys.join(format!("{digest}.key"));
    assert_eq!(fs::read(&key).unwrap(), secret.as_bytes());
    assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    let kept = snap.network_hosts.iter().find(|h| h.id == "hook").unwrap();
    assert_eq!(kept.secret_sha256.as_deref(), Some(digest.as_str()));
    assert!(kept.keep_manager_access, "the escape hatch is never a form's to turn off");
    // Saved again by its digest alone; a digest without its key file is refused.
    let again = NetworkHostConfig { secret_sha256: Some(digest.clone()), ..host.clone() };
    call(&bridge, move |b| b.upsert_network_host(again, None, "owner")).await.unwrap();
    let orphan = NetworkHostConfig { id: "hook2".to_owned(), secret_sha256: Some("ab".repeat(32)), ..host.clone() };
    let refused = call(&bridge, move |b| b.upsert_network_host(orphan, None, "owner")).await.unwrap_err();
    assert_eq!(refused, BridgeError("network_host_secret_missing"));

    // The connection test reaches the webhook, signed, and answers a code.
    let tested = call(&bridge, |b| b.test_network_host("hook", "owner")).await.unwrap();
    assert_eq!(tested, "reachable_http_200");
    assert!(seen.lock().unwrap().iter().all(|(_, _, signed)| *signed), "{:?}", seen.lock().unwrap());

    // The allowlist: a drill machine is saved; the gateway, the manager and SpudGuard's own names
    // are refused before anything is saved, whatever the form says.
    call(&bridge, |b| b.upsert_allowlist_host(allowed("web01", "hook", TARGET), "owner")).await.unwrap();
    for (id, ip) in [("edge-router", GATEWAY), ("manager-box", MANAGER), ("spudguard-manager", "192.0.2.77"), ("loop", "127.0.0.1")] {
        let refused = call(&bridge, move |b| b.upsert_allowlist_host(allowed(id, "hook", ip), "owner")).await.unwrap_err();
        assert_eq!(refused, BridgeError("protected_infrastructure"), "{id}");
    }
    let allowlist = store::load_action_allowlist(&lab.state).unwrap();
    assert_eq!(allowlist.hosts.iter().map(|h| h.host_id.as_str()).collect::<Vec<_>>(), ["web01"]);
    call(&bridge, |b| b.toggle_allowlist_host("web01", false, "owner")).await.unwrap();
    call(&bridge, |b| b.toggle_allowlist_host("web01", true, "owner")).await.unwrap();

    // Playbooks are switched; an unknown one is refused.
    call(&bridge, |b| b.toggle_action_playbook("forensic_capture_only", false, "owner")).await.unwrap();
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    assert!(!snap.action_playbooks.iter().find(|p| p.id == "forensic_capture_only").unwrap().enabled);
    call(&bridge, |b| b.toggle_action_playbook("forensic_capture_only", true, "owner")).await.unwrap();
    assert_eq!(call(&bridge, |b| b.toggle_action_playbook("no_such_playbook", true, "owner")).await.unwrap_err(), BridgeError("playbook_missing"));

    // Trial: a suspicious high case is not evaluated, and never will be.
    lab.case(1, "high", "persistence", &[], "suspicious", start - 30.0);
    upkeep = upkeep_pass(upkeep, start).await;
    let health = upkeep.health().unwrap();
    assert_eq!((health["dry_runs"].as_u64(), health["quarantines_opened"].as_u64()), (Some(0), Some(0)), "{health}");

    // Learning: a dry run, recorded and acted nowhere; a medium case and a routine reading are
    // not evaluated.
    call(&bridge, |b| b.set_operating_mode(SiteOperatingMode::Learning, "owner")).await.unwrap();
    lab.case(2, "high", "persistence", &[], "suspicious", start + 1.0);
    lab.case(3, "medium", "persistence", &[], "suspicious", start + 1.0);
    lab.case(4, "critical", "persistence", &[], "expected_activity", start + 1.0);
    upkeep = upkeep_pass(upkeep, start + 31.0).await;
    let health = upkeep.health().unwrap();
    assert_eq!((health["dry_runs"].as_u64(), health["failures"].as_u64()), (Some(1), Some(0)), "{health}");
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    assert!(snap.active_leases.is_empty());
    let dry = snap.recent_leases.iter().find(|l| l.state == "dry_run").unwrap();
    assert_eq!((dry.mode.as_str(), dry.host_id.as_str()), ("learning", "web01"));
    assert_eq!(actions_of(&seen), Vec::<String>::new(), "a dry run sends nothing");

    // Live: the next case is quarantined through the webhook.
    call(&bridge, |b| b.set_operating_mode(SiteOperatingMode::Live, "owner")).await.unwrap();
    let case5 = lab.case(5, "high", "persistence", &[], "suspicious", start + 32.0);
    upkeep = upkeep_pass(upkeep, start + 62.0).await;
    let health = upkeep.health().unwrap();
    assert_eq!((health["quarantines_opened"].as_u64(), health["failures"].as_u64()), (Some(1), Some(0)), "{health}");
    assert_eq!(actions_of(&seen), ["quarantine"]);
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    // No Line 3 runs from the upkeep: the playbook ends in waiting for the owner or the end.
    let lease = snap.active_leases.first().unwrap().clone();
    assert_eq!((lease.state.as_str(), lease.mode.as_str(), lease.case_id.as_str()), ("awaiting_release", "live", case5.as_str()));
    assert_eq!(lease.playbook_id, "persistence_quarantine_and_repair");

    // Line 3, at the owner's press: the dropper goes into the undo vault.
    let id = lease.lease_id.clone();
    let session = call(&bridge, move |b| b.run_line3_repair(&id, "owner")).await.unwrap();
    assert_eq!(session.status, "repaired_awaiting_release", "{session:?}");
    assert!(session.recommend_release);
    assert_eq!(session.turns.len(), 3);
    assert!(session.turns.iter().all(|t| t.ok), "{:?}", session.turns);
    assert_eq!(session.undo_snapshot_ids.len(), 1);
    assert!(fs::symlink_metadata(&dropper).is_err());
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    let held = snap.active_leases.iter().find(|l| l.lease_id == lease.lease_id).unwrap();
    assert_eq!(held.state, "awaiting_release");
    assert_eq!(held.repair.as_ref().unwrap().session_id, session.session_id);

    // Exact undo: the file returns with its bytes and mode; a second undo is refused.
    let (id, undo) = (lease.lease_id.clone(), session.undo_snapshot_ids[0].clone());
    assert_eq!(call(&bridge, move |b| b.undo_repair(&id, &undo, "owner")).await.unwrap(), "undo_restored");
    assert_eq!(fs::read(&dropper).unwrap(), content);
    assert_eq!(fs::metadata(&dropper).unwrap().permissions().mode() & 0o7777, 0o755);
    let (id, undo) = (lease.lease_id.clone(), session.undo_snapshot_ids[0].clone());
    assert_eq!(call(&bridge, move |b| b.undo_repair(&id, &undo, "owner")).await.unwrap_err(), BridgeError("undo_already_restored"));

    // The owner releases it through the webhook.
    let id = lease.lease_id.clone();
    call(&bridge, move |b| b.release_quarantine(&id, "owner")).await.unwrap();
    assert_eq!(actions_of(&seen), ["quarantine", "release"]);
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    assert!(snap.active_leases.is_empty());
    assert!(snap.recent_leases.iter().any(|l| l.lease_id == lease.lease_id && l.state == "released"));

    // Another quarantine, then the emergency stop releases everything and holds.
    lab.case(6, "critical", "persistence", &[], "suspicious", start + 63.0);
    upkeep = upkeep_pass(upkeep, start + 93.0).await;
    assert_eq!(upkeep.health().unwrap()["quarantines_opened"].as_u64(), Some(2));
    let held = call(&bridge, |b| b.snapshot()).await.unwrap().active_leases;
    assert_eq!(held.len(), 1);
    let released = call(&bridge, |b| b.set_emergency_stop(true, "owner")).await.unwrap();
    assert_eq!(released, [held[0].lease_id.clone()]);
    assert_eq!(actions_of(&seen), ["quarantine", "release", "quarantine", "release"]);
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    assert!(snap.emergency_stop && snap.active_leases.is_empty());
    lab.case(7, "critical", "persistence", &[], "suspicious", start + 94.0);
    upkeep = upkeep_pass(upkeep, start + 124.0).await;
    let health = upkeep.health().unwrap();
    assert_eq!((health["quarantines_opened"].as_u64(), health["suppressed"].as_u64()), (Some(2), Some(1)), "{health}");
    assert_eq!(actions_of(&seen).len(), 4, "nothing is sent while the stop holds");
    call(&bridge, |b| b.set_emergency_stop(false, "owner")).await.unwrap();
    assert!(!call(&bridge, |b| b.snapshot()).await.unwrap().emergency_stop);

    // Every change, the console's and the worker's, is in one unbroken hash chain.
    let ledger = crate::quarantine_engine::QuarantineStore::open(&lab.state).unwrap();
    let rows = ledger.verify_audit_chain().unwrap();
    assert!(rows >= 20, "{rows}");
    let conn = spud_store::rusqlite::Connection::open(lab.state.join(store::QUARANTINE_DB_FILE)).unwrap();
    let kinds: Vec<String> =
        conn.prepare("SELECT DISTINCT event_kind FROM quarantine_audit").unwrap().query_map([], |r| r.get(0)).unwrap().map(|k| k.unwrap()).collect();
    for kind in ["network_host_saved", "network_host_tested", "allowlist_saved", "allowlist_refused_protected", "action_playbook_toggled"] {
        assert!(kinds.iter().any(|k| k == kind), "{kind} in {kinds:?}");
    }
    // The secret is nowhere but its own key file.
    let ledger_bytes = fs::read(lab.state.join(store::QUARANTINE_DB_FILE)).unwrap();
    assert!(find(&ledger_bytes, secret.as_bytes()).is_none());
    for name in [store::NETWORK_HOSTS_FILE, store::ACTION_ALLOWLIST_FILE] {
        assert!(!fs::read_to_string(lab.state.join(name)).unwrap().contains(&secret));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_is_refused_while_the_managers_address_is_unknown_and_line3_needs_its_door() {
    let lab = Lab::new();
    let reader = lab.reader();
    let facts = (*reader.quarantine_site).clone();
    assert!(!facts.manager_known());
    let driver = Arc::new(UniversalNetworkHostDriver::new(lab.keys.clone()));
    let bridge = Arc::new(UiQuarantineActions::with_parts(&reader, facts, Some(lab.keys.clone()), driver, Arc::new(NoLine3), Arc::new(NoLine3)).unwrap());
    assert_eq!(call(&bridge, |b| b.set_operating_mode(SiteOperatingMode::Live, "owner")).await.unwrap_err(), BridgeError("manager_address_unknown"));
    call(&bridge, |b| b.set_operating_mode(SiteOperatingMode::Learning, "owner")).await.unwrap();
    assert_eq!(call(&bridge, |b| b.run_line3_repair("lease-unknown", "owner")).await.unwrap_err(), BridgeError("lease_unknown"));
    assert_eq!(call(&bridge, |b| b.test_network_host("absent", "owner")).await.unwrap_err(), BridgeError("network_host_missing"));
}

// ------------------------------------------------------------------ Wave 36B, through the console

/// A lab in `Live` with a scripted webhook network host and the drill machine allowlisted.
async fn live_lab() -> (Lab, Arc<UiQuarantineActions>, Seen, Answers, f64) {
    let lab = Lab::new();
    lab.site_file();
    let reader = lab.reader();
    let file = crate::quarantine_engine::site_facts::load_site_file(&lab.state).unwrap();
    let facts = (*reader.quarantine_site).clone().with_file(file.as_ref());
    let drill = lab.root.join("drill-root");
    fs::create_dir_all(drill.join("opt/evil")).unwrap();
    let executors = Arc::new(Drill { root: drill, vault: lab.root.join("undo-vault") });
    let driver = Arc::new(UniversalNetworkHostDriver::new(lab.keys.clone()).with_http_timeout_secs(5));
    let bridge = Arc::new(UiQuarantineActions::with_parts(&reader, facts, Some(lab.keys.clone()), driver, executors, Arc::new(ScriptedLine3)).unwrap());
    let (base, seen, answers) = webhook_answering().await;
    let host = NetworkHostConfig {
        id: "hook".to_owned(),
        label: "Drill webhook".to_owned(),
        kind: NetworkHostKind::Webhook,
        endpoint: base,
        auth: NetworkHostAuth::HmacSha256,
        secret_sha256: None,
        site_or_node: None,
        quarantine_vlan_or_group: None,
        default_lease_secs: 1800,
        keep_manager_access: true,
        tls_pin_sha256: None,
        enabled: true,
    };
    let secret = join(&["synthetic-", "hook-", "secret-", "9876543210"]);
    call(&bridge, move |b| b.upsert_network_host(host, Some(&secret), "owner")).await.unwrap();
    call(&bridge, |b| b.upsert_allowlist_host(allowed("web01", "hook", TARGET), "owner")).await.unwrap();
    call(&bridge, |b| b.set_operating_mode(SiteOperatingMode::Live, "owner")).await.unwrap();
    let start = unix_now() as f64;
    (lab, bridge, seen, answers, start)
}

fn lease_in_ledger(lab: &Lab, lease_id: &str) -> QuarantineLease {
    crate::quarantine_engine::QuarantineStore::open(&lab.state).unwrap().get_lease(lease_id).unwrap().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_stop_reports_unconfirmed_releases_and_refuses_to_resume_until_they_are_confirmed() {
    let (lab, bridge, seen, answers, start) = live_lab().await;
    let mut upkeep = QuarantineUpkeep::new(&lab.state, &lab.site, start - 60.0);
    lab.case(11, "high", "persistence", &[], "suspicious", start + 1.0);
    upkeep = upkeep_pass(upkeep, start + 2.0).await;
    let health = upkeep.health().unwrap();
    assert_eq!((health["quarantines_opened"].as_u64(), health["failures"].as_u64()), (Some(1), Some(0)), "{health}");
    let lease = call(&bridge, |b| b.snapshot()).await.unwrap().active_leases.first().unwrap().clone();
    assert_eq!(lease.state, "awaiting_release");

    // The network host does not confirm the release: nothing counts as released, the stop holds
    // and the lease still holds its machine, `pending_release` with why.
    answers.lock().unwrap().insert("release".to_owned(), r#"{"status":"queued"}"#.to_owned());
    let released = call(&bridge, |b| b.set_emergency_stop(true, "owner")).await.unwrap();
    assert!(released.is_empty(), "{released:?}");
    assert_eq!(actions_of(&seen), ["quarantine", "release"]);
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    assert!(snap.emergency_stop);
    let held = snap.active_leases.iter().find(|l| l.lease_id == lease.lease_id).unwrap();
    assert_eq!(held.state, "pending_release");
    assert!(lease_in_ledger(&lab, &lease.lease_id).last_error.unwrap().starts_with("release_unconfirmed"));
    // No Line 3 and no resume while a machine may still be held.
    let id = lease.lease_id.clone();
    assert_eq!(call(&bridge, move |b| b.run_line3_repair(&id, "owner")).await.unwrap_err(), BridgeError("emergency_stop_active"));
    assert_eq!(call(&bridge, |b| b.set_emergency_stop(false, "owner")).await.unwrap_err(), BridgeError("emergency_release_incomplete"));
    assert!(call(&bridge, |b| b.snapshot()).await.unwrap().emergency_stop, "a refused resume changes nothing");
    // Nothing new is quarantined while the stop holds.
    lab.case(12, "critical", "persistence", &[], "suspicious", start + 3.0);
    upkeep = upkeep_pass(upkeep, start + 33.0).await;
    assert_eq!(upkeep.health().unwrap()["quarantines_opened"].as_u64(), Some(1));

    // The retry from the emergency stop is confirmed: the machine is released, then the stop may
    // be turned off.
    answers.lock().unwrap().remove("release");
    let released = call(&bridge, |b| b.set_emergency_stop(true, "owner")).await.unwrap();
    assert_eq!(released, std::slice::from_ref(&lease.lease_id));
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    assert!(snap.active_leases.is_empty());
    assert!(snap.recent_leases.iter().any(|l| l.lease_id == lease.lease_id && l.state == "emergency_released"));
    call(&bridge, |b| b.set_emergency_stop(false, "owner")).await.unwrap();
    assert!(!call(&bridge, |b| b.snapshot()).await.unwrap().emergency_stop);
    let conn = spud_store::rusqlite::Connection::open(lab.state.join(store::QUARANTINE_DB_FILE)).unwrap();
    let kinds: Vec<String> =
        conn.prepare("SELECT DISTINCT event_kind FROM quarantine_audit").unwrap().query_map([], |r| r.get(0)).unwrap().map(|k| k.unwrap()).collect();
    for kind in ["emergency_stop", "emergency_release_failed", "emergency_resume_refused", "emergency_resume"] {
        assert!(kinds.iter().any(|k| k == kind), "{kind} in {kinds:?}");
    }
    assert!(crate::quarantine_engine::QuarantineStore::open(&lab.state).unwrap().verify_audit_chain().unwrap() > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unconfirmed_quarantine_waits_for_reconciliation_and_never_gets_line3() {
    let (lab, bridge, seen, answers, start) = live_lab().await;
    // The network host answers, but does not confirm the quarantine for this lease.
    answers.lock().unwrap().insert("quarantine".to_owned(), r#"{"ok":true,"lease_id":"some-other-lease"}"#.to_owned());
    let mut upkeep = QuarantineUpkeep::new(&lab.state, &lab.site, start - 60.0);
    lab.case(21, "high", "persistence", &[], "suspicious", start + 1.0);
    upkeep = upkeep_pass(upkeep, start + 2.0).await;
    let health = upkeep.health().unwrap();
    assert_eq!((health["quarantines_opened"].as_u64(), health["failures"].as_u64()), (Some(0), Some(1)), "{health}");
    assert_eq!(health["last_error"].as_str(), Some("quarantine_unconfirmed"), "{health}");
    assert_eq!(actions_of(&seen), ["quarantine"]);
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    let lease = snap.active_leases.first().unwrap().clone();
    assert_eq!(lease.state, "pending_reconciliation", "it may hold its machine: still active, with its Release");
    assert!(lease.repair.is_none());
    let id = lease.lease_id.clone();
    assert_eq!(call(&bridge, move |b| b.run_line3_repair(&id, "owner")).await.unwrap_err(), BridgeError("lease_not_active"));
    // A confirmed release ends it.
    let id = lease.lease_id.clone();
    call(&bridge, move |b| b.release_quarantine(&id, "owner")).await.unwrap();
    assert_eq!(actions_of(&seen), ["quarantine", "release"]);
    assert!(call(&bridge, |b| b.snapshot()).await.unwrap().active_leases.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_upkeep_pass_after_a_start_settles_a_line3_session_the_restart_cut_short() {
    let (lab, bridge, _seen, _answers, start) = live_lab().await;
    let mut upkeep = QuarantineUpkeep::new(&lab.state, &lab.site, start - 60.0);
    lab.case(31, "high", "persistence", &[], "suspicious", start + 1.0);
    upkeep = upkeep_pass(upkeep, start + 2.0).await;
    let health = upkeep.health().unwrap();
    assert_eq!((health["startup_reconciled"].as_bool(), health["leases_reconciled"].as_u64()), (Some(true), Some(0)), "{health}");
    let lease = call(&bridge, |b| b.snapshot()).await.unwrap().active_leases.first().unwrap().clone();
    assert_eq!(lease.state, "awaiting_release");
    // The manager stops while Line 3 works on the machine: the lease is left `repairing`.
    let ledger = crate::quarantine_engine::QuarantineStore::open(&lab.state).unwrap();
    ledger.update_lease_state(&lease.lease_id, LeaseState::Repairing, "drill", &LeaseUpdate::default(), unix_now()).unwrap();
    // The same worker does not reconcile again: only a start does.
    upkeep = upkeep_pass(upkeep, start + 33.0).await;
    assert_eq!(upkeep.health().unwrap()["leases_reconciled"].as_u64(), Some(0));
    assert_eq!(lease_in_ledger(&lab, &lease.lease_id).state, LeaseState::Repairing);
    drop(upkeep);

    // After a restart, the first pass settles it before anything else: it waits for release,
    // with why, and still holds its machine.
    let restarted = QuarantineUpkeep::new(&lab.state, &lab.site, start + 40.0);
    let restarted = upkeep_pass(restarted, start + 41.0).await;
    let health = restarted.health().unwrap();
    assert_eq!((health["startup_reconciled"].as_bool(), health["leases_reconciled"].as_u64(), health["failures"].as_u64()), (Some(true), Some(1), Some(0)), "{health}");
    let settled = lease_in_ledger(&lab, &lease.lease_id);
    assert_eq!(settled.state, LeaseState::AwaitingRelease);
    assert_eq!(settled.last_error.as_deref(), Some("line3_session_interrupted"));
    let snap = call(&bridge, |b| b.snapshot()).await.unwrap();
    assert!(snap.active_leases.iter().any(|l| l.lease_id == lease.lease_id && l.state == "awaiting_release"));
}

// ------------------------------------------------------------------ wiring

#[test]
fn the_console_gets_actions_and_quarantine_only_when_it_names_the_switch() {
    let lab = Lab::new();
    let snapshot = crate::settings_snapshot::snapshot(&lab.site, &Default::default());
    crate::settings_snapshot::Keeper::new(&lab.state, snapshot).keep(unix_now() as f64);
    let reader = lab.reader();
    for on in [false, true] {
        let text = format!(
            "bind = \"127.0.0.1:8080\"\ntoken_file = {:?}\noperator_store = {:?}\nchange_inbox = {:?}\nadmin_key_file = {:?}\n\
             model_keys_dir = {:?}\nallow_quarantine_actions = {on}\n",
            lab.root.join("token"),
            lab.root.join("operator.sqlite"),
            lab.root.join("changes.sqlite"),
            lab.root.join("admin.key"),
            lab.keys,
        );
        let path = lab.root.join("console.toml");
        private_file(&path, text.as_bytes());
        let settings = spud_console::server::Config::load(&path).unwrap();
        let wired = crate::live_console::ui_bridges(&reader, &settings).unwrap();
        assert_eq!(wired.quarantine_actions.is_some(), on);
        assert_eq!(lab.state.join(store::QUARANTINE_DB_FILE).exists(), on, "the ledger is made only when the switch is on");
        if let Some(bridge) = wired.quarantine_actions {
            assert!(bridge.enabled());
            assert_eq!(bridge.snapshot().unwrap().operating_mode, SiteOperatingMode::Trial);
        }
    }
}

#[test]
fn quarantine_step_urls_and_engine_codes_are_stable() {
    assert_eq!(quarantine_step_url("https://agent.example.test/hooks/escalate"), "https://agent.example.test/hooks/quarantine-step");
    assert_eq!(quarantine_step_url("https://agent.example.test/escalate?v=2"), "https://agent.example.test/quarantine-step?v=2");
    assert_eq!(quarantine_step_url("https://agent.example.test/step"), "https://agent.example.test/step");
    assert_eq!(engine_code("lease_not_active"), "lease_not_active");
    assert_eq!(engine_code(&format!("{}: bad json at line 3", store::NETWORK_HOSTS_FILE)), "network_hosts_invalid");
    assert_eq!(engine_code("key_file_not_private"), "network_host_key_unavailable");
    assert_eq!(engine_code("something unforeseen /with/a path"), "quarantine_action_failed");
    assert_eq!(engine_code("emergency_release_incomplete"), "emergency_release_incomplete");
    assert_eq!(engine_code("release_unconfirmed: webhook: release (confirmed=false)"), "release_unconfirmed");
    assert_eq!(engine_code("line3_executor_refused: executor_bound_to_other_lease"), "line3_executor_refused");
}

// ------------------------------------------------------------------ the community share

fn request(case_id: &str, extra: Vec<String>) -> CommunityExportRequest {
    CommunityExportRequest {
        case_id: case_id.to_owned(),
        contribution_kind: "true_attack".to_owned(),
        owner_ruling: "suspicious".to_owned(),
        operator_context: Some(format!("Seen on {DEVICE_NAME} talking to {REMOTE}; the owner is Pat Example.")),
        extra_private_terms: extra,
    }
}

#[test]
fn a_community_case_is_scrubbed_fail_closed_and_salted_afresh_every_time() {
    let lab = Lab::new();
    let private_v4 = format!("{}.{}.{}.{}", 10, 20, 30, 40);
    let secret = join(&["pass", "word=", "Synthetic", "Hunter", "2-0123"]);
    let token = join(&["ghp_", "abcdefghijklmnopqrstuvwxyz", "0123456789"]);
    let signature = format!("Synthetic persistence by user alice.example on {DEVICE_NAME} from {private_v4}: {secret} {token}");
    let case = lab.case(
        9,
        "high",
        "persistence",
        &[("hostname", DEVICE_NAME), ("user", "alice.example"), ("collector_id", "sensor-01.example.test"), ("full_log", signature.as_str())],
        "suspicious",
        unix_now() as f64,
    );
    let reader = lab.reader();
    let export = super::super::UiCaseExport::new(reader.clone());
    assert!(export.community_export_enabled());

    let terms = vec!["Pat Example".to_owned()];
    let a = export.export_community_case(&request(&case, terms.clone())).unwrap();
    let b = export.export_community_case(&request(&case, terms.clone())).unwrap();
    // A fresh salt: two bundles of one case cannot be linked.
    assert_ne!(a.bundle_sha256, b.bundle_sha256);
    assert_ne!(a.json, b.json);
    for artifact in [&a, &b] {
        assert_eq!(community_artifact_refusal(artifact), None);
        let json: serde_json::Value = serde_json::from_str(&artifact.json).unwrap();
        assert!(json.is_object());
        assert!(!artifact.markdown.trim().is_empty() && artifact.markdown.contains('#'));
        assert!(artifact.redaction_total > 0);
        assert!(!artifact.privacy_notice.is_empty() && !artifact.checklist.is_empty());
        for text in [&artifact.json, &artifact.markdown, &artifact.summary_line] {
            for private in [TARGET, REMOTE, DEVICE_NAME, "alice.example", "sensor-01.example.test", "Pat Example", private_v4.as_str(), secret.as_str(), token.as_str(), case.as_str()] {
                assert!(!text.contains(private), "{private} survived in {text}");
            }
        }
    }

    // Fail closed: an unknown case, a malformed request, and a site that allows no export.
    assert_eq!(export.export_community_case(&request(&format!("evt-{:064x}", 77), Vec::new())).unwrap_err(), BridgeError("case_not_found"));
    let bad = CommunityExportRequest { contribution_kind: "anything".to_owned(), ..request(&case, Vec::new()) };
    assert_eq!(export.export_community_case(&bad).unwrap_err(), BridgeError("community_export_invalid_request"));
    let too_many = request(&case, (0..40).map(|i| format!("term-{i}")).collect());
    assert_eq!(export.export_community_case(&too_many).unwrap_err(), BridgeError("community_export_invalid_request"));
    let closed = crate::site::SiteConfig::from_toml_str("schema = 1\n").unwrap();
    let off = super::super::UiCaseExport::new(LiveReader::open(&lab.state, Budget::default()).unwrap().with_site(&closed));
    assert!(!off.community_export_enabled());
    assert_eq!(off.export_community_case(&request(&case, Vec::new())).unwrap_err(), BridgeError("console_exports_off"));
}
