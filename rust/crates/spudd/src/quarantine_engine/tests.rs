//! Quarantine engine tests. Everything is made up: RFC 5737 addresses, `.example.test` names,
//! synthetic MACs and keys. Network hosts are real local HTTP(S) servers on loopback (hand-made
//! HTTP/1.1, and a pinned self-signed TLS server), or a counting backend that records calls.

use super::drivers::{DEFAULT_FIREWALL_ALIAS, parse_ssh_destination, ssh_argv};
use super::repair_runner::{UNDO_SNAPSHOT_SCHEMA, UndoManifest, UndoSnapshotKind};
use super::store::{
    ACTION_ALLOWLIST_FILE, ACTION_PLAYBOOKS_FILE, load_action_allowlist, load_action_playbooks, load_network_hosts,
    load_operating_mode, save_action_allowlist, save_network_hosts, save_operating_mode,
};
use super::*;
use spud_ai::quarantine_http::{NetworkHttpAuth, NetworkHttpRequest, send_network_host_http};
use spud_ai::quarantine_repair::{Line3StepReply, QuarantineStepPacket, RepairOutcomeStatus, StepFuture};
use spud_execd::quarantine_host::{WEBHOOK_SCHEMA, sign_webhook_body};
use spud_proto::types::Severity;
use spud_response::action_playbooks::builtin_action_playbooks;
use spud_response::allowlist::{HostActionAllowlist, HostActionPermission};
use spud_response::network_host::{NETWORK_HOSTS_SCHEMA, NetworkHostAuth, NetworkHostKind, NetworkHostsConfig};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const T0: i64 = 1_800_000_000;
const MANAGER: &str = "198.51.100.10";
const TARGET_IP: &str = "192.0.2.50";
const TARGET_MAC: &str = "02:00:00:00:00:11";

// ---------------------------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------------------------

struct Site {
    _dir: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    keys: PathBuf,
}

fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn site() -> Site {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let state = root.join("state");
    let keys = root.join("keys");
    private_dir(&state);
    private_dir(&keys);
    Site { _dir: dir, root, state, keys }
}

fn write_private(path: &Path, bytes: &[u8]) {
    let _ = fs::remove_file(path);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap();
    std::io::Write::write_all(&mut f, bytes).unwrap();
}

/// Write a key file named by its digest; returns the digest.
fn write_key(keys: &Path, secret: &[u8]) -> String {
    let mut bytes = secret.to_vec();
    bytes.push(b'\n');
    let digest = sha256_hex(&bytes).as_str().to_owned();
    write_private(&keys.join(format!("{digest}.key")), &bytes);
    digest
}

fn network_host(id: &str, kind: NetworkHostKind, endpoint: &str, auth: NetworkHostAuth, digest: Option<String>) -> NetworkHostConfig {
    NetworkHostConfig {
        id: id.to_owned(),
        label: format!("{} test", kind.label()),
        kind,
        endpoint: endpoint.to_owned(),
        auth,
        secret_sha256: digest,
        site_or_node: None,
        quarantine_vlan_or_group: None,
        default_lease_secs: 1800,
        keep_manager_access: true,
        tls_pin_sha256: None,
        enabled: true,
    }
}

fn allowed(host_id: &str, network_host_id: &str, repair: bool) -> AllowedActionHost {
    let mut perms = vec![HostActionPermission::Quarantine, HostActionPermission::CollectEvidence, HostActionPermission::Line3QuarantineInspect];
    if repair {
        perms.push(HostActionPermission::Line3QuarantineRepair);
    }
    AllowedActionHost {
        host_id: host_id.to_owned(),
        network_host_id: network_host_id.to_owned(),
        target_ip: Some(TARGET_IP.to_owned()),
        target_mac: Some(TARGET_MAC.to_owned()),
        proxmox_vmid: Some(120),
        proxmox_node: Some("node-a".to_owned()),
        allowed_permissions: perms,
        max_lease_secs: 1800,
        require_owner_release: false,
        opt_in_reason: "synthetic test host".to_owned(),
        enabled: true,
    }
}

/// A second allowlisted host with its own address.
fn allowed_at(host_id: &str, network_host_id: &str, ip: &str) -> AllowedActionHost {
    AllowedActionHost { target_ip: Some(ip.to_owned()), target_mac: None, ..allowed(host_id, network_host_id, false) }
}

fn evidence(case_id: &str, host_id: &str, tags: &[&str]) -> AttackEvidence {
    AttackEvidence {
        case_id: case_id.to_owned(),
        host_id: host_id.to_owned(),
        severity: Severity::High,
        corroborated_signals: 3,
        positive_tags: tags.iter().map(|t| (*t).to_owned()).collect(),
        ai_confirmed_attack: true,
        high_confidence_sensor: true,
        owner_ruled_safe: false,
        remote_attacker_ip: None,
    }
}

fn settings() -> QuarantineSiteSettings {
    QuarantineSiteSettings { manager_ip: MANAGER.parse().unwrap(), manager_allowed_ports: vec![8443] }
}

fn configure(site: &Site, mode: Option<SiteOperatingMode>, hosts: Vec<NetworkHostConfig>, allow: Vec<AllowedActionHost>, per_hour: u32) {
    save_network_hosts(&site.state, &NetworkHostsConfig { schema: NETWORK_HOSTS_SCHEMA.to_owned(), hosts }).unwrap();
    let allowlist = HostActionAllowlist { max_quarantines_per_hour: per_hour, hosts: allow, ..HostActionAllowlist::default() };
    save_action_allowlist(&site.state, &allowlist).unwrap();
    if let Some(mode) = mode {
        save_operating_mode(&site.state, mode).unwrap();
    }
}

fn webhook_host(endpoint: &str) -> NetworkHostConfig {
    network_host("hook", NetworkHostKind::Webhook, endpoint, NetworkHostAuth::HmacSha256, Some("0".repeat(64)))
}

/// Records calls; never touches a network. Its answers can be made unconfirmed.
#[derive(Default)]
struct CountingBackend {
    calls: Mutex<Vec<String>>,
    /// Quarantines answer `ok` without confirming.
    unconfirmed_quarantine: AtomicBool,
    /// Releases fail.
    failing_release: AtomicBool,
    /// A status read says "not in force".
    status_not_in_force: AtomicBool,
}

impl CountingBackend {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl NetworkHostBackend for CountingBackend {
    fn quarantine<'a>(&'a self, host: &'a NetworkHostConfig, target: &'a QuarantineTarget, _prepared: Option<&'a str>, _now: i64) -> BackendFuture<'a> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(format!("quarantine:{}:{}", host.id, target.lease_id));
            let confirmed = !self.unconfirmed_quarantine.load(Ordering::SeqCst);
            Ok(QuarantineDispatchOutcome { applied: confirmed, confirmed, provider_ref: Some(format!("ref-{}", target.lease_id)), detail: "counted".to_owned() })
        })
    }
    fn release<'a>(&'a self, host: &'a NetworkHostConfig, target: &'a QuarantineTarget, provider_ref: Option<&'a str>, _now: i64) -> BackendFuture<'a> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(format!("release:{}:{}:{}", host.id, target.lease_id, provider_ref.unwrap_or("-")));
            if self.failing_release.load(Ordering::SeqCst) {
                return Err("network_host_unreachable".to_owned());
            }
            Ok(QuarantineDispatchOutcome { applied: false, confirmed: true, provider_ref: None, detail: "counted".to_owned() })
        })
    }
    fn status<'a>(&'a self, _host: &'a NetworkHostConfig, _target: &'a QuarantineTarget, _r: Option<&'a str>, _now: i64) -> BackendFuture<'a> {
        Box::pin(async move {
            let on = !self.status_not_in_force.load(Ordering::SeqCst);
            Ok(QuarantineDispatchOutcome { applied: on, confirmed: on, provider_ref: None, detail: "counted".to_owned() })
        })
    }
    fn test_connection<'a>(&'a self, _host: &'a NetworkHostConfig, _now: i64) -> BackendFuture<'a> {
        Box::pin(async move { Ok(QuarantineDispatchOutcome { applied: false, confirmed: false, provider_ref: None, detail: "counted".to_owned() }) })
    }
}

fn counted(site: &Site) -> (QuarantineCoordinator, Arc<CountingBackend>) {
    let backend = Arc::new(CountingBackend::default());
    let coordinator = QuarantineCoordinator::with_backend(&site.state, backend.clone(), settings()).unwrap();
    (coordinator, backend)
}

// ---------------------------------------------------------------------------------------------
// A hand-made HTTP/1.1 server on loopback (spudd has no web framework).
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

type Responder = Arc<dyn Fn(&Seen) -> (u16, String) + Send + Sync>;
type Log = Arc<Mutex<Vec<Seen>>>;

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

async fn read_request<S: tokio::io::AsyncRead + Unpin>(sock: &mut S) -> Option<Seen> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let end = loop {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    while buf.len() < end + len {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[end..(end + len).min(buf.len())]).into_owned();
    Some(Seen { method, path, headers, body })
}

fn http_reply(status: u16, body: &str) -> String {
    format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
}

async fn mock_server(responder: Responder) -> (String, Log) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let shared = log.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = shared.clone();
            let responder = responder.clone();
            tokio::spawn(async move {
                let Some(seen) = read_request(&mut sock).await else { return };
                let (status, body) = responder(&seen);
                log.lock().unwrap().push(seen);
                let _ = sock.write_all(http_reply(status, &body).as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), log)
}

fn ok_json(body: &'static str) -> Responder {
    Arc::new(move |_| (200, body.to_owned()))
}

/// What a network host answers when it did the requested change for this lease: the request's
/// own `lease_id` and the state it asked for (`quarantined` / `released`), with `extra` members.
fn affirm(body: &str, extra: &serde_json::Value) -> String {
    let request: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let state = match request["action"].as_str() {
        Some("release") => "released",
        _ => "quarantined",
    };
    let mut answer = serde_json::json!({"ok": true, "lease_id": request["lease_id"], "status": state});
    for (k, v) in extra.as_object().into_iter().flatten() {
        answer[k] = v.clone();
    }
    answer.to_string()
}

/// A signed webhook that affirms every change it is asked for, for its lease.
fn affirming_webhook(extra: serde_json::Value) -> Responder {
    Arc::new(move |s: &Seen| (200, affirm(&s.body, &extra)))
}

/// An OpenWrt ubus answering a login with a session, and a quarantine or release call with a
/// result naming the target's address and the state asked for.
fn affirming_ubus() -> Responder {
    Arc::new(|s: &Seen| {
        if s.body.contains("\"login\"") {
            return (200, r#"{"jsonrpc":"2.0","id":1,"result":[0,{"ubus_rpc_session":"0123456789abcdef0123456789abcdef"}]}"#.to_owned());
        }
        let call: serde_json::Value = serde_json::from_str(&s.body).unwrap_or_default();
        let (method, ip) = (call["params"][2].as_str().unwrap_or_default(), call["params"][3]["ip"].clone());
        let state = if method == "release" { "released" } else { "quarantined" };
        (200, serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": [0, {"ip": ip, "status": state}]}).to_string())
    })
}

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Modes and refusals: nothing reaches a network host.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn trial_mode_suppresses_everything() {
    let site = site();
    configure(&site, None, vec![webhook_host("http://127.0.0.1:9911/hook")], vec![allowed("web01", "hook", true)], 3);
    let (coordinator, backend) = counted(&site);
    assert_eq!(load_operating_mode(&site.state).unwrap(), SiteOperatingMode::Trial);
    let out = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &ProtectedInfrastructure::default(), None, None, T0).await.unwrap();
    assert!(matches!(&out, CoordinateResult::Suppressed { reason } if reason == "mode_trial"), "{out:?}");
    assert!(backend.calls().is_empty());
    assert!(coordinator.store().list_recent_leases(50).unwrap().is_empty());
    assert_eq!(coordinator.store().verify_audit_chain().unwrap(), 0);
}

#[tokio::test]
async fn learning_mode_records_a_dry_run_and_acts_nowhere() {
    let site = site();
    configure(&site, Some(SiteOperatingMode::Learning), vec![webhook_host("http://127.0.0.1:9911/hook")], vec![allowed("web01", "hook", false)], 3);
    let (coordinator, backend) = counted(&site);
    let out = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &ProtectedInfrastructure::default(), None, None, T0).await.unwrap();
    let CoordinateResult::DryRun { lease_id, plan } = out else { panic!("{out:?}") };
    assert_eq!(plan.playbook_id, "quarantine_and_line3_inspect");
    assert!(plan.quarantines());
    let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
    assert_eq!((lease.state, lease.mode), (LeaseState::DryRun, LeaseMode::LearningDryRun));
    assert_eq!(lease.provider_kind, "webhook");
    assert_eq!(lease.expires_at, T0 + 1800);
    assert!(coordinator.store().list_active_leases().unwrap().is_empty());
    assert!(coordinator.expire_due_leases(T0 + 10_000).await.is_empty());
    assert!(backend.calls().is_empty());
    // Closing the simulated row touches no network host either.
    coordinator.release_lease(&lease_id, "owner", "seen", T0 + 5).await.unwrap();
    assert_eq!(coordinator.store().get_lease(&lease_id).unwrap().unwrap().state, LeaseState::Released);
    assert!(backend.calls().is_empty());
    assert_eq!(coordinator.store().verify_audit_chain().unwrap(), 2);
    assert_eq!(coordinator.store().latest_lease_for_case("case-1").unwrap().unwrap().lease_id, lease_id);
    assert_eq!(coordinator.store().latest_lease_for_host("web01").unwrap().unwrap().lease_id, lease_id);
}

#[tokio::test]
async fn live_mode_refuses_unlisted_and_protected_hosts() {
    let site = site();
    configure(
        &site,
        Some(SiteOperatingMode::Live),
        vec![webhook_host("http://127.0.0.1:9911/hook")],
        vec![allowed("web01", "hook", false), allowed_at("spudguard-manager", "hook", "192.0.2.60")],
        10,
    );
    let (coordinator, backend) = counted(&site);
    let none = ProtectedInfrastructure::default();
    let ev = evidence("case-1", "web01", &["malware_exec"]);
    let run = |e: AttackEvidence, p: ProtectedInfrastructure| {
        let c = &coordinator;
        async move { c.evaluate_and_execute(&e, &p, None, None, T0).await.unwrap() }
    };
    let reason = |r: CoordinateResult| match r {
        CoordinateResult::Suppressed { reason } | CoordinateResult::Refused { reason } => reason,
        other => panic!("{other:?}"),
    };
    assert_eq!(reason(run(evidence("case-2", "web02", &["malware_exec"]), none.clone()).await), "host_not_allowlisted");
    let by_name = ProtectedInfrastructure { protected_hosts: vec!["web01".to_owned()], ..ProtectedInfrastructure::default() };
    assert_eq!(reason(run(ev.clone(), by_name).await), "protected_host");
    let by_ip = ProtectedInfrastructure { protected_ips: vec![TARGET_IP.parse().unwrap()], ..ProtectedInfrastructure::default() };
    assert_eq!(reason(run(ev.clone(), by_ip).await), "protected_ip");
    let by_vmid = ProtectedInfrastructure { protected_vmids: vec![120], ..ProtectedInfrastructure::default() };
    assert_eq!(reason(run(ev.clone(), by_vmid).await), "protected_vmid");
    assert_eq!(reason(run(evidence("case-3", "spudguard-manager", &["malware_exec"]), none.clone()).await), "spudguard_infrastructure_name");
    let mut safe = ev.clone();
    safe.owner_ruled_safe = true;
    assert_eq!(reason(run(safe, none.clone()).await), "owner_ruled_safe");
    let mut weak = ev.clone();
    weak.corroborated_signals = 1;
    weak.severity = Severity::Low;
    assert_eq!(reason(run(weak, none.clone()).await), "insufficient_attack_evidence");
    // Medium evidence with one signal: the quarantine playbooks do not apply, the forensic-only
    // playbook does, and this engine quarantines nothing (it says why).
    let mut medium = ev.clone();
    medium.corroborated_signals = 1;
    medium.severity = Severity::Medium;
    match run(medium, none).await {
        CoordinateResult::NoQuarantineStep { plan, quarantine_reason } => {
            assert_eq!(plan.playbook_id, "forensic_capture_only");
            assert_eq!(quarantine_reason.as_deref(), Some("insufficient_attack_evidence"));
        }
        other => panic!("{other:?}"),
    }
    assert!(backend.calls().is_empty());
    assert!(coordinator.store().list_recent_leases(50).unwrap().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Live dispatch to real local HTTP servers, one per provider.
// ---------------------------------------------------------------------------------------------

struct Provider {
    kind: NetworkHostKind,
    auth: NetworkHostAuth,
    secret: &'static [u8],
    path_suffix: &'static str,
    responder: Responder,
}

fn providers() -> Vec<Provider> {
    vec![
        Provider { kind: NetworkHostKind::Unifi, auth: NetworkHostAuth::ApiKeyHeader, secret: b"unifi-api-key-1", path_suffix: "", responder: ok_json(r#"{"meta":{"rc":"ok"},"data":[]}"#) },
        Provider { kind: NetworkHostKind::Opnsense, auth: NetworkHostAuth::Basic, secret: b"spudkey:spudsecret", path_suffix: "", responder: ok_json(r#"{"status":"done"}"#) },
        Provider {
            kind: NetworkHostKind::Pfsense,
            auth: NetworkHostAuth::ApiKeyHeader,
            secret: b"pfsense-api-key-1",
            path_suffix: "",
            responder: Arc::new(|s: &Seen| {
                if s.method == "GET" {
                    (200, format!(r#"{{"code":200,"data":[{{"id":7,"name":"{DEFAULT_FIREWALL_ALIAS}","address":[]}}]}}"#))
                } else {
                    (200, r#"{"code":200,"data":{}}"#.to_owned())
                }
            }),
        },
        Provider {
            kind: NetworkHostKind::Mikrotik,
            auth: NetworkHostAuth::Basic,
            secret: b"spudq:routeros-pass",
            path_suffix: "",
            // `add` names the new entry; a `print` of the list (after the release) is empty.
            responder: Arc::new(|s: &Seen| if s.path.ends_with("/add") { (200, r#"{"ret":"*1A"}"#.to_owned()) } else { (200, "[]".to_owned()) }),
        },
        Provider { kind: NetworkHostKind::Openwrt, auth: NetworkHostAuth::Basic, secret: b"root:ubus-pass", path_suffix: "/ubus", responder: affirming_ubus() },
        Provider {
            kind: NetworkHostKind::Webhook,
            auth: NetworkHostAuth::HmacSha256,
            secret: b"synthetic-hmac-secret",
            path_suffix: "/hook",
            responder: affirming_webhook(serde_json::json!({"provider_ref": "hook-ref-1"})),
        },
    ]
}

fn check_hmac(seen: &Seen, secret: &[u8]) {
    let ts: i64 = seen.headers.get("x-spudguard-timestamp").unwrap().parse().unwrap();
    assert_eq!(seen.headers.get("x-spudguard-signature-256").unwrap(), &sign_webhook_body(secret, ts, seen.body.as_bytes()));
}

#[tokio::test]
async fn live_mode_dispatches_to_every_http_provider_and_releases_exactly() {
    for p in providers() {
        let site = site();
        let digest = write_key(&site.keys, p.secret);
        let (base, log) = mock_server(p.responder.clone()).await;
        let nh = network_host("edge", p.kind, &format!("{base}{}", p.path_suffix), p.auth, Some(digest));
        configure(&site, Some(SiteOperatingMode::Live), vec![nh], vec![allowed("web01", "edge", false)], 10);
        let coordinator = QuarantineCoordinator::open(&site.state, site.keys.clone(), settings()).unwrap();
        let out = coordinator
            .evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &ProtectedInfrastructure::default(), None, None, T0)
            .await
            .unwrap();
        let CoordinateResult::Executed { lease_id, dispatch, repair, capabilities, line3_refused, .. } = out else { panic!("{:?}: {out:?}", p.kind) };
        assert!(dispatch.applied && dispatch.confirmed, "{:?}", p.kind);
        // The plan offers Line 3, but no advisor was given: it says so.
        assert!(repair.is_none());
        assert_eq!(line3_refused.as_deref(), Some("line3_not_configured"));
        assert_eq!(capabilities.native_expiry, p.kind == NetworkHostKind::Mikrotik, "{:?}", p.kind);
        let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
        assert_eq!(lease.state, LeaseState::AwaitingRelease, "{:?}", p.kind);
        assert_eq!(lease.provider_kind, p.kind.code());
        let applied: Vec<Seen> = log.lock().unwrap().clone();
        let secret = std::str::from_utf8(p.secret).unwrap();
        match p.kind {
            NetworkHostKind::Unifi => {
                assert_eq!(applied.len(), 1);
                assert_eq!((applied[0].method.as_str(), applied[0].path.as_str()), ("POST", "/proxy/network/api/s/default/cmd/stamgr"));
                assert_eq!(applied[0].headers.get("x-api-key").map(String::as_str), Some(secret));
                assert_eq!(json(&applied[0].body), serde_json::json!({"cmd": "block-sta", "mac": TARGET_MAC}));
            }
            NetworkHostKind::Opnsense => {
                assert_eq!(applied[0].path, format!("/api/firewall/alias_util/add/{DEFAULT_FIREWALL_ALIAS}"));
                assert_eq!(applied[0].headers.get("authorization").map(String::as_str), Some("Basic c3B1ZGtleTpzcHVkc2VjcmV0"));
                assert_eq!(json(&applied[0].body), serde_json::json!({"address": TARGET_IP}));
            }
            NetworkHostKind::Pfsense => {
                assert_eq!(applied.len(), 2);
                assert_eq!((applied[0].method.as_str(), applied[0].path.as_str()), ("GET", "/api/v2/firewall/aliases?name=SpudGuardQuarantine"));
                assert_eq!((applied[1].method.as_str(), applied[1].path.as_str()), ("PATCH", "/api/v2/firewall/alias"));
                assert_eq!(json(&applied[1].body), serde_json::json!({"id": 7, "address": [TARGET_IP], "append": true, "apply": true}));
                assert_eq!(applied[1].headers.get("x-api-key").map(String::as_str), Some(secret));
                assert_eq!(lease.provider_ref.as_deref(), Some("7"));
            }
            NetworkHostKind::Mikrotik => {
                assert_eq!(applied[0].path, "/rest/ip/firewall/address-list/add");
                let body = json(&applied[0].body);
                assert_eq!(body["address"], TARGET_IP);
                assert_eq!(body["timeout"], "1800s");
                assert_eq!(body["comment"], format!("spudguard:{lease_id}"));
                assert_eq!(lease.provider_ref.as_deref(), Some("*1A"));
            }
            NetworkHostKind::Openwrt => {
                assert_eq!(applied.len(), 2);
                assert!(applied.iter().all(|s| s.path == "/ubus"));
                assert!(applied[0].body.contains("\"login\"") && !applied[0].headers.contains_key("authorization"));
                let call = json(&applied[1].body);
                assert_eq!(call["params"][0], "0123456789abcdef0123456789abcdef");
                assert_eq!(call["params"][1], "spudguard_quarantine");
                assert_eq!(call["params"][2], "quarantine");
                assert_eq!(call["params"][3]["manager_ip"], MANAGER);
            }
            NetworkHostKind::Webhook => {
                assert_eq!((applied[0].method.as_str(), applied[0].path.as_str()), ("POST", "/hook"));
                check_hmac(&applied[0], p.secret);
                let body = json(&applied[0].body);
                assert_eq!(body["schema"], WEBHOOK_SCHEMA);
                assert_eq!(body["action"], "quarantine");
                assert_eq!(body["lease_id"], lease_id.as_str());
                assert_eq!(body["manager_allowed_ports"], serde_json::json!([8443]));
                assert_eq!(lease.provider_ref.as_deref(), Some("hook-ref-1"));
            }
            _ => unreachable!(),
        }

        // Release, exactly, with what the quarantine kept.
        log.lock().unwrap().clear();
        coordinator.release_lease(&lease_id, "owner", "checked clean", T0 + 60).await.unwrap();
        let released = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
        assert_eq!(released.state, LeaseState::Released);
        assert_eq!((released.release_actor.as_deref(), released.release_reason.as_deref()), (Some("owner"), Some("checked clean")));
        let calls: Vec<Seen> = log.lock().unwrap().clone();
        match p.kind {
            NetworkHostKind::Unifi => assert_eq!(json(&calls[0].body)["cmd"], "unblock-sta"),
            NetworkHostKind::Opnsense => assert_eq!(calls[0].path, format!("/api/firewall/alias_util/delete/{DEFAULT_FIREWALL_ALIAS}")),
            NetworkHostKind::Pfsense => {
                assert_eq!(calls.len(), 1, "the alias id came from provider_ref");
                assert_eq!(json(&calls[0].body), serde_json::json!({"id": 7, "address": [TARGET_IP], "remove": true, "apply": true}));
            }
            NetworkHostKind::Mikrotik => assert_eq!((calls[0].method.as_str(), calls[0].path.as_str()), ("DELETE", "/rest/ip/firewall/address-list/*1A")),
            NetworkHostKind::Openwrt => assert_eq!(json(&calls[1].body)["params"][2], "release"),
            NetworkHostKind::Webhook => {
                check_hmac(&calls[0], p.secret);
                assert_eq!(json(&calls[0].body)["action"], "release");
            }
            _ => unreachable!(),
        }
        assert!(coordinator.release_lease(&lease_id, "owner", "again", T0 + 61).await.is_err());
        assert_eq!(coordinator.store().verify_audit_chain().unwrap(), 3, "{:?}", p.kind);
        let summary = coordinator.load_state_summary().unwrap();
        assert_eq!(summary.operating_mode, SiteOperatingMode::Live);
        assert_eq!(summary.network_hosts.len(), 1);
        assert_eq!(summary.network_host_capabilities.get("edge"), Some(&capabilities));
        assert!(summary.active_leases.is_empty());
    }
}

#[tokio::test]
async fn a_failing_network_host_leaves_the_lease_pending_and_its_release_pending() {
    let site = site();
    let digest = write_key(&site.keys, b"synthetic-hmac-secret");
    let (base, _log) = mock_server(Arc::new(|_| (500, r#"{"error":"down"}"#.to_owned()))).await;
    let nh = network_host("hook", NetworkHostKind::Webhook, &base, NetworkHostAuth::HmacSha256, Some(digest));
    configure(&site, Some(SiteOperatingMode::Live), vec![nh], vec![allowed("web01", "hook", false)], 10);
    let coordinator = QuarantineCoordinator::open(&site.state, site.keys.clone(), settings()).unwrap();
    let out = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &ProtectedInfrastructure::default(), None, None, T0).await.unwrap();
    // The host may have acted before failing: the lease stays active until a confirmed release.
    let CoordinateResult::PendingReconciliation { lease_id, dispatch, error } = out else { panic!("{out:?}") };
    assert_eq!((dispatch, error.as_str()), (None, "network_host_http_500"));
    let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
    assert_eq!(lease.state, LeaseState::PendingReconciliation);
    assert_eq!(lease.last_error.as_deref(), Some("network_host_http_500"));
    assert_eq!(coordinator.store().active_lease_for_host("web01").unwrap().unwrap().lease_id, lease_id);
    // Its end comes; the release fails too: never released, `pending_release` with the error.
    assert!(coordinator.expire_due_leases(T0 + 1800).await.is_empty());
    let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
    assert_eq!((lease.state, lease.released_at), (LeaseState::PendingRelease, None));
    assert_eq!(lease.last_error.as_deref(), Some("network_host_http_500"));
    // Retried later without a new audit row for the same error.
    let rows = coordinator.store().verify_audit_chain().unwrap();
    assert!(coordinator.expire_due_leases(T0 + 1900).await.is_empty());
    assert_eq!(coordinator.store().verify_audit_chain().unwrap(), rows);
}

#[tokio::test]
async fn an_unconfirmed_quarantine_is_pending_reconciliation_and_line3_never_runs() {
    let other = ["{\"ok\":true,\"status\":\"quarantined\",\"lease_id\":\"", "ql-someone-else", "\"}"].concat();
    let answers: Vec<(u16, String)> = vec![
        // A bare `ok`, a state without the lease, an `applied` without the action: none of them
        // says this lease's quarantine is in force.
        (200, r#"{"ok":true}"#.to_owned()),
        (200, r#"{"ok":true,"status":"quarantined"}"#.to_owned()),
        (200, r#"{"ok":true,"applied":true}"#.to_owned()),
        (200, String::new()),
        (200, "accepted".to_owned()),
        (200, "{}".to_owned()),
        (200, r#"{"ok":false,"applied":true}"#.to_owned()),
        (200, r#"{"status":"queued"}"#.to_owned()),
        (204, String::new()),
        (200, other),
    ];
    for (status, body) in answers {
        let site = site();
        let digest = write_key(&site.keys, b"synthetic-hmac-secret");
        let reply = body.clone();
        let (base, log) = mock_server(Arc::new(move |_| (status, reply.clone()))).await;
        let nh = network_host("hook", NetworkHostKind::Webhook, &base, NetworkHostAuth::HmacSha256, Some(digest));
        configure(&site, Some(SiteOperatingMode::Live), vec![nh], vec![allowed("web01", "hook", true)], 10);
        let coordinator = QuarantineCoordinator::open(&site.state, site.keys.clone(), settings()).unwrap();
        let advisor = ScriptedAdvisor::new(vec![tool(RepairToolVerb::InspectListeningPorts, None, "Look at the ports.")]);
        let executor = LocalConfinedExecutor::for_next_lease(site.root.join("drill"), site.state.join("vault")).unwrap();
        let out = coordinator
            .evaluate_and_execute(&evidence("case-1", "web01", &["persistence"]), &ProtectedInfrastructure::default(), Some(&advisor), Some(&executor), T0)
            .await
            .unwrap();
        let CoordinateResult::PendingReconciliation { lease_id, error, .. } = out else { panic!("{status} {body:?}: {out:?}") };
        assert!(!error.is_empty());
        assert_eq!(coordinator.store().get_lease(&lease_id).unwrap().unwrap().state, LeaseState::PendingReconciliation, "{body:?}");
        assert!(advisor.packets.lock().unwrap().is_empty(), "line 3 never started");
        assert_eq!(executor.lease_id(), None, "the executor was never bound");
        assert_eq!(log.lock().unwrap().len(), 1);
        assert!(coordinator.store().get_repair_session_for_lease(&lease_id).unwrap().is_none());
    }
}

/// A guest firewall that keeps its state: options and rules, changed by the calls it receives.
fn pve_firewall() -> Responder {
    let state = Arc::new(Mutex::new((
        serde_json::json!({"enable": 0, "policy_in": "ACCEPT"}),
        vec!["owner rule".to_owned()],
    )));
    Arc::new(move |s: &Seen| {
        let mut st = state.lock().unwrap();
        let (options, rules) = &mut *st;
        match (s.method.as_str(), s.path.as_str()) {
            ("GET", p) if p.ends_with("/options") => (200, serde_json::json!({ "data": options }).to_string()),
            ("PUT", p) if p.ends_with("/options") => {
                let body = json(&s.body);
                for (k, v) in body.as_object().unwrap() {
                    if k == "delete" {
                        for gone in v.as_str().unwrap().split(',') {
                            options.as_object_mut().unwrap().remove(gone);
                        }
                    } else {
                        options[k] = v.clone();
                    }
                }
                (200, r#"{"data":null}"#.to_owned())
            }
            ("GET", p) if p.ends_with("/rules") => {
                let list: Vec<_> = rules.iter().enumerate().map(|(i, c)| serde_json::json!({"pos": i, "comment": c})).collect();
                (200, serde_json::json!({ "data": list }).to_string())
            }
            ("POST", p) if p.ends_with("/rules") => {
                rules.insert(0, json(&s.body)["comment"].as_str().unwrap().to_owned());
                (200, r#"{"data":null}"#.to_owned())
            }
            ("DELETE", p) => {
                let pos: usize = p.rsplit('/').next().unwrap().parse().unwrap();
                rules.remove(pos);
                (200, r#"{"data":null}"#.to_owned())
            }
            _ => (400, "{}".to_owned()),
        }
    })
}

fn pve_target(lease_id: &str) -> QuarantineTarget {
    QuarantineTarget {
        lease_id: lease_id.to_owned(),
        host_id: "web01".to_owned(),
        target_ip: Some(TARGET_IP.parse().unwrap()),
        target_mac: None,
        proxmox_vmid: Some(120),
        proxmox_node: Some("node-a".to_owned()),
        lease_secs: 1800,
        manager_ip: MANAGER.parse().unwrap(),
        manager_allowed_ports: vec![8443, 9443],
        protected_ips: Vec::new(),
        protected_vmids: Vec::new(),
        reason_code: "persistence_quarantine_and_repair".to_owned(),
    }
}

#[tokio::test]
async fn proxmox_api_journals_the_original_state_and_restores_it_before_removing_its_rules() {
    let site = site();
    let digest = write_key(&site.keys, b"spud@pve!quarantine=00000000-0000-0000-0000-000000000001");
    let (base, log) = mock_server(pve_firewall()).await;
    let nh = network_host("pve", NetworkHostKind::Proxmox, &format!("{base}/api2/json"), NetworkHostAuth::ProxmoxToken, Some(digest));
    let driver = UniversalNetworkHostDriver::new(site.keys.clone());
    let target = pve_target("ql-test-1");
    let fw = "/api2/json/nodes/node-a/qemu/120/firewall";
    let shape = |log: &Log| -> Vec<(String, String)> { log.lock().unwrap().iter().map(|s| (s.method.clone(), s.path.clone())).collect() };
    let get = |p: &str| ("GET".to_owned(), format!("{fw}/{p}"));

    // Without a journal nothing is changed, and nothing is released blindly.
    assert_eq!(driver.quarantine(&nh, &target, None, T0).await.unwrap_err(), "proxmox_original_state_missing");
    assert_eq!(driver.release(&nh, &target, None, T0).await.unwrap_err(), "proxmox_original_state_missing");
    assert_eq!(driver.release(&nh, &target, Some("{\"mode\":\"api\"}"), T0).await.unwrap_err(), "proxmox_original_state_missing");
    assert!(log.lock().unwrap().is_empty());

    // Read and validated first, changing nothing.
    let prepared = driver.prepare_quarantine(&nh, &target, T0).await.unwrap();
    let journal = prepared.provider_ref.clone().unwrap();
    let original = json(&journal);
    assert_eq!((original["mode"].as_str(), original["lease_id"].as_str()), (Some("api"), Some("ql-test-1")));
    assert_eq!((original["enable"].as_i64(), original["policy_in"].as_str(), original["rules_before"].as_u64()), (Some(0), Some("ACCEPT"), Some(1)));
    assert!(original["policy_out"].is_null());
    assert_eq!(shape(&log), vec![get("options"), get("rules")]);

    log.lock().unwrap().clear();
    let applied = driver.quarantine(&nh, &target, Some(&journal), T0).await.unwrap();
    assert!(applied.applied && applied.confirmed, "{applied:?}");
    assert_eq!(applied.provider_ref.as_deref(), Some(journal.as_str()));
    let calls = log.lock().unwrap().clone();
    let post = ("POST".to_owned(), format!("{fw}/rules"));
    assert_eq!(shape(&log), vec![post.clone(), post.clone(), post, ("PUT".into(), format!("{fw}/options")), get("options"), get("rules")]);
    assert!(calls.iter().all(|s| s.headers.get("authorization").map(String::as_str) == Some("PVEAPIToken=spud@pve!quarantine=00000000-0000-0000-0000-000000000001")));
    assert_eq!(json(&calls[0].body)["dport"], "9443");
    assert_eq!(json(&calls[2].body)["type"], "in");
    assert_eq!(json(&calls[3].body), serde_json::json!({"enable": 1, "policy_in": "DROP", "policy_out": "DROP"}));
    let status = driver.status(&nh, &target, Some(&journal), T0 + 1).await.unwrap();
    assert!(status.applied && status.confirmed);
    // A second prepare for the same lease refuses: its rules are already there.
    assert_eq!(driver.prepare_quarantine(&nh, &target, T0 + 2).await.unwrap_err(), "proxmox_lease_rules_already_present");

    log.lock().unwrap().clear();
    let released = driver.release(&nh, &target, Some(&journal), T0 + 60).await.unwrap();
    assert!(released.confirmed && !released.applied, "{released:?}");
    let calls = log.lock().unwrap().clone();
    let delete = |n: u8| ("DELETE".to_owned(), format!("{fw}/rules/{n}"));
    // The original policy first, read back; only then the escape-hatch rules go.
    assert_eq!(
        shape(&log),
        vec![("PUT".into(), format!("{fw}/options")), get("options"), get("rules"), delete(2), delete(1), delete(0), get("rules")]
    );
    assert_eq!(json(&calls[0].body), serde_json::json!({"enable": 0, "policy_in": "ACCEPT", "delete": "policy_out"}));
    let status = driver.status(&nh, &target, Some(&journal), T0 + 61).await.unwrap();
    assert!(!status.applied);
}

#[tokio::test]
async fn a_proxmox_release_without_its_journal_stays_pending_and_the_stop_cannot_be_lifted() {
    let site = site();
    let digest = write_key(&site.keys, b"spud@pve!quarantine=00000000-0000-0000-0000-000000000002");
    let (base, log) = mock_server(pve_firewall()).await;
    let nh = network_host("pve", NetworkHostKind::Proxmox, &format!("{base}/api2/json"), NetworkHostAuth::ProxmoxToken, Some(digest));
    configure(&site, Some(SiteOperatingMode::Live), vec![nh], vec![allowed("web01", "pve", false)], 10);
    let coordinator = QuarantineCoordinator::open(&site.state, site.keys.clone(), settings()).unwrap();
    let out = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &ProtectedInfrastructure::default(), None, None, T0).await.unwrap();
    let CoordinateResult::Executed { lease_id, capabilities, .. } = out else { panic!("{out:?}") };
    assert!(capabilities.verified_manager_escape_hatch && !capabilities.native_expiry);
    let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
    assert_eq!(json(lease.provider_ref.as_deref().unwrap())["lease_id"], lease_id.as_str());
    let rows = coordinator.store().list_recent_audit(50).unwrap();
    assert!(rows.iter().any(|r| r.event_kind == "provider_state_journaled"), "journaled before the change");

    // The journal is lost: the release refuses, the lease waits as `pending_release`.
    {
        let path = spud_store::DbPath::new(site.state.join(store::QUARANTINE_DB_FILE)).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        db.execute("UPDATE quarantine_leases SET provider_ref=NULL", []).unwrap();
    }
    let writes = |log: &Log| log.lock().unwrap().iter().filter(|s| s.method != "GET").count();
    let before = writes(&log);
    assert_eq!(coordinator.release_lease(&lease_id, "owner", "done", T0 + 60).await.unwrap_err(), "proxmox_original_state_missing");
    let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
    assert_eq!((lease.state, lease.last_error.as_deref()), (LeaseState::PendingRelease, Some("proxmox_original_state_missing")));
    assert_eq!(writes(&log), before, "nothing was reset blindly");

    // The emergency stop reports it, and cannot be lifted while it waits.
    let report = coordinator.emergency_stop_and_release_all("owner", T0 + 70).await.unwrap();
    assert!(report.released.is_empty());
    assert_eq!(report.pending, vec![(lease_id.clone(), "proxmox_original_state_missing".to_owned())]);
    assert_eq!(coordinator.resume_from_emergency_stop("owner", T0 + 80).await.unwrap_err(), "emergency_release_incomplete");
    assert!(load_action_allowlist(&site.state).unwrap().emergency_stop);
    assert!(coordinator.load_state_summary().unwrap().emergency_stop);
}

#[tokio::test]
async fn local_nftables_runs_nft_with_the_script_on_stdin() {
    let site = site();
    let out = site.root.join("nft-stdin.txt");
    let fake = site.root.join("fake-nft");
    // `list` prints the set as the last script left it (a release script adds, then deletes,
    // the element); `-f -` keeps the script.
    let set = site.root.join("nft-set.txt");
    fs::write(
        &fake,
        format!(
            "#!/bin/sh\nif [ \"$1\" = list ]; then cat {set} 2>/dev/null; exit 0; fi\necho \"$@\" > {out}.args\ncat > {out}\nif grep -q '^delete element' {out}; then : > {set}; else grep '^add element' {out} > {set}; fi\n",
            set = set.display(),
            out = out.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    let nh = network_host("gw", NetworkHostKind::LinuxNftables, "local", NetworkHostAuth::None, None);
    configure(&site, Some(SiteOperatingMode::Live), vec![nh.clone()], vec![allowed("web01", "gw", false)], 10);
    let driver = UniversalNetworkHostDriver::new(site.keys.clone()).with_nft_program(fake);
    let coordinator = QuarantineCoordinator::with_backend(&site.state, Arc::new(driver), settings()).unwrap();
    let res = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["c2_beacon"]), &ProtectedInfrastructure::default(), None, None, T0).await.unwrap();
    let CoordinateResult::Executed { lease_id, dispatch, .. } = res else { panic!("{res:?}") };
    assert!(dispatch.confirmed, "the set was read back");
    let script = fs::read_to_string(&out).unwrap();
    assert_eq!(fs::read_to_string(format!("{}.args", out.display())).unwrap().trim(), "-f -");
    assert!(script.contains(&format!("# spudguard quarantine lease {lease_id} host web01")));
    assert!(script.contains("add rule inet spud_quarantine forward ip daddr 198.51.100.10 tcp dport { 8443 } accept"));
    assert!(script.contains("add element inet spud_quarantine quarantined_v4 { 192.0.2.50 timeout 1800s }"));
    coordinator.release_lease(&lease_id, "owner", "done", T0 + 30).await.unwrap();
    let release = fs::read_to_string(&out).unwrap();
    assert!(release.contains("delete element inet spud_quarantine quarantined_v4 { 192.0.2.50 }"));
    assert_eq!(coordinator.store().get_lease(&lease_id).unwrap().unwrap().state, LeaseState::Released);
}

#[tokio::test]
async fn local_nftables_that_exits_zero_but_lists_nothing_is_not_confirmed() {
    let site = site();
    let fake = site.root.join("fake-nft");
    fs::write(&fake, "#!/bin/sh\ncat > /dev/null\nexit 0\n").unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    let nh = network_host("gw", NetworkHostKind::LinuxNftables, "local", NetworkHostAuth::None, None);
    configure(&site, Some(SiteOperatingMode::Live), vec![nh], vec![allowed("web01", "gw", false)], 10);
    let driver = UniversalNetworkHostDriver::new(site.keys.clone()).with_nft_program(fake);
    let coordinator = QuarantineCoordinator::with_backend(&site.state, Arc::new(driver), settings()).unwrap();
    let res = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["c2_beacon"]), &ProtectedInfrastructure::default(), None, None, T0).await.unwrap();
    let CoordinateResult::PendingReconciliation { dispatch: Some(d), .. } = res else { panic!("{res:?}") };
    assert!(!d.confirmed && !d.applied);
}

// ---------------------------------------------------------------------------------------------
// Line 3 inside the quarantine: a real file is moved into the vault and restored exactly.
// ---------------------------------------------------------------------------------------------

struct ScriptedAdvisor {
    replies: Mutex<VecDeque<Line3StepReply>>,
    packets: Mutex<Vec<QuarantineStepPacket>>,
}

impl ScriptedAdvisor {
    fn new(replies: Vec<Line3StepReply>) -> Self {
        ScriptedAdvisor { replies: Mutex::new(replies.into()), packets: Mutex::new(Vec::new()) }
    }
}

impl QuarantineStepAdvisor for ScriptedAdvisor {
    fn provider_label(&self) -> String {
        "scripted line 3".to_owned()
    }
    fn next_step<'a>(&'a self, packet: &'a QuarantineStepPacket, _now: i64) -> StepFuture<'a> {
        self.packets.lock().unwrap().push(packet.clone());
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

fn tool(verb: RepairToolVerb, target: Option<&str>, why: &str) -> Line3StepReply {
    Line3StepReply::RunTool(QuarantineToolCall::new(verb, target, why))
}

#[tokio::test]
async fn live_line3_session_quarantines_a_file_and_exact_undo_restores_it() {
    let site = site();
    let digest = write_key(&site.keys, b"synthetic-hmac-secret");
    let (base, log) = mock_server(affirming_webhook(serde_json::json!({}))).await;
    let nh = network_host("hook", NetworkHostKind::Webhook, &base, NetworkHostAuth::HmacSha256, Some(digest));
    configure(&site, Some(SiteOperatingMode::Live), vec![nh], vec![allowed("web01", "hook", true)], 10);

    // A drill root holding one suspicious file.
    let drill = site.root.join("drill-root");
    fs::create_dir_all(drill.join("opt/evil")).unwrap();
    let dropper = drill.join("opt/evil/dropper.sh");
    let content = b"#!/bin/sh\necho synthetic-dropper 203.0.113.66\n";
    fs::write(&dropper, content).unwrap();
    fs::set_permissions(&dropper, fs::Permissions::from_mode(0o755)).unwrap();
    let vault = site.state.join("undo-vault");
    let executor = LocalConfinedExecutor::for_next_lease(drill.clone(), vault.clone()).unwrap();

    let advisor = ScriptedAdvisor::new(vec![
        tool(RepairToolVerb::CheckFileSha256, Some("/opt/evil/dropper.sh"), "Hash the suspected dropper."),
        tool(RepairToolVerb::QuarantineFileWithBackup, Some("/opt/evil/dropper.sh"), "Move the dropper away, with a backup."),
        tool(RepairToolVerb::InspectRecentFileChanges, Some("/opt/evil"), "Check the directory after the repair."),
        Line3StepReply::Finish {
            status: RepairOutcomeStatus::RepairedAwaitingRelease,
            summary: "The dropper was moved into the undo vault and the directory is clean.".to_owned(),
            why: "A read-only check after the repair shows no other change.".to_owned(),
            recommend_release: true,
        },
    ]);
    let coordinator = QuarantineCoordinator::open(&site.state, site.keys.clone(), settings()).unwrap();
    let out = coordinator
        .evaluate_and_execute(&evidence("case-7", "web01", &["persistence"]), &ProtectedInfrastructure::default(), Some(&advisor), Some(&executor), T0)
        .await
        .unwrap();
    let CoordinateResult::Executed { lease_id, plan, repair, .. } = out else { panic!("{out:?}") };
    assert_eq!(plan.playbook_id, "persistence_quarantine_and_repair");
    let repair = repair.unwrap();
    assert_eq!(repair.status, RepairOutcomeStatus::RepairedAwaitingRelease, "{repair:?}");
    assert!(repair.recommend_release);
    assert_eq!(repair.stop_code, "finished");
    assert_eq!(repair.turns.len(), 3);
    assert!(repair.turns.iter().all(|t| t.ok), "{:?}", repair.turns);
    let expected_sha = sha256_hex(content).as_str().to_owned();
    assert!(repair.turns[0].output_preview.contains(&expected_sha));
    let undo_id = repair.undo_snapshot_ids[0].clone();
    assert_eq!(undo_id, format!("undo-{lease_id}-1"));
    assert_eq!(executor.lease_id(), Some(lease_id.as_str()), "bound to the lease it serves");
    // The session was bound to this case, host and lease, with the case's own signals.
    assert_eq!((repair.case_id.as_str(), repair.host_id.as_str()), ("case-7", "web01"));
    assert_eq!(repair.undo_snapshot_ids.len(), 1);
    // The advisor saw a quarantined host with repairs allowed.
    let packets = advisor.packets.lock().unwrap().clone();
    assert!(packets[0].allow_repair_verbs);
    assert_eq!(packets[0].quarantine_lease_id, lease_id);
    assert_eq!((packets[0].case_id.as_str(), packets[0].host_id.as_str()), ("case-7", "web01"));
    assert_eq!(packets[0].positive_signals, ["persistence"], "the case's own signal, nothing made up");
    assert!(packets[0].allowed_verbs.contains(&RepairToolVerb::QuarantineFileWithBackup));
    assert!(!packets[0].allowed_verbs.contains(&RepairToolVerb::BlockRemoteIp));
    // The webhook quarantined the host before Line 3 started.
    assert_eq!(json(&log.lock().unwrap()[0].body)["action"], "quarantine");

    // The file is gone and sits, verified, in the vault.
    assert!(fs::symlink_metadata(&dropper).is_err());
    let entry = vault.join(&undo_id);
    assert_eq!(fs::read(entry.join("payload")).unwrap(), content);
    assert_eq!(fs::metadata(entry.join("payload")).unwrap().permissions().mode() & 0o777, 0o600);
    let manifest: UndoManifest = serde_json::from_slice(&fs::read(entry.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.schema, UNDO_SNAPSHOT_SCHEMA);
    let UndoSnapshotKind::File { original_path, mode, sha256, size, .. } = &manifest.snapshot else { panic!() };
    assert_eq!((original_path.as_str(), *mode, sha256.as_str(), *size), ("/opt/evil/dropper.sh", 0o755, expected_sha.as_str(), content.len() as u64));

    // The ledger holds the lease and the session.
    let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
    assert_eq!(lease.state, LeaseState::AwaitingRelease);
    let session = coordinator.store().get_repair_session_for_lease(&lease_id).unwrap().unwrap();
    assert_eq!(session.status, "repaired_awaiting_release");
    assert_eq!(session.undo_ids(), vec![undo_id.clone()]);
    assert!(session.recommend_release);
    assert_eq!(session.provider_label, "scripted line 3");

    // The owner undoes it: the file returns with its bytes and mode.
    let undone = coordinator.undo_repair(&lease_id, &undo_id, &executor, "owner", T0 + 120).unwrap();
    assert!(undone.ok, "{undone:?}");
    assert_eq!(undone.code, "undo_restored");
    assert_eq!(fs::read(&dropper).unwrap(), content);
    assert_eq!(fs::metadata(&dropper).unwrap().permissions().mode() & 0o7777, 0o755);
    let again = coordinator.undo_repair(&lease_id, &undo_id, &executor, "owner", T0 + 121).unwrap();
    assert!(!again.ok);
    assert_eq!(again.code, "undo_already_restored");
    assert_eq!(coordinator.undo_repair(&lease_id, &format!("undo-{lease_id}-99"), &executor, "owner", T0 + 122).unwrap_err(), "unknown_undo_snapshot");
    assert_eq!(coordinator.undo_repair(&lease_id, "undo-web01-1", &executor, "owner", T0 + 122).unwrap_err(), "unknown_undo_snapshot");
    // An executor serving another lease is refused before it is asked.
    let other = LocalConfinedExecutor::new(drill.clone(), vault.clone(), "ql-another-lease").unwrap();
    let refused = coordinator.undo_repair(&lease_id, &undo_id, &other, "owner", T0 + 123).unwrap_err();
    assert_eq!(refused, "repair_executor_refused: executor_bound_to_other_lease");
    assert!(executor.bind_lease("ql-another-lease").is_err());

    // lease_opened, repairing, repair_session, awaiting_release, two undo rows.
    assert_eq!(coordinator.store().verify_audit_chain().unwrap(), 6);
    let summary = coordinator.load_state_summary().unwrap();
    assert_eq!(summary.active_leases.len(), 1);
    assert_eq!(summary.recent_repair_sessions.len(), 1);
    assert_eq!(summary.audit_chain, Ok(6));
}

#[test]
fn the_executor_refuses_symlinks_protected_paths_and_shell_text() {
    let site = site();
    let drill = site.root.join("drill-root");
    fs::create_dir_all(drill.join("opt/evil")).unwrap();
    fs::create_dir_all(drill.join("etc")).unwrap();
    fs::write(drill.join("etc/hosts"), b"192.0.2.1 gw.example.test\n").unwrap();
    std::os::unix::fs::symlink(drill.join("etc"), drill.join("opt/evil/link")).unwrap();
    let executor = LocalConfinedExecutor::new(drill.clone(), site.state.join("vault"), "web01").unwrap();
    let run = |verb, target: &str| executor.execute(&QuarantineToolCall::new(verb, Some(target), "Test a refusal."));
    let r = run(RepairToolVerb::QuarantineFileWithBackup, "/opt/evil/link/hosts");
    assert_eq!((r.ok, r.code.as_str()), (false, "refused_symlink"));
    let r = run(RepairToolVerb::QuarantineFileWithBackup, "/etc/shadow");
    assert_eq!((r.ok, r.code.as_str()), (false, "refused_protected_target"));
    let r = run(RepairToolVerb::QuarantineFileWithBackup, "/opt/evil/x;rm");
    assert!(!r.ok);
    let r = run(RepairToolVerb::CheckFileSha256, "/opt/evil/../etc/hosts");
    assert!(!r.ok);
    let r = run(RepairToolVerb::QuarantineFileWithBackup, "/opt/evil/missing");
    assert_eq!((r.ok, r.code.as_str()), (false, "target_missing"));
    let r = run(RepairToolVerb::ExactUndoRepair, "undo-web01-404");
    assert_eq!((r.ok, r.code.as_str()), (false, "unknown_undo_snapshot"));
    let r = run(RepairToolVerb::ExactUndoRepair, "undo-web02-1");
    assert_eq!((r.ok, r.code.as_str()), (false, "undo_snapshot_other_lease"));
    assert_eq!(executor.bind_lease("web01"), Ok(()));
    assert_eq!(executor.bind_lease("web02"), Err("executor_bound_to_other_lease"));
    // An executor not yet bound runs nothing, not even a look.
    let unbound = LocalConfinedExecutor::for_next_lease(drill.clone(), site.state.join("vault")).unwrap();
    let r = unbound.execute(&QuarantineToolCall::new(RepairToolVerb::CheckFileSha256, Some("/etc/hosts"), "Hash a file."));
    assert_eq!((r.ok, r.code.as_str()), (false, "executor_not_bound"));
    // Unit and address repairs need the live root; a drill root refuses them before acting.
    let r = run(RepairToolVerb::StopAndDisableUnit, "evil.service");
    assert_eq!((r.ok, r.code.as_str()), (false, "unit_verbs_need_live_root"));
    // The file behind the link was never touched and nothing was left in the vault.
    assert!(drill.join("etc/hosts").exists());
    assert_eq!(fs::read_dir(site.state.join("vault")).unwrap().count(), 0);
}

#[test]
fn a_program_view_is_redacted_before_it_is_cut() {
    let site = site();
    let drill = site.root.join("drill-root");
    fs::create_dir_all(&drill).unwrap();
    // A token-shaped secret that straddles the 8 KiB cut (a cut first would leave a stub too
    // short for its pattern), and one at the end of a long line.
    let secret = ["gh", "p_", &"A".repeat(36)].concat();
    let other = ["made-up-", "long-line-", "token-9876543210"].concat();
    let filler = "x".repeat(8180);
    let fake = site.root.join("fake-ss");
    fs::write(
        &fake,
        format!("#!/bin/sh\nprintf '%s\\n' '{filler}'\nprintf '%s\\n' '{secret}'\nprintf '%s api_key=%s\\n' '{}' '{other}'\n", "y".repeat(300)),
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    let programs = super::repair_runner::LocalPrograms { ss: fake, ..super::repair_runner::LocalPrograms::default() };
    let executor = LocalConfinedExecutor::new(drill, site.state.join("vault"), "ql-view-0001").unwrap().with_programs(programs);
    let r = executor.execute(&QuarantineToolCall::new(RepairToolVerb::InspectListeningPorts, None, "List the listening ports."));
    assert!(r.ok, "{r:?}");
    let stub = ["gh", "p_"].concat();
    for part in [secret.as_str(), stub.as_str(), "AAAAAAAA", other.as_str(), "token-98765", "long-line"] {
        assert!(!r.output.contains(part), "{part} leaked");
    }
    assert!(r.output.lines().all(|l| l.chars().count() <= 240 + " [cut]".len()));
}

// ---------------------------------------------------------------------------------------------
// Leases end: by their time, by the owner, by the emergency stop. The breaker holds.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn due_leases_expire_and_owner_held_leases_wait() {
    let site = site();
    let mut held = allowed_at("db01", "hook", "192.0.2.51");
    held.require_owner_release = true;
    configure(&site, Some(SiteOperatingMode::Live), vec![webhook_host("http://127.0.0.1:9911/hook")], vec![allowed("web01", "hook", false), held], 10);
    let (coordinator, backend) = counted(&site);
    let none = ProtectedInfrastructure::default();
    let a = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &none, None, None, T0).await.unwrap();
    let b = coordinator.evaluate_and_execute(&evidence("case-2", "db01", &["malware_exec"]), &none, None, None, T0).await.unwrap();
    let (CoordinateResult::Executed { lease_id: web, .. }, CoordinateResult::Executed { lease_id: db, .. }) = (a, b) else { panic!() };
    assert!(coordinator.store().get_lease(&db).unwrap().unwrap().require_owner_release);
    assert_eq!(coordinator.store().list_active_leases().unwrap().len(), 2);
    assert!(coordinator.expire_due_leases(T0 + 1799).await.is_empty());
    assert_eq!(coordinator.expire_due_leases(T0 + 1800).await, vec![web.clone()]);
    assert!(coordinator.expire_due_leases(T0 + 100_000).await.is_empty());
    let expired = coordinator.store().get_lease(&web).unwrap().unwrap();
    assert_eq!(expired.state, LeaseState::Expired);
    assert_eq!(expired.released_at, Some(T0 + 1800));
    assert_eq!(expired.release_reason.as_deref(), Some("lease_ended"));
    assert_eq!(coordinator.store().get_lease(&db).unwrap().unwrap().state, LeaseState::AwaitingRelease);
    let calls = backend.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2], format!("release:hook:{web}:ref-{web}"));
    // A second quarantine of a host that is still held is refused.
    let again = coordinator.evaluate_and_execute(&evidence("case-3", "db01", &["malware_exec"]), &none, None, None, T0 + 10).await.unwrap();
    assert!(matches!(&again, CoordinateResult::Refused { reason } if reason == "host_already_quarantined"), "{again:?}");
    assert!(coordinator.store().verify_audit_chain().unwrap() >= 5);
}

#[tokio::test]
async fn emergency_stop_releases_every_lease_and_blocks_new_ones() {
    let site = site();
    configure(
        &site,
        Some(SiteOperatingMode::Live),
        vec![webhook_host("http://127.0.0.1:9911/hook")],
        vec![allowed("web01", "hook", false), allowed_at("web02", "hook", "192.0.2.52"), allowed_at("web03", "hook", "192.0.2.53")],
        10,
    );
    let (coordinator, backend) = counted(&site);
    let none = ProtectedInfrastructure::default();
    let mut leases = Vec::new();
    for (case, host) in [("case-1", "web01"), ("case-2", "web02")] {
        match coordinator.evaluate_and_execute(&evidence(case, host, &["malware_exec"]), &none, None, None, T0).await.unwrap() {
            CoordinateResult::Executed { lease_id, .. } => leases.push(lease_id),
            other => panic!("{other:?}"),
        }
    }
    let report = coordinator.emergency_stop_and_release_all("owner", T0 + 5).await.unwrap();
    assert!(report.pending.is_empty());
    let mut released = report.released;
    released.sort();
    leases.sort();
    assert_eq!(released, leases);
    for id in &leases {
        let l = coordinator.store().get_lease(id).unwrap().unwrap();
        assert_eq!(l.state, LeaseState::EmergencyReleased);
        assert_eq!(l.release_actor.as_deref(), Some("owner"));
    }
    assert!(coordinator.store().list_active_leases().unwrap().is_empty());
    assert!(load_action_allowlist(&site.state).unwrap().emergency_stop);
    assert_eq!(backend.calls().iter().filter(|c| c.starts_with("release:")).count(), 2);
    // Blocked: nothing is dispatched while the stop is on, even after a restart.
    let blocked = coordinator.evaluate_and_execute(&evidence("case-3", "web03", &["malware_exec"]), &none, None, None, T0 + 10).await.unwrap();
    assert!(matches!(&blocked, CoordinateResult::Suppressed { reason } if reason == "emergency_stop_active"), "{blocked:?}");
    drop(coordinator);
    let (restarted, backend2) = counted(&site);
    let blocked = restarted.evaluate_and_execute(&evidence("case-3", "web03", &["malware_exec"]), &none, None, None, T0 + 11).await.unwrap();
    assert!(matches!(&blocked, CoordinateResult::Suppressed { reason } if reason == "emergency_stop_active"), "{blocked:?}");
    assert!(backend2.calls().is_empty());
    assert!(restarted.load_state_summary().unwrap().emergency_stop);
    // The owner resumes.
    restarted.resume_from_emergency_stop("owner", T0 + 20).await.unwrap();
    assert!(!load_action_allowlist(&site.state).unwrap().emergency_stop);
    let after = restarted.evaluate_and_execute(&evidence("case-3", "web03", &["malware_exec"]), &none, None, None, T0 + 21).await.unwrap();
    assert!(matches!(after, CoordinateResult::Executed { .. }), "{after:?}");
    let rows = restarted.store().list_recent_audit(100).unwrap();
    assert!(rows.iter().any(|r| r.event_kind == "emergency_stop"));
    assert!(rows.iter().any(|r| r.event_kind == "emergency_resume"));
    assert!(restarted.store().verify_audit_chain().is_ok());
}

#[tokio::test]
async fn the_circuit_breaker_survives_a_restart() {
    let site = site();
    configure(
        &site,
        Some(SiteOperatingMode::Live),
        vec![webhook_host("http://127.0.0.1:9911/hook")],
        vec![allowed("web01", "hook", false), allowed_at("web02", "hook", "192.0.2.52")],
        1,
    );
    let none = ProtectedInfrastructure::default();
    let (coordinator, _) = counted(&site);
    let first = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &none, None, None, T0).await.unwrap();
    assert!(matches!(first, CoordinateResult::Executed { .. }));
    drop(coordinator);
    let (coordinator, backend) = counted(&site);
    let second = coordinator.evaluate_and_execute(&evidence("case-2", "web02", &["malware_exec"]), &none, None, None, T0 + 60).await.unwrap();
    // The full breaker suppresses every quarantine; only the forensic-only playbook is left,
    // and the reason is kept.
    match &second {
        CoordinateResult::NoQuarantineStep { plan, quarantine_reason } => {
            assert!(!plan.quarantines());
            assert_eq!(quarantine_reason.as_deref(), Some("circuit_breaker_open"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(coordinator.store().list_active_leases().unwrap().len(), 1);
    assert!(backend.calls().is_empty());
    let later = coordinator.evaluate_and_execute(&evidence("case-2", "web02", &["malware_exec"]), &none, None, None, T0 + 3601).await.unwrap();
    assert!(matches!(later, CoordinateResult::Executed { .. }), "{later:?}");
}

#[tokio::test]
async fn the_audit_chain_detects_a_changed_row() {
    let site = site();
    configure(&site, Some(SiteOperatingMode::Learning), vec![webhook_host("http://127.0.0.1:9911/hook")], vec![allowed("web01", "hook", false)], 3);
    {
        let (coordinator, _) = counted(&site);
        for case in ["case-1", "case-2", "case-3"] {
            coordinator.evaluate_and_execute(&evidence(case, "web01", &["malware_exec"]), &ProtectedInfrastructure::default(), None, None, T0).await.unwrap();
        }
        assert_eq!(coordinator.store().verify_audit_chain().unwrap(), 3);
    }
    {
        let path = spud_store::DbPath::new(site.state.join(store::QUARANTINE_DB_FILE)).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        db.execute("UPDATE quarantine_audit SET actor='someone-else' WHERE seq=2", []).unwrap();
    }
    let store = QuarantineStore::open(&site.state).unwrap();
    assert_eq!(store.verify_audit_chain().unwrap_err(), "audit_chain_broken_at_2");
    let mode = fs::metadata(site.state.join(store::QUARANTINE_DB_FILE)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

// ---------------------------------------------------------------------------------------------
// Configuration files and keys.
// ---------------------------------------------------------------------------------------------

#[test]
fn configuration_defaults_are_safe_and_files_are_private() {
    let site = site();
    assert_eq!(load_operating_mode(&site.state).unwrap(), SiteOperatingMode::Trial);
    let allow = load_action_allowlist(&site.state).unwrap();
    assert!(allow.hosts.is_empty() && !allow.emergency_stop);
    assert!(load_network_hosts(&site.state).unwrap().hosts.is_empty());
    assert!(!site.state.join(ACTION_ALLOWLIST_FILE).exists(), "reading a default writes nothing");
    let playbooks = load_action_playbooks(&site.state).unwrap();
    assert_eq!(playbooks, builtin_action_playbooks());
    let seeded = site.state.join(ACTION_PLAYBOOKS_FILE);
    assert_eq!(fs::metadata(&seeded).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(load_action_playbooks(&site.state).unwrap(), playbooks);
    // Invalid or exposed files are refused, never read as a default.
    write_private(&site.state.join(ACTION_ALLOWLIST_FILE), br#"{"schema":"spudguard.action-allowlist.v1","max_quarantines_per_hour":3,"allow_all":true}"#);
    assert!(load_action_allowlist(&site.state).is_err());
    write_private(&site.state.join(ACTION_ALLOWLIST_FILE), br#"{"schema":"spudguard.action-allowlist.v1","max_quarantines_per_hour":3}"#);
    assert!(load_action_allowlist(&site.state).is_ok());
    fs::set_permissions(site.state.join(ACTION_ALLOWLIST_FILE), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_action_allowlist(&site.state).is_err());
    let bad_host = network_host("hook", NetworkHostKind::Webhook, "http://192.0.2.9/hook", NetworkHostAuth::HmacSha256, Some("0".repeat(64)));
    assert!(save_network_hosts(&site.state, &NetworkHostsConfig { schema: NETWORK_HOSTS_SCHEMA.to_owned(), hosts: vec![bad_host] }).is_err());
    save_operating_mode(&site.state, SiteOperatingMode::Learning).unwrap();
    assert_eq!(load_operating_mode(&site.state).unwrap(), SiteOperatingMode::Learning);
}

#[tokio::test]
async fn key_files_must_match_their_digest_and_be_owner_only() {
    let site = site();
    let (base, log) = mock_server(ok_json("{}")).await;
    let digest = write_key(&site.keys, b"synthetic-hmac-secret");
    let nh = network_host("hook", NetworkHostKind::Webhook, &base, NetworkHostAuth::HmacSha256, Some(digest.clone()));
    let driver = UniversalNetworkHostDriver::new(site.keys.clone());
    let ok = driver.test_connection(&nh, T0).await.unwrap();
    assert!(ok.detail.contains("HTTP 200"), "{ok:?}");
    // The key file changed: its digest no longer matches.
    write_private(&site.keys.join(format!("{digest}.key")), b"another-secret\n");
    assert_eq!(driver.test_connection(&nh, T0).await.unwrap_err(), "secret_digest_mismatch");
    // Readable by the group or others: refused. Owner-only (read-write or read-only): used.
    write_key(&site.keys, b"synthetic-hmac-secret");
    let key = site.keys.join(format!("{digest}.key"));
    for mode in [0o640, 0o644, 0o440, 0o604, 0o660] {
        fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
        assert!(driver.test_connection(&nh, T0).await.unwrap_err().starts_with("key_file_"), "{mode:o}");
    }
    for mode in [0o600, 0o400] {
        fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
        assert!(driver.test_connection(&nh, T0).await.is_ok(), "{mode:o}");
    }
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    // A second name for the same file: refused.
    fs::hard_link(&key, site.keys.join("other-name")).unwrap();
    assert!(driver.test_connection(&nh, T0).await.unwrap_err().starts_with("key_file_"));
    fs::remove_file(site.keys.join("other-name")).unwrap();
    // Missing.
    fs::remove_file(&key).unwrap();
    assert!(driver.test_connection(&nh, T0).await.unwrap_err().starts_with("key_file_"));
    assert_eq!(log.lock().unwrap().len(), 3);
}

#[test]
fn ssh_routes_pass_discrete_words_and_pinned_options() {
    let dest = parse_ssh_destination("spudq@203.0.113.1:2222").unwrap();
    assert_eq!((dest.user.as_deref(), dest.host.as_str(), dest.port), (Some("spudq"), "203.0.113.1", Some(2222)));
    let v6 = parse_ssh_destination("[2001:db8::7]").unwrap();
    assert_eq!(v6.host, "2001:db8::7");
    for bad in ["-oProxyCommand=x@h", "user:pw@h", "h:0", "", "h/x", "h;id"] {
        assert!(parse_ssh_destination(bad).is_err(), "{bad}");
    }
    let key = Path::new("/var/lib/spudguard/keys/abc.key");
    let kh = Path::new("/var/lib/spudguard/keys/known_hosts");
    let argv = ssh_argv(&dest, key, kh, &["nft", "quarantine"]).unwrap();
    let joined = argv.join(" ");
    for want in ["-F /dev/null", "BatchMode=yes", "StrictHostKeyChecking=yes", "IdentitiesOnly=yes", "ClearAllForwardings=yes", "-p 2222", "-l spudq"] {
        assert!(joined.contains(want), "{want}: {joined}");
    }
    assert!(joined.ends_with("-- 203.0.113.1 spudguard-network-host nft quarantine"), "{joined}");
    assert!(ssh_argv(&dest, key, kh, &["-oProxyCommand=x"]).is_err());
    assert!(ssh_argv(&dest, key, kh, &["a b"]).is_err());
    assert!(ssh_argv(&dest, Path::new("relative.key"), kh, &["x"]).is_err());

    let site = site();
    let key = site.keys.join("line3.key");
    let kh = site.keys.join("known_hosts");
    write_private(&key, b"synthetic-key\n");
    write_private(&kh, b"203.0.113.1 ssh-ed25519 AAAAsynthetic\n");
    let exec = SshForcedCommandToolExecutor::new("ssh://spudq@203.0.113.1", key, kh).unwrap();
    let call = QuarantineToolCall::new(RepairToolVerb::QuarantineFileWithBackup, Some("/opt/evil/dropper.sh"), "Move the dropper.");
    assert_eq!(exec.argv_for(&call).unwrap_err(), "executor_not_bound");
    exec.bind_lease("ql-test-1").unwrap();
    let argv = exec.argv_for(&call).unwrap();
    let n = argv.len();
    assert_eq!(&argv[n - 6..], ["203.0.113.1", "spudguard-network-host", "line3", "ql-test-1", "quarantine_file_with_backup", "/opt/evil/dropper.sh"]);
    let shell = QuarantineToolCall::new(RepairToolVerb::QuarantineFileWithBackup, Some("/opt/x;reboot"), "Try shell text.");
    assert!(exec.argv_for(&shell).is_err());
    let r = exec.execute(&shell);
    assert!(!r.ok);
}

// ---------------------------------------------------------------------------------------------
// Confirmation, pending releases, one lease per host, restarts.
// ---------------------------------------------------------------------------------------------

#[test]
fn only_an_affirmative_answer_for_this_lease_confirms() {
    use spud_execd::quarantine_host::DriverAction::{Quarantine, Release, Status};
    let yes = |text: &str, action| drivers::confirm_answer(serde_json::from_str::<serde_json::Value>(text).ok().as_ref(), action, "ql-1");
    // This lease, and the state asked for: `status`, or `applied` with the same action.
    for text in [
        r#"{"lease_id":"ql-1","status":"quarantined"}"#,
        r#"{"ok":true,"lease_id":"ql-1","status":"quarantined","action":"quarantine"}"#,
        r#"{"lease_id":"ql-1","applied":true,"action":"quarantine"}"#,
        r#"{"ok":true,"lease_id":"ql-1","applied":true,"action":"quarantine","quarantined":true}"#,
    ] {
        assert!(yes(text, Quarantine), "{text}");
    }
    // A bare `ok`, no lease, another lease, no explicit state, or a contradicting member.
    for text in ["", "ok", "null", "[]", "{}", r#"{"ok":true}"#, r#"{"ok":false}"#, r#"{"applied":true}"#, r#"{"status":"quarantined"}"#,
        r#"{"quarantined":true}"#, r#"{"quarantined":true,"lease_id":"ql-1"}"#, r#"{"ok":true,"lease_id":"ql-1"}"#,
        r#"{"ok":true,"lease_id":"ql-2","status":"quarantined"}"#, r#"{"lease_id":"ql-1","status":"queued"}"#,
        r#"{"lease_id":"ql-1","applied":true}"#, r#"{"lease_id":"ql-1","applied":true,"action":"release"}"#,
        r#"{"lease_id":"ql-1","status":"quarantined","action":"release"}"#, r#"{"lease_id":"ql-1","status":"quarantined","quarantined":false}"#,
        r#"{"lease_id":"ql-1","status":"quarantined","applied":false}"#, r#"{"ok":false,"lease_id":"ql-1","status":"quarantined"}"#,
        r#"{"lease_id":"ql-1","status":"released"}"#, r#"{"lease_id":1,"status":"quarantined"}"#, r#"{"ok":"true","lease_id":"ql-1"}"#] {
        assert!(!yes(text, Quarantine), "{text}");
    }
    for text in [r#"{"lease_id":"ql-1","status":"released"}"#, r#"{"ok":true,"lease_id":"ql-1","applied":true,"action":"release"}"#] {
        assert!(yes(text, Release), "{text}");
    }
    for text in ["", "{}", r#"{"ok":true}"#, r#"{"released":true}"#, r#"{"ok":true,"lease_id":"ql-1"}"#, r#"{"ok":true,"lease_id":"ql-1","released":true}"#,
        r#"{"status":"released"}"#, r#"{"lease_id":"ql-1","status":"released","quarantined":true}"#, r#"{"lease_id":"ql-1","released":false,"status":"released"}"#,
        r#"{"lease_id":"ql-1","status":"quarantined"}"#, r#"{"lease_id":"x","status":"released"}"#, r#"{"lease_id":"ql-1","applied":true,"action":"quarantine"}"#] {
        assert!(!yes(text, Release), "{text}");
    }
    assert!(!drivers::confirm_answer(None, Status, "ql-1"));
    assert!(!drivers::confirm_answer(Some(&serde_json::json!({"lease_id": "", "status": "quarantined"})), Quarantine, ""));

    // OpenWrt: the ubus result must name this target's address and the state asked for.
    let target = pve_target("ql-1");
    let ubus = |text: &str, action| drivers::confirm_ubus_result(&json(text), action, &target);
    for text in [r#"{"ip":"192.0.2.50","status":"quarantined"}"#, r#"{"ip":"192.0.2.50","applied":true,"action":"quarantine"}"#,
        r#"{"ip":"192.0.2.50","status":"quarantined","lease_id":"ql-1"}"#] {
        assert!(ubus(text, Quarantine), "{text}");
    }
    for text in ["{}", "null", r#"{"ok":true}"#, r#"{"status":"quarantined"}"#, r#"{"ip":"192.0.2.51","status":"quarantined"}"#,
        r#"{"ip":"192.0.2.50"}"#, r#"{"ip":"192.0.2.50","applied":true}"#, r#"{"ip":"192.0.2.50","quarantined":true}"#,
        r#"{"ip":"192.0.2.50","status":"quarantined","lease_id":"ql-2"}"#, r#"{"ip":"192.0.2.50","status":"released"}"#] {
        assert!(!ubus(text, Quarantine), "{text}");
    }
    assert!(ubus(r#"{"ip":"192.0.2.50","status":"released"}"#, Release));
    for text in [r#"{"ok":true}"#, r#"{"ip":"192.0.2.50"}"#, r#"{"ip":"192.0.2.50","quarantined":false}"#, r#"{"ip":"198.51.100.9","status":"released"}"#] {
        assert!(!ubus(text, Release), "{text}");
    }
    let listing = b"table inet spud_quarantine {\n set quarantined_v4 {\n elements = { 192.0.2.50 timeout 30m, 192.0.2.5 }\n }\n}\n";
    assert!(drivers::lists_address(listing, TARGET_IP.parse().unwrap()));
    assert!(drivers::lists_address(listing, "192.0.2.5".parse().unwrap()));
    assert!(!drivers::lists_address(listing, "192.0.2.51".parse().unwrap()), "no prefix match");
    assert!(!drivers::lists_address(b"", TARGET_IP.parse().unwrap()));
}

#[tokio::test]
async fn a_release_that_is_not_confirmed_stays_pending_and_blocks_the_resume() {
    let site = site();
    configure(&site, Some(SiteOperatingMode::Live), vec![webhook_host("http://127.0.0.1:9911/hook")], vec![allowed("web01", "hook", false)], 10);
    let (coordinator, backend) = counted(&site);
    let none = ProtectedInfrastructure::default();
    let out = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &none, None, None, T0).await.unwrap();
    let CoordinateResult::Executed { lease_id, .. } = out else { panic!("{out:?}") };
    backend.failing_release.store(true, Ordering::SeqCst);
    assert_eq!(coordinator.release_lease(&lease_id, "owner", "done", T0 + 10).await.unwrap_err(), "network_host_unreachable");
    let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
    assert_eq!((lease.state, lease.released_at, lease.last_error.as_deref()), (LeaseState::PendingRelease, None, Some("network_host_unreachable")));
    // Still the host's active lease; a pending release is retried before its end.
    assert_eq!(coordinator.store().active_lease_for_host("web01").unwrap().unwrap().lease_id, lease_id);
    let again = coordinator.evaluate_and_execute(&evidence("case-2", "web01", &["malware_exec"]), &none, None, None, T0 + 20).await.unwrap();
    assert!(matches!(&again, CoordinateResult::Refused { reason } if reason == "host_already_quarantined"), "{again:?}");
    assert!(coordinator.expire_due_leases(T0 + 30).await.is_empty());
    let report = coordinator.emergency_stop_and_release_all("owner", T0 + 40).await.unwrap();
    assert_eq!((report.released.len(), report.pending.len()), (0, 1));
    assert_eq!(coordinator.resume_from_emergency_stop("owner", T0 + 50).await.unwrap_err(), "emergency_release_incomplete");
    // The network host answers again: the retry releases it, and only then may the stop lift.
    backend.failing_release.store(false, Ordering::SeqCst);
    assert_eq!(coordinator.expire_due_leases(T0 + 60).await, vec![lease_id.clone()]);
    let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
    assert_eq!((lease.state, lease.released_at), (LeaseState::Expired, Some(T0 + 60)));
    coordinator.resume_from_emergency_stop("owner", T0 + 70).await.unwrap();
    let rows = coordinator.store().list_recent_audit(100).unwrap();
    assert!(rows.iter().any(|r| r.event_kind == "emergency_resume_refused"));
    assert!(coordinator.store().verify_audit_chain().is_ok());
}

#[tokio::test]
async fn an_unconfirmed_quarantine_from_any_backend_waits_for_reconciliation() {
    let site = site();
    configure(&site, Some(SiteOperatingMode::Live), vec![webhook_host("http://127.0.0.1:9911/hook")], vec![allowed("web01", "hook", true)], 10);
    let (coordinator, backend) = counted(&site);
    backend.unconfirmed_quarantine.store(true, Ordering::SeqCst);
    let advisor = ScriptedAdvisor::new(Vec::new());
    let executor = LocalConfinedExecutor::for_next_lease(site.root.join("drill"), site.state.join("vault")).unwrap();
    let out = coordinator
        .evaluate_and_execute(&evidence("case-1", "web01", &["persistence"]), &ProtectedInfrastructure::default(), Some(&advisor), Some(&executor), T0)
        .await
        .unwrap();
    let CoordinateResult::PendingReconciliation { lease_id, dispatch: Some(d), error } = out else { panic!("{out:?}") };
    assert!(!d.confirmed && error.starts_with("quarantine_unconfirmed"));
    assert!(advisor.packets.lock().unwrap().is_empty());
    let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
    assert_eq!(lease.provider_ref.as_deref(), Some(format!("ref-{lease_id}").as_str()), "kept for the release");
    // Its end releases it like any other.
    assert_eq!(coordinator.expire_due_leases(T0 + 1800).await, vec![lease_id]);
}

#[tokio::test]
async fn one_active_lease_per_host_and_dry_runs_are_kept_apart() {
    let site = site();
    configure(&site, Some(SiteOperatingMode::Learning), vec![webhook_host("http://127.0.0.1:9911/hook")], vec![allowed("web01", "hook", false)], 10);
    let (coordinator, _backend) = counted(&site);
    let none = ProtectedInfrastructure::default();
    let ev = evidence("case-1", "web01", &["malware_exec"]);
    let CoordinateResult::DryRun { lease_id: dry, .. } = coordinator.evaluate_and_execute(&ev, &none, None, None, T0).await.unwrap() else { panic!() };
    save_operating_mode(&site.state, SiteOperatingMode::Live).unwrap();
    // A dry run never blocks a live quarantine.
    assert!(coordinator.store().active_lease_for_host("web01").unwrap().is_none());
    let CoordinateResult::Executed { lease_id: live, .. } = coordinator.evaluate_and_execute(&ev, &none, None, None, T0 + 1).await.unwrap() else { panic!() };
    assert_eq!(coordinator.store().active_lease_for_host("web01").unwrap().unwrap().lease_id, live);
    assert_eq!(coordinator.store().latest_dry_run_for_host("web01").unwrap().unwrap().lease_id, dry);
    // A newer dry run does not hide the active lease.
    save_operating_mode(&site.state, SiteOperatingMode::Learning).unwrap();
    let CoordinateResult::DryRun { lease_id: dry2, .. } = coordinator.evaluate_and_execute(&ev, &none, None, None, T0 + 2).await.unwrap() else { panic!() };
    assert_eq!(coordinator.store().latest_lease_for_host("web01").unwrap().unwrap().lease_id, dry2);
    assert_eq!(coordinator.store().active_lease_for_host("web01").unwrap().unwrap().lease_id, live);
    // The ledger itself refuses a second active lease for the host.
    let mut second = coordinator.store().get_lease(&live).unwrap().unwrap();
    second.lease_id = "ql-second-0001".to_owned();
    second.state = LeaseState::PendingReconciliation;
    assert_eq!(coordinator.store().insert_lease(&second, "test", T0 + 3).unwrap_err(), "host_already_quarantined");
    {
        let path = spud_store::DbPath::new(site.state.join(store::QUARANTINE_DB_FILE)).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        let raw = db.execute(
            "INSERT INTO quarantine_leases SELECT 'ql-raw-0001', case_id, host_id, network_host_id, provider_kind, playbook_id, mode, \
             'pending_release', target_ip, target_mac, proxmox_vmid, provider_ref, created_at, expires_at, released_at, release_actor, \
             release_reason, reason_code, require_owner_release, last_error FROM quarantine_leases WHERE lease_id=?1",
            [&live],
        );
        assert!(raw.is_err(), "the partial unique index refuses it too");
    }
    // Once released, the host may be quarantined again.
    coordinator.release_lease(&live, "owner", "done", T0 + 4).await.unwrap();
    second.state = LeaseState::Quarantined;
    coordinator.store().insert_lease(&second, "test", T0 + 5).unwrap();
}

#[tokio::test]
async fn startup_reconciles_interrupted_leases_and_retries_pending_releases() {
    let site = site();
    configure(
        &site,
        Some(SiteOperatingMode::Live),
        vec![webhook_host("http://127.0.0.1:9911/hook")],
        vec![allowed("web01", "hook", false), allowed_at("web02", "hook", "192.0.2.52"), allowed_at("web03", "hook", "192.0.2.53"), allowed_at("web04", "hook", "192.0.2.54")],
        10,
    );
    let (coordinator, _) = counted(&site);
    let none = ProtectedInfrastructure::default();
    let mut ids = Vec::new();
    for (case, host) in [("case-1", "web01"), ("case-2", "web02"), ("case-3", "web03"), ("case-4", "web04")] {
        let CoordinateResult::Executed { lease_id, .. } = coordinator.evaluate_and_execute(&evidence(case, host, &["malware_exec"]), &none, None, None, T0).await.unwrap() else { panic!() };
        ids.push(lease_id);
    }
    // As a crash would leave them: mid-dispatch, mid-session, mid-dispatch, and a failed release.
    {
        let path = spud_store::DbPath::new(site.state.join(store::QUARANTINE_DB_FILE)).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        for (id, state) in [(&ids[0], "quarantined"), (&ids[1], "repairing"), (&ids[2], "quarantined"), (&ids[3], "pending_release")] {
            db.execute("UPDATE quarantine_leases SET state=?2 WHERE lease_id=?1", [id.as_str(), state]).unwrap();
        }
    }
    drop(coordinator);
    let (restarted, backend) = counted(&site);
    // The network host confirms the quarantines in force on this pass.
    let report = restarted.reconcile_on_startup(T0 + 100).await.unwrap();
    let state = |id: &str| restarted.store().get_lease(id).unwrap().unwrap();
    assert_eq!(state(&ids[0]).state, LeaseState::AwaitingRelease);
    assert_eq!(state(&ids[1]).state, LeaseState::AwaitingRelease);
    assert_eq!(state(&ids[1]).last_error.as_deref(), Some("line3_session_interrupted"));
    assert_eq!(state(&ids[3]).state, LeaseState::Expired, "the pending release was retried");
    assert_eq!(report.released, vec![ids[3].clone()]);
    assert!(report.pending.is_empty());
    assert_eq!(report.reconciled.len(), 3);
    assert_eq!(state(&ids[2]).state, LeaseState::AwaitingRelease);
    // A dispatch whose result is unknown is never taken as applied.
    {
        let path = spud_store::DbPath::new(site.state.join(store::QUARANTINE_DB_FILE)).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        db.execute("UPDATE quarantine_leases SET state='quarantined' WHERE lease_id=?1", [ids[2].as_str()]).unwrap();
    }
    backend.status_not_in_force.store(true, Ordering::SeqCst);
    let report = restarted.reconcile_on_startup(T0 + 200).await.unwrap();
    assert_eq!(report.reconciled, vec![(ids[2].clone(), "pending_reconciliation".to_owned())]);
    assert_eq!(state(&ids[2]).state, LeaseState::PendingReconciliation);
    assert!(state(&ids[2]).last_error.unwrap().starts_with("dispatch_interrupted_unconfirmed"));
    // At their end every one of them is released.
    let mut ended = restarted.expire_due_leases(T0 + 1800).await;
    ended.sort();
    let mut want = vec![ids[0].clone(), ids[1].clone(), ids[2].clone()];
    want.sort();
    assert_eq!(ended, want);
    assert!(restarted.store().list_active_leases().unwrap().is_empty());
}

#[test]
fn an_older_ledger_is_migrated_with_its_leases() {
    let site = site();
    {
        let path = spud_store::DbPath::new(site.state.join(store::QUARANTINE_DB_FILE)).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        db.execute_batch(
            "CREATE TABLE quarantine_leases (
                lease_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, host_id TEXT NOT NULL, network_host_id TEXT NOT NULL,
                provider_kind TEXT NOT NULL, playbook_id TEXT NOT NULL,
                mode TEXT NOT NULL CHECK (mode IN ('learning_dry_run','live')),
                state TEXT NOT NULL CHECK (state IN ('dry_run','quarantined','repairing','awaiting_release','released','expired','emergency_released','failed')),
                target_ip TEXT, target_mac TEXT, proxmox_vmid INTEGER, provider_ref TEXT, created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL, released_at INTEGER, release_actor TEXT, release_reason TEXT,
                reason_code TEXT NOT NULL, require_owner_release INTEGER NOT NULL, last_error TEXT);
             INSERT INTO quarantine_leases VALUES ('ql-old-0001','case-1','web01','hook','webhook','quarantine_and_line3_inspect',
                'live','awaiting_release','192.0.2.50',NULL,NULL,'ref-1',1800000000,1800001800,NULL,NULL,NULL,'quarantine_and_line3_inspect',0,NULL);",
        )
        .unwrap();
    }
    let store = QuarantineStore::open(&site.state).unwrap();
    let lease = store.get_lease("ql-old-0001").unwrap().unwrap();
    assert_eq!((lease.state, lease.provider_ref.as_deref()), (LeaseState::AwaitingRelease, Some("ref-1")));
    store.update_lease_state("ql-old-0001", LeaseState::PendingRelease, "test", &LeaseUpdate::default(), T0).unwrap();
    assert_eq!(store.active_lease_for_host("web01").unwrap().unwrap().state, LeaseState::PendingRelease);
    let rows = store.list_recent_audit(10).unwrap();
    assert!(rows.iter().any(|r| r.event_kind == "ledger_migrated"));
    assert!(store.verify_audit_chain().is_ok());
    drop(store);
    // Opening again changes nothing more.
    let store = QuarantineStore::open(&site.state).unwrap();
    assert_eq!(store.list_recent_audit(10).unwrap().iter().filter(|r| r.event_kind == "ledger_migrated").count(), 1);
}

/// Line 3 that thinks for a long time, then asks for a repair.
struct SlowAdvisor;

impl QuarantineStepAdvisor for SlowAdvisor {
    fn provider_label(&self) -> String {
        "slow line 3".to_owned()
    }
    fn next_step<'a>(&'a self, _packet: &'a QuarantineStepPacket, _now: i64) -> StepFuture<'a> {
        Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_secs(25)).await;
            Ok(tool(RepairToolVerb::QuarantineFileWithBackup, Some("/opt/evil/dropper.sh"), "Move the dropper away."))
        })
    }
}

#[tokio::test]
async fn the_emergency_stop_halts_a_running_session_at_once() {
    let site = site();
    configure(&site, Some(SiteOperatingMode::Live), vec![webhook_host("http://127.0.0.1:9911/hook")], vec![allowed("web01", "hook", true)], 10);
    let (coordinator, backend) = counted(&site);
    let drill = site.root.join("drill-root");
    fs::create_dir_all(drill.join("opt/evil")).unwrap();
    fs::write(drill.join("opt/evil/dropper.sh"), b"#!/bin/sh\n").unwrap();
    let executor = LocalConfinedExecutor::for_next_lease(drill.clone(), site.state.join("vault")).unwrap();
    let started = std::time::Instant::now();
    let ev = evidence("case-1", "web01", &["persistence"]);
    let none = ProtectedInfrastructure::default();
    let (out, report) = tokio::join!(
        coordinator.evaluate_and_execute(&ev, &none, Some(&SlowAdvisor), Some(&executor), T0),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            coordinator.emergency_stop_and_release_all("owner", T0 + 1).await
        }
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "did not wait for the step timeout");
    let CoordinateResult::Executed { lease_id, repair: Some(repair), .. } = out.unwrap() else { panic!() };
    assert_eq!(repair.stop_code, "emergency_stop_active");
    assert_eq!((repair.status, repair.recommend_release), (RepairOutcomeStatus::NeedsOwnerIntervention, false));
    assert!(repair.turns.is_empty(), "the late repair never ran");
    assert!(drill.join("opt/evil/dropper.sh").exists());
    let report = report.unwrap();
    assert_eq!(report.released, vec![lease_id.clone()]);
    assert_eq!(coordinator.store().get_lease(&lease_id).unwrap().unwrap().state, LeaseState::EmergencyReleased);
    assert!(load_action_allowlist(&site.state).unwrap().emergency_stop);
    assert_eq!(backend.calls().len(), 2);
}

// ---------------------------------------------------------------------------------------------
// TLS pinning against a real self-signed server.
// ---------------------------------------------------------------------------------------------

async fn tls_server() -> (String, String) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["controller.example.test".into()]).unwrap().self_signed(&key).unwrap();
    let pin = sha256_hex(cert.der()).as_str().to_owned();
    // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else { return };
                if read_request(&mut tls).await.is_some() {
                    let _ = tls.write_all(http_reply(200, r#"{"data":{}}"#).as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    (format!("https://{addr}"), pin)
}

#[tokio::test]
async fn a_pinned_self_signed_controller_is_reached_and_a_wrong_pin_is_not() {
    let (base, pin) = tls_server().await;
    let req = |pin: Option<String>| NetworkHttpRequest {
        method: "GET".to_owned(),
        base_url: base.clone(),
        path: "/api2/json/version".to_owned(),
        content_type: None,
        body: None,
        auth: NetworkHttpAuth::ProxmoxToken(zeroize::Zeroizing::new("spud@pve!q=synthetic".to_owned())),
        timeout_secs: 5,
        tls_pin_sha256: pin,
    };
    let ok = send_network_host_http(&req(Some(pin.clone()))).await.unwrap();
    assert_eq!(ok.status, 200);
    let mut wrong = pin.clone().into_bytes();
    wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
    let wrong = String::from_utf8(wrong).unwrap();
    assert!(send_network_host_http(&req(Some(wrong))).await.is_err());
    // Without a pin the self-signed certificate is not trusted.
    assert!(send_network_host_http(&req(None)).await.is_err());
}

// ---------------------------------------------------------------------------------------------
// Wave 36D (Astra 6.3 R2): strict confirmation, the Proxmox VE helper's snapshot, and one
// emergency stop per state directory.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_bare_ok_never_confirms_a_quarantine_or_a_release() {
    // The webhook confirms the quarantine for its lease, then answers a release with a bare `ok`
    // (and, the second time, with the state but no lease): the release is never believed.
    for release_answer in [r#"{"ok":true}"#, r#"{"ok":true,"status":"released"}"#] {
        let site = site();
        let digest = write_key(&site.keys, b"synthetic-hmac-secret");
        let reply = release_answer.to_owned();
        let responder: Responder = Arc::new(move |s: &Seen| {
            if json(&s.body)["action"] == "release" { (200, reply.clone()) } else { (200, affirm(&s.body, &serde_json::json!({}))) }
        });
        let (base, log) = mock_server(responder).await;
        let nh = network_host("hook", NetworkHostKind::Webhook, &base, NetworkHostAuth::HmacSha256, Some(digest));
        configure(&site, Some(SiteOperatingMode::Live), vec![nh], vec![allowed("web01", "hook", false)], 10);
        let coordinator = QuarantineCoordinator::open(&site.state, site.keys.clone(), settings()).unwrap();
        let out = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &ProtectedInfrastructure::default(), None, None, T0).await.unwrap();
        let CoordinateResult::Executed { lease_id, dispatch, .. } = out else { panic!("{out:?}") };
        assert!(dispatch.confirmed && dispatch.applied);
        let error = coordinator.release_lease(&lease_id, "owner", "done", T0 + 60).await.unwrap_err();
        assert!(error.starts_with("release_unconfirmed"), "{error}");
        let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
        assert_eq!((lease.state, lease.released_at), (LeaseState::PendingRelease, None), "{release_answer}");
        assert_eq!(log.lock().unwrap().len(), 2);
    }

    // OpenWrt: a ubus status 0 with an empty result, or one naming another address, confirms
    // nothing; the lease waits for reconciliation and Line 3 never starts.
    for result in ["{}", r#"{"ok":true}"#, r#"{"ip":"192.0.2.99","status":"quarantined"}"#] {
        let site = site();
        let digest = write_key(&site.keys, b"root:ubus-pass");
        let answer = format!(r#"{{"jsonrpc":"2.0","id":1,"result":[0,{result}]}}"#);
        let responder: Responder = Arc::new(move |s: &Seen| {
            if s.body.contains("\"login\"") {
                (200, r#"{"jsonrpc":"2.0","id":1,"result":[0,{"ubus_rpc_session":"0123456789abcdef0123456789abcdef"}]}"#.to_owned())
            } else {
                (200, answer.clone())
            }
        });
        let (base, _log) = mock_server(responder).await;
        let nh = network_host("edge", NetworkHostKind::Openwrt, &format!("{base}/ubus"), NetworkHostAuth::Basic, Some(digest));
        configure(&site, Some(SiteOperatingMode::Live), vec![nh], vec![allowed("web01", "edge", true)], 10);
        let coordinator = QuarantineCoordinator::open(&site.state, site.keys.clone(), settings()).unwrap();
        let advisor = ScriptedAdvisor::new(vec![tool(RepairToolVerb::InspectListeningPorts, None, "Look at the ports.")]);
        let executor = LocalConfinedExecutor::for_next_lease(site.root.join("drill"), site.state.join("vault")).unwrap();
        let out = coordinator
            .evaluate_and_execute(&evidence("case-1", "web01", &["persistence"]), &ProtectedInfrastructure::default(), Some(&advisor), Some(&executor), T0)
            .await
            .unwrap();
        let CoordinateResult::PendingReconciliation { lease_id, .. } = out else { panic!("{result}: {out:?}") };
        assert_eq!(coordinator.store().get_lease(&lease_id).unwrap().unwrap().state, LeaseState::PendingReconciliation);
        assert!(advisor.packets.lock().unwrap().is_empty(), "line 3 never started");
    }
}

/// A forced-command SSH helper for a Proxmox VE guest's firewall file, as a shell script: it
/// logs each action word, answers `snapshot` as `snapshot_answer` says (`LEASE` becomes the
/// request's lease id), and confirms a quarantine or release for the lease it was sent.
fn fake_pve_helper(site: &Site, snapshot_answer: &str) -> (PathBuf, PathBuf) {
    let log = site.root.join("pve-helper.log");
    let fake = site.root.join("fake-ssh");
    let script = format!(
        "#!/bin/sh\n\
         for w in \"$@\"; do action=\"$w\"; done\n\
         body=$(cat)\n\
         lease=$(printf '%s' \"$body\" | sed -n 's/.*\"lease_id\":\"\\([^\"]*\\)\".*/\\1/p')\n\
         ref=$(printf '%s' \"$body\" | sed -n 's/.*\"provider_ref\":\"\\([^\"]*\\)\".*/\\1/p')\n\
         echo \"$action $ref\" >> {log}\n\
         case \"$action\" in\n\
           snapshot) echo '{snapshot}' | sed \"s/LEASE/$lease/g\" ;;\n\
           quarantine) echo \"{{\\\"ok\\\":true,\\\"lease_id\\\":\\\"$lease\\\",\\\"status\\\":\\\"quarantined\\\"}}\" ;;\n\
           release) echo \"{{\\\"ok\\\":true,\\\"lease_id\\\":\\\"$lease\\\",\\\"status\\\":\\\"released\\\"}}\" ;;\n\
           *) echo '{{\"quarantined\":false}}' ;;\n\
         esac\n",
        log = log.display(),
        snapshot = snapshot_answer,
    );
    fs::write(&fake, script).unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    (fake, log)
}

#[tokio::test]
async fn proxmox_ssh_snapshots_the_firewall_file_before_any_change_and_releases_only_with_it() {
    let sha = "a".repeat(64);
    let good = format!(r#"{{"ok":true,"lease_id":"LEASE","vmid":120,"firewall_present":true,"firewall_sha256":"{sha}","backup_ref":"vm120-fw-LEASE"}}"#);
    let lab = site();
    let digest = write_key(&lab.keys, b"synthetic-ssh-key");
    write_private(&lab.keys.join("known_hosts"), b"203.0.113.7 ssh-ed25519 AAAAsynthetic\n");
    let (fake, log) = fake_pve_helper(&lab, &good);
    let nh = network_host("pve", NetworkHostKind::Proxmox, "ssh://spudq@203.0.113.7", NetworkHostAuth::SshForcedCommand, Some(digest));
    configure(&lab, Some(SiteOperatingMode::Live), vec![nh.clone()], vec![allowed("web01", "pve", false)], 10);
    let driver = UniversalNetworkHostDriver::new(lab.keys.clone()).with_ssh_program(fake);
    let coordinator = QuarantineCoordinator::with_backend(&lab.state, Arc::new(driver.clone()), settings()).unwrap();
    let out = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &ProtectedInfrastructure::default(), None, None, T0).await.unwrap();
    let CoordinateResult::Executed { lease_id, dispatch, .. } = out else { panic!("{out:?}") };
    assert!(dispatch.confirmed && dispatch.applied);
    // The snapshot came first and was journaled, non-null, before the change was asked for.
    let lines: Vec<String> = fs::read_to_string(&log).unwrap().lines().map(str::to_owned).collect();
    assert_eq!(lines, vec!["snapshot ".to_owned(), format!("quarantine fw:vm120-fw-{lease_id}")]);
    let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
    let journal = json(lease.provider_ref.as_deref().unwrap());
    assert_eq!((journal["mode"].as_str(), journal["lease_id"].as_str()), (Some("ssh_fw"), Some(lease_id.as_str())));
    assert_eq!(journal["backup_ref"].as_str(), Some(format!("vm120-fw-{lease_id}").as_str()));
    assert_eq!((journal["firewall_present"].as_bool(), journal["firewall_sha256"].as_str()), (Some(true), Some(sha.as_str())));
    let rows = coordinator.store().list_recent_audit(50).unwrap();
    assert!(rows.iter().any(|r| r.event_kind == "provider_state_journaled"), "journaled before the change");

    // A release without the journal's backup refuses and changes nothing; with it, it restores.
    let target = coordinator.target_from_lease(&lease).unwrap();
    let before = fs::read_to_string(&log).unwrap();
    assert_eq!(driver.release(&nh, &target, None, T0 + 10).await.unwrap_err(), "proxmox_original_state_missing");
    let nulled = serde_json::json!({"mode": "ssh_fw", "lease_id": lease_id, "vmid": 120, "firewall_present": true, "backup_ref": null}).to_string();
    assert_eq!(driver.release(&nh, &target, Some(&nulled), T0 + 10).await.unwrap_err(), "proxmox_original_state_missing");
    assert_eq!(driver.quarantine(&nh, &target, Some(&nulled), T0 + 10).await.unwrap_err(), "proxmox_original_state_missing");
    assert_eq!(fs::read_to_string(&log).unwrap(), before, "nothing reached the guest");
    coordinator.release_lease(&lease_id, "owner", "checked clean", T0 + 60).await.unwrap();
    assert!(fs::read_to_string(&log).unwrap().ends_with(&format!("release fw:vm120-fw-{lease_id}\n")));
    assert_eq!(coordinator.store().get_lease(&lease_id).unwrap().unwrap().state, LeaseState::Released);

    // A snapshot that is missing, empty, unparseable, for another lease or without a backup
    // fails the lease before the guest is touched: no quarantine is ever sent.
    for bad in [
        String::new(),
        "not json".to_owned(),
        r#"{"ok":true}"#.to_owned(),
        r#"{"ok":true,"lease_id":"LEASE","firewall_present":false}"#.to_owned(),
        r#"{"ok":true,"lease_id":"LEASE","firewall_present":false,"backup_ref":""}"#.to_owned(),
        r#"{"ok":true,"lease_id":"LEASE","firewall_present":false,"backup_ref":"../../etc/pve"}"#.to_owned(),
        r#"{"ok":true,"lease_id":"ql-other","firewall_present":false,"backup_ref":"b1"}"#.to_owned(),
        r#"{"ok":true,"lease_id":"LEASE","firewall_present":true,"backup_ref":"b1"}"#.to_owned(),
        r#"{"ok":true,"lease_id":"LEASE","vmid":121,"firewall_present":false,"backup_ref":"b1"}"#.to_owned(),
        // Missing vmid must be refused.
        r#"{"ok":true,"lease_id":"LEASE","firewall_present":false,"backup_ref":"b1"}"#.to_owned(),
        // Null/missing backup_ref must be refused even when provider_ref is set.
        r#"{"ok":true,"lease_id":"LEASE","vmid":120,"firewall_present":false,"backup_ref":null,"provider_ref":"b1"}"#.to_owned(),
    ] {
        let site = site();
        let digest = write_key(&site.keys, b"synthetic-ssh-key");
        write_private(&site.keys.join("known_hosts"), b"203.0.113.7 ssh-ed25519 AAAAsynthetic\n");
        let (fake, log) = fake_pve_helper(&site, &bad);
        let nh = network_host("pve", NetworkHostKind::Proxmox, "ssh://spudq@203.0.113.7", NetworkHostAuth::SshForcedCommand, Some(digest));
        configure(&site, Some(SiteOperatingMode::Live), vec![nh], vec![allowed("web01", "pve", false)], 10);
        let driver = UniversalNetworkHostDriver::new(site.keys.clone()).with_ssh_program(fake);
        let coordinator = QuarantineCoordinator::with_backend(&site.state, Arc::new(driver), settings()).unwrap();
        let out = coordinator.evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &ProtectedInfrastructure::default(), None, None, T0).await.unwrap();
        let CoordinateResult::Failed { lease_id, error } = out else { panic!("{bad}: {out:?}") };
        assert!(error.starts_with("pve_"), "{bad}: {error}");
        let lease = coordinator.store().get_lease(&lease_id).unwrap().unwrap();
        assert_eq!((lease.state, lease.provider_ref), (LeaseState::Failed, None), "{bad}");
        assert_eq!(fs::read_to_string(&log).unwrap(), "snapshot \n", "{bad}: only the snapshot was asked for");
    }
}

/// A backend whose read before the change sees the emergency stop latched meanwhile, through
/// another coordinator on the same state directory (the console's, while the upkeep worker acts).
struct StopDuringPrepare {
    state: PathBuf,
    inner: CountingBackend,
}

impl NetworkHostBackend for StopDuringPrepare {
    fn prepare_quarantine<'a>(&'a self, _host: &'a NetworkHostConfig, _target: &'a QuarantineTarget, _now: i64) -> BackendFuture<'a> {
        Box::pin(async move {
            let console = QuarantineCoordinator::with_backend(&self.state, Arc::new(CountingBackend::default()), settings()).unwrap();
            console.latch_emergency_stop();
            Ok(QuarantineDispatchOutcome { applied: false, confirmed: false, provider_ref: None, detail: "read".to_owned() })
        })
    }
    fn quarantine<'a>(&'a self, host: &'a NetworkHostConfig, target: &'a QuarantineTarget, prepared: Option<&'a str>, now: i64) -> BackendFuture<'a> {
        self.inner.quarantine(host, target, prepared, now)
    }
    fn release<'a>(&'a self, host: &'a NetworkHostConfig, target: &'a QuarantineTarget, provider_ref: Option<&'a str>, now: i64) -> BackendFuture<'a> {
        self.inner.release(host, target, provider_ref, now)
    }
    fn status<'a>(&'a self, host: &'a NetworkHostConfig, target: &'a QuarantineTarget, r: Option<&'a str>, now: i64) -> BackendFuture<'a> {
        self.inner.status(host, target, r, now)
    }
    fn test_connection<'a>(&'a self, host: &'a NetworkHostConfig, now: i64) -> BackendFuture<'a> {
        self.inner.test_connection(host, now)
    }
}

#[tokio::test]
async fn an_emergency_stop_latched_on_one_handle_blocks_dispatch_on_every_other() {
    let site = site();
    configure(&site, Some(SiteOperatingMode::Live), vec![webhook_host("http://127.0.0.1:9911/hook")], vec![allowed("web01", "hook", false)], 10);
    let none = ProtectedInfrastructure::default();

    // Two handles on one state directory (the console's and an upkeep pass's): the stop latched
    // on one, before anything is saved, holds the other at once.
    let (console, _) = counted(&site);
    let (upkeep, backend) = counted(&site);
    console.latch_emergency_stop();
    assert!(upkeep.emergency_latched());
    assert!(!load_action_allowlist(&site.state).unwrap().emergency_stop, "not saved yet: the latch alone holds");
    let out = upkeep.evaluate_and_execute(&evidence("case-1", "web01", &["malware_exec"]), &none, None, None, T0).await.unwrap();
    assert!(matches!(&out, CoordinateResult::Suppressed { reason } if reason == "emergency_stop_active"), "{out:?}");
    assert!(backend.calls().is_empty(), "nothing was dispatched");
    assert!(upkeep.load_state_summary().unwrap().emergency_stop);
    // Lifted (with nothing active) on the upkeep's handle: the console's sees it too.
    upkeep.resume_from_emergency_stop("owner", T0 + 1).await.unwrap();
    assert!(!console.emergency_latched());
    // Another state directory is another stop.
    let elsewhere = site.root.join("other-state");
    private_dir(&elsewhere);
    let other = QuarantineCoordinator::with_backend(&elsewhere, Arc::new(CountingBackend::default()), settings()).unwrap();
    other.latch_emergency_stop();
    assert!(!console.emergency_latched());

    // Latched while the original state is read, after every earlier check: the last check
    // before the network host is asked stops it, and the lease ends with nothing changed.
    let racing = StopDuringPrepare { state: site.state.clone(), inner: CountingBackend::default() };
    let racing = Arc::new(racing);
    let worker = QuarantineCoordinator::with_backend(&site.state, racing.clone(), settings()).unwrap();
    let out = worker.evaluate_and_execute(&evidence("case-2", "web01", &["malware_exec"]), &none, None, None, T0 + 10).await.unwrap();
    assert!(matches!(&out, CoordinateResult::Refused { reason } if reason == "emergency_stop_active"), "{out:?}");
    assert!(racing.inner.calls().is_empty(), "the quarantine was never dispatched");
    assert!(worker.store().active_lease_for_host("web01").unwrap().is_none());
    let rows = worker.store().list_recent_audit(50).unwrap();
    assert!(rows.iter().any(|r| r.event_kind == "dispatch_aborted_emergency_stop"));
    // The saved stop alone (no latch, as after a restart) stops it the same way.
    console.resume_from_emergency_stop("owner", T0 + 20).await.unwrap();
    let mut allowlist = load_action_allowlist(&site.state).unwrap();
    allowlist.emergency_stop = true;
    save_action_allowlist(&site.state, &allowlist).unwrap();
    let out = upkeep.evaluate_and_execute(&evidence("case-3", "web01", &["malware_exec"]), &none, None, None, T0 + 30).await.unwrap();
    assert!(matches!(&out, CoordinateResult::Suppressed { reason } if reason == "emergency_stop_active"), "{out:?}");
    assert!(backend.calls().is_empty());
}

#[tokio::test]
async fn proxmox_ssh_release_refuses_empty_legacy_fw_ref() {
    let site = site();
    let digest = write_key(&site.keys, b"synthetic-ssh-key");
    write_private(&site.keys.join("known_hosts"), b"203.0.113.7 ssh-ed25519 AAAAsynthetic\n");
    let (fake, _log) = fake_pve_helper(&site, r#"{"ok":true,"lease_id":"LEASE","status":"released"}"#);
    let nh = network_host("pve", NetworkHostKind::Proxmox, "ssh://spudq@203.0.113.7", NetworkHostAuth::SshForcedCommand, Some(digest));
    let driver = UniversalNetworkHostDriver::new(site.keys.clone()).with_ssh_program(fake);
    let target = spud_execd::quarantine_host::QuarantineTarget {
        lease_id: "lease-empty-fw".to_owned(),
        host_id: "web01".to_owned(),
        target_ip: Some("192.0.2.20".parse().unwrap()),
        target_mac: None,
        proxmox_vmid: Some(120),
        proxmox_node: Some("pve1".to_owned()),
        lease_secs: 600,
        manager_ip: "192.0.2.1".parse().unwrap(),
        manager_allowed_ports: vec![9443],
        protected_ips: vec![],
        protected_vmids: vec![],
        reason_code: "malware_exec".to_owned(),
    };
    let err = driver.release(&nh, &target, Some("fw:"), T0).await.unwrap_err();
    assert_eq!(err, "proxmox_original_state_missing");
    let err2 = driver.release(&nh, &target, Some("fw:../escape"), T0).await.unwrap_err();
    assert_eq!(err2, "proxmox_original_state_missing");
}

#[test]
fn driver_safety_guards_enforce_openwrt_ssh_capabilities_alias_exclusions_unifi_ip_and_escape_hatch() {
    let owrt_ssh = network_host("owrt", NetworkHostKind::Openwrt, "ssh://root@192.0.2.1", NetworkHostAuth::SshForcedCommand, Some("a".repeat(64)));
    assert_eq!(
        provider_safety_capabilities(&owrt_ssh),
        ProviderSafetyCapabilities { native_expiry: true, verified_manager_escape_hatch: true }
    );
    let owrt_http = network_host("owrt", NetworkHostKind::Openwrt, "https://192.0.2.1/ubus", NetworkHostAuth::Basic, Some("a".repeat(64)));
    assert_eq!(
        provider_safety_capabilities(&owrt_http),
        ProviderSafetyCapabilities { native_expiry: false, verified_manager_escape_hatch: false }
    );

    let target = spud_execd::quarantine_host::QuarantineTarget {
        lease_id: "lease-guard-1".to_owned(),
        host_id: "web01".to_owned(),
        target_ip: Some("198.51.100.20".parse().unwrap()),
        target_mac: Some("02:00:5e:00:53:01".to_owned()),
        proxmox_vmid: None,
        proxmox_node: None,
        lease_secs: 900,
        manager_ip: "192.0.2.1".parse().unwrap(),
        manager_allowed_ports: vec![9443],
        protected_ips: vec!["192.0.2.53".parse().unwrap()],
        protected_vmids: vec![],
        reason_code: "malware_exec".to_owned(),
    };

    // Exact canonical token match: 192.0.2.1 does not falsely match 192.0.2.10.
    assert!(!drivers::lists_address(br#"{"address":["192.0.2.10"]}"#, "192.0.2.1".parse().unwrap()));
    assert!(drivers::lists_address(br#"{"address":["192.0.2.1"]}"#, "192.0.2.1".parse().unwrap()));

    // Firewall alias exclusion guard rejects manager or protected IPs.
    assert!(drivers::check_alias_excludes_protected(r#"{"address":["198.51.100.9"]}"#, &target).is_ok());
    assert_eq!(
        drivers::check_alias_excludes_protected(r#"{"address":["192.0.2.1"]}"#, &target).unwrap_err(),
        "alias_contains_manager_ip"
    );
    assert_eq!(
        drivers::check_alias_excludes_protected(r#"{"address":["192.0.2.53"]}"#, &target).unwrap_err(),
        "alias_contains_protected_ip"
    );

    // UniFi station guard rejects a MAC currently holding the manager or a protected IP.
    assert!(drivers::check_unifi_station_not_protected(&serde_json::json!({"data":[{"ip":"198.51.100.20"}]}), &target).is_ok());
    assert_eq!(
        drivers::check_unifi_station_not_protected(&serde_json::json!({"data":[{"ip":"192.0.2.1"}]}), &target).unwrap_err(),
        "unifi_target_mac_holds_protected_ip"
    );
    assert_eq!(
        drivers::check_unifi_station_not_protected(&serde_json::json!({"data":[{"last_ip":"192.0.2.53"}]}), &target).unwrap_err(),
        "unifi_target_mac_holds_protected_ip"
    );

    // Explicit escape-hatch refusal fails closed.
    assert!(drivers::check_reply_escape_hatch(Some(&serde_json::json!({"escape_hatch_verified": true})), true).is_ok());
    assert_eq!(
        drivers::check_reply_escape_hatch(Some(&serde_json::json!({"escape_hatch_applied": false})), true).unwrap_err(),
        "escape_hatch_not_applied"
    );
}
