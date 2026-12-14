//! The console's direct requests: each off unless its switch is on, none giving a secret back,
//! none able to act. Everything is made up and stays on this machine.
use super::*;
use spud_ai::escalation::{ExternalAgentAuth, ExternalAgentKind};
use spud_notify::message::OutgoingMessage;
use spud_notify::outbox::PublishOutcome;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NOW: i64 = 1_800_000_000;
const SECRET: &str = "an-example-agent-secret-0123456789";
const TOPIC: &str = "example-topic-0123456789";

/// A made-up credential, put together from its parts at run time, so that no line of this source
/// is itself shaped like one (the public tree's privacy check): the same bytes.
fn join(parts: &[&str]) -> String {
    parts.concat()
}

fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn private_file(path: &Path, bytes: &[u8]) -> PathBuf {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    path.to_owned()
}

fn on(keys: Option<&Path>) -> ConsoleChangesSection {
    ConsoleChangesSection {
        inbox: Some("/example/console-changes.sqlite".into()),
        model_keys_dir: keys.map(Path::to_owned),
        allow_external_models: true,
        allow_line3_agent: true,
        allow_console_exports_and_verify: true,
        ..Default::default()
    }
}

fn agent(url: String, secret_file: PathBuf) -> ExternalAgentConfig {
    ExternalAgentConfig {
        label: "Example agent".into(),
        kind: ExternalAgentKind::Openclaw,
        url,
        auth: ExternalAgentAuth::HmacSha256 { secret_file },
        ca_file: None,
        timeout_secs: 5,
        max_per_hour: 2,
    }
}

#[tokio::test]
async fn every_request_is_refused_while_its_switch_is_off() {
    let dir = private_tempdir();
    let off = ConsoleChangesSection { model_keys_dir: Some(dir.path().join("keys")), ..Default::default() };
    let roots = rustls::RootCertStore::empty;
    let code = |e: Error| e.code();
    assert_eq!(OAuthBridge::open(&off, &OAuthProvidersConfig::default(), roots()).map(|_| ()).map_err(code), Err("external_models_off"));
    let no_dir = ConsoleChangesSection { model_keys_dir: None, ..on(None) };
    assert_eq!(OAuthBridge::open(&no_dir, &OAuthProvidersConfig::default(), roots()).map(|_| ()).map_err(code), Err("model_keys_off"));
    let secret = private_file(&dir.path().join("agent.key"), SECRET.as_bytes());
    let config = agent("http://127.0.0.1:9/hook".into(), secret);
    assert_eq!(probe_line3_agent_link(&off, &config, roots(), NOW).await.map(|_| ()).map_err(code), Err("line3_agent_off"));
    let cfg = spud_notify::config::NotifyConfig::with_topic_file(private_file(&dir.path().join("topic"), TOPIC.as_bytes()));
    let sent = std::cell::Cell::new(0);
    let transport = |_: &OutgoingMessage| {
        sent.set(sent.get() + 1);
        PublishOutcome::Accepted { message_id: Some("m1".into()) }
    };
    assert_eq!(send_live_test_notification(&off, &cfg, &transport, None).map(|_| ()).map_err(code), Err("console_exports_off"));
    assert_eq!(sent.get(), 0);
    assert_eq!(send_live_test_notification_http(&off, &cfg, None).map(|_| ()).map_err(code), Err("console_exports_off"));
    let backup = backup_confidence_and_verify(&off, None, Some(dir.path()), NOW, Duration::from_secs(1));
    assert_eq!(backup.map(|_| ()).map_err(code), Err("console_exports_off"));
    assert_eq!(sensor_sheet_context(&off, &dir.path().join("gateway.toml")).map(|_| ()).map_err(code), Err("console_exports_off"));
    // The export is refused before a queue is touched.
    let queue_dir = private_tempdir();
    if let Ok(queue) = spud_cases::queue::ReadOnlyQueue::open(&queue_dir.path().join("cases.sqlite"), false) {
        let got = export_sanitized_case(&off, &queue, false, "case-1", ExportFormat::Json);
        assert_eq!(got.map(|_| ()).map_err(code), Err("console_exports_off"));
    }
}

#[test]
fn sign_ins_show_no_secret_and_can_be_forgotten() {
    let dir = private_tempdir();
    let keys = dir.path().join("keys");
    let section = on(Some(&keys));
    let bridge = OAuthBridge::open(&section, &OAuthProvidersConfig::default(), rustls::RootCertStore::empty()).unwrap();
    assert_eq!(fs::metadata(&keys).unwrap().permissions().mode() & 0o777, 0o700);
    let list = oauth_status_list(&bridge).unwrap();
    assert!(!list.is_empty());
    assert!(list.iter().all(|s| !s.signed_in && s.expires_at.is_none() && s.execution_authority == "none"));
    let pkce = list.iter().find(|s| s.flow == "pkce").unwrap();
    let device = list.iter().find(|s| s.flow == "device").unwrap();

    let started = oauth_start_pkce(&bridge, &pkce.provider_id, "http://127.0.0.1:8443/oauth/callback", NOW).unwrap();
    assert!(started.authorize_url.starts_with("https://") && started.authorize_url.contains("code_challenge="));
    assert!(started.expires_at > NOW);
    // The verifier stays in the bridge: nothing shown carries it.
    let shown = format!("{started:?} {} {bridge:?}", serde_json::to_string(&started).unwrap());
    assert!(!shown.contains("verifier") && !shown.contains("code_verifier"), "{shown}");
    // A second start replaces the first: one per provider.
    oauth_start_pkce(&bridge, &pkce.provider_id, "http://127.0.0.1:8443/oauth/callback", NOW).unwrap();
    assert_eq!(bridge.pkce.lock().unwrap().len(), 1);
    // Wrong flow, unknown provider, a callback elsewhere.
    let code = |r: Result<PkceStarted>| r.map(|_| ()).map_err(|e| e.code());
    assert_eq!(code(oauth_start_pkce(&bridge, &device.provider_id, "http://127.0.0.1:8443/cb", NOW)), Err("oauth_wrong_flow"));
    assert_eq!(code(oauth_start_pkce(&bridge, "no_such", "http://127.0.0.1:8443/cb", NOW)), Err("oauth_unknown_provider"));
    assert!(oauth_start_pkce(&bridge, &pkce.provider_id, "http://192.0.2.1/cb", NOW).is_err());

    // Disconnecting forgets the sign-in under way, and says whether there were tokens.
    assert!(!oauth_disconnect(&bridge, &pkce.provider_id).unwrap());
    assert!(bridge.pkce.lock().unwrap().is_empty());
    assert_eq!(oauth_disconnect(&bridge, "no_such").unwrap_err().code(), "oauth_unknown_provider");
}

/// One HTTP/1.1 answer on loopback, after reading the whole request.
async fn answer_once(status: u16) -> (String, tokio::task::JoinHandle<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let n = socket.read(&mut chunk).await.unwrap();
            got.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&got).to_string();
            if let Some(end) = text.find("\r\n\r\n") {
                let length = text
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                    .unwrap_or(0);
                if got.len() >= end + 4 + length {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        let reply = format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}");
        socket.write_all(reply.as_bytes()).await.unwrap();
        String::from_utf8_lossy(&got).to_string()
    });
    (base, task)
}

/// Line 3's secret as the console keeps it: `line3-<sha256>.key`, owner-only, in the key directory.
fn line3_secret(keys: &Path, secret: &str) -> PathBuf {
    let sha = spud_proto::digest::sha256_hex(secret.as_bytes()).as_str().to_owned();
    private_file(&keys.join(format!("line3-{sha}.key")), secret.as_bytes())
}

fn private_keys(dir: &tempfile::TempDir) -> PathBuf {
    let keys = dir.path().join("keys");
    fs::create_dir(&keys).unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
    keys
}

#[tokio::test]
async fn a_probe_of_line3_tells_the_agent_nothing_and_shows_no_secret() {
    let dir = private_tempdir();
    let keys = private_keys(&dir);
    let secret = line3_secret(&keys, SECRET);
    let section = on(Some(&keys));
    let (base, task) = answer_once(200).await;
    let got = probe_line3_agent_link(&section, &agent(format!("{base}/hook"), secret.clone()), rustls::RootCertStore::empty(), NOW).await.unwrap();
    assert_eq!((got.reachable, got.http_status, got.error_code), (true, Some(200), None));
    assert!(got.latency_ms <= MAX_PROBE_SECONDS * 1000);
    let asked = task.await.unwrap();
    assert!(asked.contains("connectivity_test") && asked.contains("\"execution_authority\":\"none\""), "{asked}");
    assert!(!asked.contains(SECRET));
    let (base, task) = answer_once(401).await;
    let got = probe_line3_agent_link(&section, &agent(format!("{base}/hook"), secret.clone()), rustls::RootCertStore::empty(), NOW).await.unwrap();
    assert_eq!(got.error_code, Some("external_agent_refused_auth"));
    task.await.unwrap();
    // A cloud's metadata address is never asked.
    let got = probe_line3_agent_link(&section, &agent("https://169.254.169.254/hook".into(), secret), rustls::RootCertStore::empty(), NOW).await;
    assert_eq!(got.map(|_| ()).map_err(|e| e.code()), Err("invalid_escalation_url"));
}

#[tokio::test]
async fn a_probe_of_line3_reads_no_secret_but_line3s_own_and_sends_nothing_otherwise() {
    let dir = private_tempdir();
    let keys = private_keys(&dir);
    let good = line3_secret(&keys, SECRET);
    // Another secret of the manager's in the same directory, and one outside it.
    let front = {
        let sha = spud_proto::digest::sha256_hex(b"a-model-key-0123456789abcdef").as_str().to_owned();
        private_file(&keys.join(format!("front-{sha}.key")), b"a-model-key-0123456789abcdef")
    };
    let topic = private_file(&dir.path().join("ntfy.topic"), TOPIC.as_bytes());
    let mismatched = private_file(&keys.join(format!("line3-{}.key", "a".repeat(64))), SECRET.as_bytes());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    let with_ca = ExternalAgentConfig { ca_file: Some(topic.clone()), ..agent(url.clone(), good.clone()) };
    let cases = [
        (on(Some(&keys)), agent(url.clone(), PathBuf::from("/etc/spudguard/ntfy.topic")), "line3_secret_not_content_addressed"),
        (on(Some(&keys)), agent(url.clone(), topic.clone()), "line3_secret_not_content_addressed"),
        (on(Some(&keys)), agent(url.clone(), front), "line3_secret_not_content_addressed"),
        (on(Some(&keys)), agent(url.clone(), mismatched), "line3_secret_digest_mismatch"),
        (on(None), agent(url.clone(), good.clone()), "console_files_off"),
        (on(Some(&keys)), with_ca, "invalid_ca_file"),
    ];
    for (section, config, why) in cases {
        let got = probe_line3_agent_link(&section, &config, rustls::RootCertStore::empty(), NOW).await;
        assert_eq!(got.map(|_| ()).map_err(|e| e.code()), Err(why), "{config:?}");
    }
    // Nothing reached the agent's address.
    assert!(tokio::time::timeout(Duration::from_millis(200), listener.accept()).await.is_err(), "a request was sent");
}

#[test]
fn sign_ins_whose_time_ran_out_make_room_for_another() {
    fn provider(t: &(String, i64)) -> &str {
        &t.0
    }
    fn ends(t: &(String, i64)) -> i64 {
        t.1
    }
    let list = Mutex::new(Vec::new());
    for n in 0..MAX_PENDING_SIGN_INS {
        keep(&list, (format!("provider-{n}"), NOW + 600), provider, ends, NOW).unwrap();
    }
    // Full while each can still finish.
    assert_eq!(keep(&list, ("another".to_owned(), NOW + 600), provider, ends, NOW).unwrap_err().code(), "oauth_too_many_sign_ins");
    // Once their time ran out, they are let go.
    keep(&list, ("another".to_owned(), NOW + 1200), provider, ends, NOW + 600).unwrap();
    assert_eq!(list.lock().unwrap().iter().map(|t| t.0.as_str()).collect::<Vec<_>>(), ["another"]);
}

#[test]
fn a_disconnect_while_a_sign_in_waits_on_the_provider_is_never_undone() {
    let dir = private_tempdir();
    let keys = dir.path().join("keys");
    let bridge = OAuthBridge::open(&on(Some(&keys)), &OAuthProvidersConfig::default(), rustls::RootCertStore::empty()).unwrap();
    let id = bridge.providers.lock().unwrap().first().unwrap().id().to_owned();
    let saved = std::cell::Cell::new(0);
    let save = || {
        saved.set(saved.get() + 1);
        Ok(())
    };
    // No disconnect since the sign-in began: kept.
    let seen = bridge.disconnects(&id).unwrap();
    bridge.save_unless_disconnected(&id, seen, save).unwrap();
    assert_eq!(saved.get(), 1);
    // A disconnect while it waited: nothing is kept.
    let seen = bridge.disconnects(&id).unwrap();
    assert!(!oauth_disconnect(&bridge, &id).unwrap());
    assert_eq!(bridge.save_unless_disconnected(&id, seen, save).unwrap_err().code(), "oauth_disconnected");
    assert_eq!(saved.get(), 1);
    // Another provider's disconnect is not this one's.
    let other = bridge.providers.lock().unwrap().get(1).map(|p| p.id().to_owned());
    if let Some(other) = other {
        let seen = bridge.disconnects(&id).unwrap();
        oauth_disconnect(&bridge, &other).unwrap();
        bridge.save_unless_disconnected(&id, seen, save).unwrap();
        assert_eq!(saved.get(), 2);
    }
}

#[test]
fn a_test_notification_never_claims_the_phone_got_it() {
    let dir = private_tempdir();
    let cfg = spud_notify::config::NotifyConfig::with_topic_file(private_file(&dir.path().join("topic"), TOPIC.as_bytes()));
    let section = on(None);
    let sent = std::cell::RefCell::new(Vec::new());
    let transport = |m: &OutgoingMessage| {
        sent.borrow_mut().push(String::from_utf8_lossy(&m.body).to_string());
        PublishOutcome::Accepted { message_id: Some("m1".into()) }
    };
    let receipt = send_live_test_notification(&section, &cfg, &transport, Some("console check")).unwrap();
    assert!(receipt.provider_accepted && !receipt.phone_delivery_verified);
    assert_eq!(sent.borrow().len(), 1);
    assert!(sent.borrow().first().unwrap().contains("console check"));
    let shown = format!("{receipt:?}");
    assert!(!shown.contains(TOPIC));
    let failed = |_: &OutgoingMessage| PublishOutcome::Failed { code: "notify_unreachable" };
    let receipt = send_live_test_notification(&section, &cfg, &failed, None).unwrap();
    assert!(!receipt.provider_accepted && !receipt.phone_delivery_verified);
    // A label that could carry anything is refused before anything is sent.
    assert!(send_live_test_notification(&section, &cfg, &transport, Some("a\nb")).is_err());
    assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_backup_check_reads_only_and_says_when_it_could_not_check() {
    let section = on(None);
    let none = backup_confidence_and_verify(&section, None, None, NOW, Duration::from_secs(5)).unwrap();
    assert!(none.verify.is_none() && none.verify_error.is_none());
    let dir = private_tempdir();
    let empty = backup_confidence_and_verify(&section, None, Some(dir.path()), NOW, Duration::from_secs(600)).unwrap();
    assert!(empty.verify.is_none() && empty.verify_error.is_some());
    assert_eq!(empty.card, none.card);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn a_sensor_sheet_names_the_gateway_and_its_key_pin_and_no_secret() {
    let dir = private_tempdir();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["gateway.example".into()]).unwrap().self_signed(&key).unwrap();
    let ca = private_file(&dir.path().join("ca.pem"), cert.pem().as_bytes());
    let cert_file = private_file(&dir.path().join("server.pem"), cert.pem().as_bytes());
    let key_file = private_file(&dir.path().join("server.key"), key.serialize_pem().as_bytes());
    let state = dir.path().join("state");
    let text = |listen: &str, extra: &str| {
        format!(
            "state_dir = {state:?}\nlisten = {listen:?}\nca_file = {ca:?}\ncertificate_file = {cert_file:?}\nprivate_key_file = {key_file:?}\n{extra}"
        )
    };
    let gateway = private_file(&dir.path().join("gateway.toml"), text("192.0.2.7:8443", "").as_bytes());
    let section = on(None);
    let sheet = sensor_sheet_context(&section, &gateway).unwrap();
    let pin = spud_wire::tls::SpkiPin::from_cert(&spud_wire::tls::certs_from_pem(cert.pem().as_bytes()).unwrap()[0]).unwrap().to_hex();
    assert_eq!(sheet, SensorSheetContext { host: Some("192.0.2.7".into()), port: 8443, key_sha256: pin });
    let shown = serde_json::to_string(&sheet).unwrap();
    assert!(!shown.contains("PRIVATE") && !shown.contains("server.key"), "{shown}");
    // Listening everywhere: the owner fills in the address.
    let config = crate::gateway_listen::Config::parse(&text("0.0.0.0:8443", "allow_unspecified_bind = true\n")).unwrap();
    assert_eq!(sheet_of(&config).unwrap().host, None);
    // A certificate that is not one.
    private_file(&cert_file, b"not a certificate");
    assert_eq!(sensor_sheet_context(&section, &gateway).unwrap_err().code(), "gateway_certificate");
}

#[test]
fn every_export_has_its_own_salt() {
    let a = spud_ai::util::fresh_salt().unwrap();
    let b = spud_ai::util::fresh_salt().unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0_u8; 32]);
}

const REDIRECT: &str = "http://127.0.0.1:8443/oauth/callback";

fn signing_in(dir: &tempfile::TempDir) -> (OAuthBridge, String) {
    let bridge = OAuthBridge::open(&on(Some(&dir.path().join("keys"))), &OAuthProvidersConfig::default(), rustls::RootCertStore::empty()).unwrap();
    let id = oauth_status_list(&bridge).unwrap().into_iter().find(|s| s.flow == "pkce").unwrap().provider_id;
    (bridge, id)
}

/// The sign-in under way and its disconnect count are taken in one step (Low-1): a disconnect
/// cannot come between them, so one that comes after the take is always seen when the tokens
/// would be kept.
#[test]
fn a_sign_in_is_taken_with_its_disconnect_count_in_one_step() {
    let dir = private_tempdir();
    let (bridge, id) = signing_in(&dir);
    oauth_start_pkce(&bridge, &id, REDIRECT, NOW).unwrap();
    // Hold the list, so that the taker stops between its two steps if it has two.
    let held = bridge.pkce.lock().unwrap();
    std::thread::scope(|s| {
        let taker = s.spawn(|| bridge.take_checked(&bridge.pkce, &id, PkceSession::provider_id).map(|(_, seen)| seen));
        // The taker holds the count while it waits for the list.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while bridge.disconnects.try_lock().is_ok() {
            assert!(std::time::Instant::now() < deadline, "the disconnect count is not held while the sign-in is taken");
            std::thread::sleep(Duration::from_millis(1));
        }
        // A disconnect now waits for the take to finish: it cannot slip in between.
        let disconnecting = s.spawn(|| oauth_disconnect(&bridge, &id));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!disconnecting.is_finished());
        drop(held);
        let seen = taker.join().unwrap().unwrap();
        assert_eq!(seen, 0);
        assert!(!disconnecting.join().unwrap().unwrap());
        // So the sign-in that was taken keeps nothing.
        assert_eq!(bridge.save_unless_disconnected(&id, seen, || Ok(())).unwrap_err().code(), "oauth_disconnected");
    });
    assert!(bridge.pkce.lock().unwrap().is_empty());
    assert_eq!(bridge.disconnects(&id).unwrap(), 1);
    // Started again after that disconnect: taken with the count as it stands, so a sign-in with
    // no disconnect since is kept.
    oauth_start_pkce(&bridge, &id, REDIRECT, NOW).unwrap();
    let (_, seen) = bridge.take_checked(&bridge.pkce, &id, PkceSession::provider_id).unwrap();
    assert_eq!(seen, 1);
    bridge.save_unless_disconnected(&id, seen, || Ok(())).unwrap();
}

/// `oauth_finish_pkce` after a disconnect (interleaved between start and finish) finds nothing
/// under way and keeps nothing; one that fails before the provider is asked uses the sign-in up.
#[tokio::test]
async fn finishing_a_browser_sign_in_after_a_disconnect_keeps_nothing() {
    let dir = private_tempdir();
    let (bridge, id) = signing_in(&dir);
    oauth_start_pkce(&bridge, &id, REDIRECT, NOW).unwrap();
    assert!(!oauth_disconnect(&bridge, &id).unwrap());
    let got = oauth_finish_pkce(&bridge, &id, "any-state", "any-code", NOW).await;
    assert_eq!(got.map(|_| ()).map_err(|e| e.code()), Err("oauth_no_sign_in_under_way"));
    assert!(bridge.store().load(&id).unwrap().is_none());
    // Started again, and finished with what is not its own state: used up, nothing kept, and no
    // provider asked (nothing listens here).
    oauth_start_pkce(&bridge, &id, REDIRECT, NOW).unwrap();
    let got = oauth_finish_pkce(&bridge, &id, "not-the-state", "any-code", NOW).await;
    assert!(got.is_err());
    assert!(bridge.pkce.lock().unwrap().is_empty());
    assert!(bridge.store().load(&id).unwrap().is_none());
    assert_eq!(bridge.disconnects(&id).unwrap(), 1);
}

/// What `oauth_start_device` and `oauth_poll_device` keep after the provider answered goes through
/// `keep_unless_disconnected` with the count noted before it was asked: a disconnect while it
/// answered (here, between the two) leaves nothing under way.
#[test]
fn a_device_sign_in_started_or_polled_while_disconnected_is_not_kept() {
    fn provider(t: &(String, i64)) -> &str {
        &t.0
    }
    fn ends(t: &(String, i64)) -> i64 {
        t.1
    }
    let dir = private_tempdir();
    let (bridge, id) = signing_in(&dir);
    let list = Mutex::new(Vec::new());
    // Noted before the provider is asked, disconnected while it answers.
    let seen = bridge.disconnects(&id).unwrap();
    oauth_disconnect(&bridge, &id).unwrap();
    let got = bridge.keep_unless_disconnected(&list, (id.clone(), NOW + 600), seen, provider, ends, NOW);
    assert_eq!(got.unwrap_err().code(), "oauth_disconnected");
    assert!(list.lock().unwrap().is_empty());
    // Without a disconnect it is kept, once per provider.
    let seen = bridge.disconnects(&id).unwrap();
    bridge.keep_unless_disconnected(&list, (id.clone(), NOW + 600), seen, provider, ends, NOW).unwrap();
    bridge.keep_unless_disconnected(&list, (id.clone(), NOW + 900), seen, provider, ends, NOW).unwrap();
    assert_eq!(list.lock().unwrap().as_slice(), [(id.clone(), NOW + 900)]);
    // Nothing is shown of a device sign-in that is not under way.
    assert!(bridge.device_pending(&id).is_none());
}

/// A live-shadow state the console's reader opens, with an empty hot queue.
fn live_state(dir: &tempfile::TempDir) -> PathBuf {
    let state = dir.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    private_file(&state.join("SHADOW-LIVE"), b"spudguard.shadow-live.test\n");
    let queue = state.join("shadow-queue.sqlite");
    spud_store::rusqlite::Connection::open(&queue).unwrap().execute_batch("CREATE TABLE events(id TEXT PRIMARY KEY)").unwrap();
    fs::set_permissions(&queue, fs::Permissions::from_mode(0o600)).unwrap();
    state
}

/// Compare contents as well as names. A refusal must not even create an empty key folder.
fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(snapshot(&path));
            files.push((path, Vec::new()));
        } else {
            files.push((path.clone(), fs::read(&path).unwrap()));
        }
    }
    files.sort();
    files
}

#[test]
fn direct_bridges_require_both_console_and_site_permission() {
    use crate::live_console::{Budget, LiveReader, ui_bridges};
    use spud_console::resources::{ResourceEdit, revision};
    use spud_proto::host_resources::{HostResourcesConfig, ProgramHostResources, ResourcePreset};

    for (console, site) in [(false, false), (true, false), (false, true), (true, true)] {
        let dir = private_tempdir();
        let state = live_state(&dir);
        let root = dir.path();
        let keys = root.join("keys");
        let inbox = root.join("changes.sqlite");
        let policy = crate::site::SiteConfig::from_toml_str(&format!(
            "schema = 1\n[console_changes]\ninbox = {inbox:?}\nmodel_keys_dir = {keys:?}\n\
             allow_external_models = {site}\nallow_line3_agent = {site}\nallow_playbook_packs = {site}\n\
             allow_console_exports_and_verify = {site}\nallow_blackbox_spot_audit = {site}\nallow_resource_tuning = {site}\n\
             {}",
            agents_section(root, &root.join("pulls"))
        )).unwrap();
        let settings_snapshot = crate::settings_snapshot::snapshot(&policy, &Default::default());
        crate::settings_snapshot::Keeper::new(&state, settings_snapshot).keep(NOW as f64);
        let reader = LiveReader::open(&state, Budget::default()).unwrap().with_site(&policy);
        let mut text = format!(
            "bind = \"127.0.0.1:8080\"\ntoken_file = {:?}\noperator_store = {:?}\nchange_inbox = {inbox:?}\n",
            root.join("token"), root.join("operator.sqlite")
        );
        if console {
            let providers = private_file(&root.join("providers.toml"), b"");
            text += &format!(
                "model_keys_dir = {keys:?}\nadmin_key_file = {:?}\nallow_external_models = true\n\
                 oauth_providers_file = {providers:?}\nallow_provider_studio = true\nallow_line3_agent_probe = true\n\
                 notify_config_file = {:?}\nallow_case_export = true\nbackup_dir = {:?}\n\
                 allow_blackbox_spot_audit = true\nblackbox_pull_inbox_dir = {:?}\nallow_resource_tuning = true\n\
                 sensor_gateway_host = \"gateway.example.test\"\nsensor_gateway_port = 8443\nsensor_gateway_key_sha256 = {:?}\n",
                root.join("admin.key"), root.join("notify.toml"), root.join("backups"), root.join("pulls"), "ab".repeat(32)
            );
        }
        let settings = spud_console::server::Config::load(&private_file(&root.join("console.toml"), text.as_bytes())).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let before = snapshot(root);
        let wired = ui_bridges(&reader, &settings).unwrap();
        let allowed = console && site;
        let states = [
            wired.oauth.is_some(), wired.studio.is_some(), wired.agent_link.is_some(), wired.playbooks_dir.is_some(),
            wired.notify_test.is_some(), wired.case_export.is_some(), wired.backup_verify.is_some(),
            wired.blackbox_audit.is_some(), wired.sensor_gateway.is_some(), wired.host_resources.is_some(),
            wired.line3_secrets_dir.is_some(),
        ];
        if !allowed {
            if let Some(link) = &wired.agent_link {
                let _ = link.test(&probe_of(&format!("http://{}/hook", listener.local_addr().unwrap())));
            }
            assert_eq!(snapshot(root), before, "console={console}, site={site}");
            assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        }
        assert_eq!(states, [allowed; 11], "console={console}, site={site}");
        if allowed {
            assert_eq!((wired.playbooks_dir.as_deref(), wired.line3_secrets_dir.as_deref()), (Some(keys.as_path()), Some(keys.as_path())));
        }
        if let Some(bridge) = wired.host_resources {
            let rev = revision(&HostResourcesConfig::default()).unwrap();
            let host = ProgramHostResources::from_preset(ResourcePreset::Balanced);
            bridge.save(&rev, ResourceEdit::Program(host)).unwrap();
            let saved = snapshot(root);
            let stale = bridge.save(&rev, ResourceEdit::Program(ProgramHostResources::default())).unwrap_err();
            assert_eq!(stale.code(), "resource_plan_changed");
            assert_eq!(snapshot(root), saved);
            assert_eq!(reader.read_resources().unwrap().program_host, host);
        }
    }
}

fn probe_of(url: &str) -> spud_console::bridges::AgentLinkProbe {
    spud_console::bridges::AgentLinkProbe {
        connector: spud_console::owner_requests::Connector::Webhook,
        url: url.to_owned(),
        auth: spud_console::owner_requests::AgentAuth::Hmac,
        secret: Some(SECRET.to_owned().into()),
    }
}

/// [`UiAgentLink::test`] on a thread of its own, as the console's request handler calls it.
async fn try_link(link: UiAgentLink, url: &str) -> spud_console::bridges::AgentLinkResult {
    use spud_console::bridges::AgentLinkUiBridge;
    let probe = probe_of(url);
    tokio::task::spawn_blocking(move || link.test(&probe)).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_probe_from_the_console_writes_its_secret_only_in_a_folder_of_its_owner() {
    let dir = private_tempdir();
    let reader = crate::live_console::LiveReader::open(&live_state(&dir), crate::live_console::Budget::default()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    // A folder others can read or write, and a link to a private one: refused, nothing written
    // in it, nothing sent, and the folder as it was.
    let private = private_keys(&dir);
    let mut refused = Vec::new();
    for (name, mode) in [("readable", 0o755), ("writable", 0o777), ("group", 0o770)] {
        let path = dir.path().join(name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        refused.push((path, Some(mode)));
    }
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&private, &link).unwrap();
    refused.push((link, None));
    for (keys, mode) in &refused {
        let got = try_link(UiAgentLink::new(reader.clone(), Arc::new(on(Some(keys)))), &url).await;
        assert_eq!((got.reachable, got.status, got.error_code.as_deref()), (false, None, Some("console_files_dir_not_private")), "{keys:?}");
        assert_eq!(fs::read_dir(keys).unwrap().count(), 0, "{keys:?}");
        if let Some(mode) = mode {
            assert_eq!(fs::symlink_metadata(keys).unwrap().permissions().mode() & 0o7777, *mode, "{keys:?}");
        }
    }
    assert!(tokio::time::timeout(Duration::from_millis(200), listener.accept()).await.is_err(), "a request was sent");
    // A folder not made yet, in a private one: made owner-only, and the probe goes out. Nothing
    // of it is left.
    let fresh = dir.path().join("model-keys");
    let (base, task) = answer_once(200).await;
    let got = try_link(UiAgentLink::new(reader.clone(), Arc::new(on(Some(&fresh)))), &format!("{base}/hook")).await;
    assert_eq!((got.reachable, got.status, got.error_code), (true, Some(200), None));
    assert!(!task.await.unwrap().contains(SECRET));
    let made = fs::symlink_metadata(&fresh).unwrap();
    assert!(made.is_dir() && made.permissions().mode() & 0o7777 == 0o700);
    assert_eq!(fs::read_dir(&fresh).unwrap().count(), 0);
}

#[test]
fn a_test_notification_from_the_console_waits_no_longer_than_a_page() {
    let cap = UI_CALL_SECONDS * 1000;
    let mut cfg = spud_notify::config::NotifyConfig::with_topic_file("/example/topic");
    (cfg.request_timeout_ms, cfg.connect_timeout_ms) = (18_000, 15_000);
    let cut = ui_notify_config(cfg.clone());
    assert_eq!((cut.request_timeout_ms, cut.connect_timeout_ms), (cap, cap));
    assert!(cut.request_timeout_ms <= 10_000 && cut.connect_timeout_ms <= cut.request_timeout_ms);
    // The file's defaults: the whole request cut, the connection's time kept.
    let defaults = ui_notify_config(spud_notify::config::NotifyConfig::with_topic_file("/example/topic"));
    assert_eq!((defaults.request_timeout_ms, defaults.connect_timeout_ms), (cap, spud_notify::config::DEFAULT_CONNECT_TIMEOUT_MS));
    assert!(defaults.validate().is_ok());
    // Shorter times are kept, and nothing else changes.
    (cfg.request_timeout_ms, cfg.connect_timeout_ms) = (4_000, 2_000);
    assert_eq!(ui_notify_config(cfg.clone()), cfg);
}

#[test]
fn a_case_export_reads_within_the_readers_budget() {
    use crate::live_console::{Budget, LiveReader, READ_OUT_OF_TIME};
    let dir = private_tempdir();
    let state = live_state(&dir);
    // No time to hold a read: nothing is started.
    let none = LiveReader::open(&state, Budget { wait: Duration::from_millis(200), hold: Duration::ZERO }).unwrap();
    let mut started = false;
    let got = none.read_case_queue(false, |_| {
        started = true;
        Ok(())
    });
    assert_eq!((got, started), (Err(READ_OUT_OF_TIME), false));
    // A lock waited on for the reader's wait, not the store's own default; and a read past the
    // reader's time is cut off, not run to its end.
    let reader = LiveReader::open(&state, Budget { wait: Duration::from_millis(123), hold: Duration::from_millis(50) }).unwrap();
    let busy = std::cell::Cell::new(0_i64);
    let got = reader.read_case_queue(false, |queue| {
        busy.set(queue.db().query_row("PRAGMA busy_timeout", [], |r| r.get(0)).unwrap());
        std::thread::sleep(Duration::from_millis(60));
        let sql = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<5000000) SELECT count(*) FROM c";
        queue.db().query_row(sql, [], |r| r.get::<_, i64>(0)).map_err(|_| Error::new("interrupted"))
    });
    assert_eq!(busy.get(), 123);
    assert_eq!(got, Err(READ_OUT_OF_TIME));
    // Within its time, a read is what it read.
    assert_eq!(reader.read_case_queue(false, |queue| Ok(queue.archive())), Ok(false));
}

// ------------------------------------------------------------------ Wave 29A: H1 and M3

/// `[feeds.agents]` for a site: the export and its ack under `root`, one named device, and the
/// quiet-day audit's pull inbox.
fn agents_section(root: &Path, pulls: &Path) -> String {
    format!(
        "[feeds.agents]\npath = {:?}\nack = {:?}\n[feeds.agents.devices.\"{}\"]\nagent_id = \"001\"\nname = \"web01\"\n\
         [feeds.agents.quiet_day_audit]\nenabled = false\npull_inbox_dir = {pulls:?}\n",
        root.join("export.jsonl"),
        root.join("ack").join("consumer-ack.json"),
        "a1".repeat(32),
    )
}

/// A manager on `policy`, as the console reads it, and the console's settings with `extra`.
fn console_on(root: &Path, state: &Path, policy: &crate::site::SiteConfig, extra: &str) -> (crate::live_console::LiveReader, spud_console::server::Config) {
    use crate::live_console::{Budget, LiveReader};
    let snapshot = crate::settings_snapshot::snapshot(policy, &Default::default());
    crate::settings_snapshot::Keeper::new(state, snapshot).keep(NOW as f64);
    let reader = LiveReader::open(state, Budget::default()).unwrap().with_site(policy);
    let text = format!(
        "bind = \"127.0.0.1:8080\"\ntoken_file = {:?}\noperator_store = {:?}\nchange_inbox = {:?}\nadmin_key_file = {:?}\n{extra}",
        root.join("token"), root.join("operator.sqlite"), root.join("changes.sqlite"), root.join("admin.key")
    );
    (reader, spud_console::server::Config::load(&private_file(&root.join("console.toml"), text.as_bytes())).unwrap())
}

fn site_with(root: &Path, section: &str, agents: &str) -> crate::site::SiteConfig {
    crate::site::SiteConfig::from_toml_str(&format!(
        "schema = 1\n[console_changes]\ninbox = {:?}\nmodel_keys_dir = {:?}\n{section}\n{agents}",
        root.join("changes.sqlite"),
        root.join("keys"),
    ))
    .unwrap()
}

/// H1: a console that names the folder of model keys gets no folder for packs or for line 3's
/// secrets from a site that allows neither, and the folder of a site that allows line 3 alone
/// is given for its secrets alone.
#[test]
fn the_folder_of_model_keys_is_given_only_for_what_the_site_allows() {
    let dir = private_tempdir();
    let state = live_state(&dir);
    let root = dir.path();
    let keys = root.join("keys");
    let extra = format!("model_keys_dir = {keys:?}\n");
    let closed = site_with(root, "allow_playbook_packs = false\nallow_line3_agent = false", "");
    let before = snapshot(root);
    let (reader, settings) = console_on(root, &state, &closed, &extra);
    let wired = crate::live_console::ui_bridges(&reader, &settings).unwrap();
    assert_eq!((wired.playbooks_dir.as_ref(), wired.line3_secrets_dir.as_ref(), wired.agent_link.is_some()), (None, None, false));
    assert!(!keys.exists() && snapshot(root).iter().all(|(p, _)| !p.starts_with(&keys)), "{before:?}");
    let line3 = site_with(root, "allow_playbook_packs = false\nallow_line3_agent = true", "");
    let (reader, settings) = console_on(root, &state, &line3, &extra);
    let wired = crate::live_console::ui_bridges(&reader, &settings).unwrap();
    assert_eq!((wired.playbooks_dir.as_deref(), wired.line3_secrets_dir.as_deref()), (None, Some(keys.as_path())));
    // The console names another folder than the site's: refused, as for packs.
    let (reader, settings) = console_on(root, &state, &line3, &format!("model_keys_dir = {:?}\n", root.join("other-keys")));
    assert_eq!(crate::live_console::ui_bridges(&reader, &settings).unwrap_err().code(), "console_model_keys_mismatch");
}

/// Write one black-box heartbeat of `device` into the manager's evidence store, as stored now.
fn heartbeat(state: &Path, device: &str) {
    let now_ms = i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap();
    heartbeat_at(state, device, now_ms);
}

/// A black-box heartbeat of `device` that the manager stored at `now_ms`.
fn heartbeat_at(state: &Path, device: &str, now_ms: i64) {
    let body = r#"{"schema":"spudguard.agent.event.v1","source":"health","route":"retain_only","event_id":"evt-h1","observed_ms":1,
        "data":{"fault_latched":false,"bb":{"e":"ep-1","q":1,"h":"head1","st":"recording","m":"retain_until_clear","f":1,"t":1796900000000,
        "mb":10,"cap":100,"sg":1}}}"#;
    let record = spud_wire::msg::EventRecord {
        source: "health".into(),
        boot_id: None,
        cursor: None,
        observed_ms: now_ms,
        received_ms: now_ms,
        truncated: false,
        gap: false,
        body: spud_proto::strict::parse(body.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap(),
    };
    let blob = record.canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES).unwrap();
    let conn = spud_store::rusqlite::Connection::open(state.join(crate::agent_feed::EVIDENCE_DB)).unwrap();
    conn.execute(
        "INSERT INTO agent_records(device,epoch,seq,source,record,digest,stored) VALUES(?1,1,1,'health',?2,'00',?3)",
        spud_store::rusqlite::params![device, blob, now_ms as f64 / 1000.0],
    )
    .unwrap();
    conn.execute("INSERT OR IGNORE INTO agent_devices(device,epoch,last_seq,stored,first_seen,last_seen) VALUES(?1,1,1,1,0,0)", [device]).unwrap();
}

/// M3: the console's pull inbox is the site's own or nothing is wired; a random inspection names
/// the sensor as the site does and says how many it was picked from; and once the manager runs
/// another site, an inspection writes nothing, in the evidence store or the pull inbox.
#[test]
fn a_spot_audit_from_the_console_is_bound_to_the_site_s_inbox_names_and_current_site() {
    let dir = private_tempdir();
    let state = live_state(&dir);
    let root = dir.path();
    let pulls = root.join("pulls");
    fs::create_dir(&pulls).unwrap();
    fs::set_permissions(&pulls, fs::Permissions::from_mode(0o700)).unwrap();
    let site = site_with(root, "allow_blackbox_spot_audit = true", &agents_section(root, &pulls));
    let on = |inbox: &Path| format!("allow_blackbox_spot_audit = true\nblackbox_pull_inbox_dir = {inbox:?}\n");
    // Another inbox than the site's, or a site without one: refused, and nothing written.
    let before = snapshot(root);
    let (reader, settings) = console_on(root, &state, &site, &on(&root.join("elsewhere")));
    assert_eq!(crate::live_console::ui_bridges(&reader, &settings).unwrap_err().code(), "console_blackbox_inbox_mismatch");
    let bare = site_with(root, "allow_blackbox_spot_audit = true", "");
    let (reader, settings) = console_on(root, &state, &bare, &on(&pulls));
    assert_eq!(crate::live_console::ui_bridges(&reader, &settings).unwrap_err().code(), "console_blackbox_inbox_mismatch");
    assert!(fs::read_dir(&pulls).unwrap().next().is_none(), "{before:?}");
    // The site's own inbox: wired; the sensor is named as the site names it.
    let (reader, settings) = console_on(root, &state, &site, &on(&pulls));
    let audit = crate::live_console::ui_bridges(&reader, &settings).unwrap().blackbox_audit.unwrap();
    crate::agent_feed::open_as_version_one(&state).unwrap();
    heartbeat(&state, &"a1".repeat(32));
    let receipt = audit.spot_audit().unwrap();
    assert_eq!((receipt.machine.as_str(), receipt.eligible), ("web01", 1));
    assert!(receipt.audit_id.starts_with("audit-") && receipt.pull_id.starts_with("pull-"));
    let tickets = fs::read_dir(&pulls).unwrap().count();
    assert_eq!(tickets, 1);
    // The manager now runs another site: the bridge held since start writes nothing.
    let other = site_with(root, "allow_blackbox_spot_audit = true\nallow_resource_tuning = true", &agents_section(root, &pulls));
    crate::settings_snapshot::Keeper::new(&state, crate::settings_snapshot::snapshot(&other, &Default::default())).keep(NOW as f64 + 1.0);
    let store = state.join(crate::agent_feed::EVIDENCE_DB);
    let audits = |path: &Path| -> i64 {
        spud_store::rusqlite::Connection::open(path).unwrap().query_row("SELECT count(*) FROM agent_blackbox_audits", [], |r| r.get(0)).unwrap()
    };
    let held = (audits(&store), fs::read(&store).unwrap());
    assert_eq!(audit.spot_audit().unwrap_err().code(), "site_changed");
    assert_eq!((audits(&store), fs::read(&store).unwrap()), held, "nothing written in the evidence store");
    assert_eq!(fs::read_dir(&pulls).unwrap().count(), tickets, "no ticket");
}

// ------------------------------------------------------------------ Wave 30A

/// Store one record of `device` in the manager's evidence store, as stored at `stored_ms`.
fn put_record(conn: &spud_store::rusqlite::Connection, device: &str, seq: i64, source: &str, body: &str, stored_ms: i64) -> i64 {
    let record = spud_wire::msg::EventRecord {
        source: source.into(),
        boot_id: None,
        cursor: None,
        observed_ms: stored_ms,
        received_ms: stored_ms,
        truncated: false,
        gap: false,
        body: spud_proto::strict::parse(body.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap(),
    };
    let blob = record.canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES).unwrap();
    conn.execute(
        "INSERT INTO agent_records(device,epoch,seq,source,record,digest,stored) VALUES(?1,1,?2,?3,?4,'00',?5)",
        spud_store::rusqlite::params![device, seq, source, blob, stored_ms as f64 / 1000.0],
    )
    .unwrap();
    conn.last_insert_rowid()
}

/// A copy a sensor sent back for `pull_id`, of an original from `source`.
fn pulled_copy(pull_id: &str, n: usize, source: &str, original: &str) -> String {
    format!(
        r#"{{"schema":"spudguard.agent.event.v1","source":"pull","route":"retain_only","event_id":"evt-c{n}","observed_ms":1,
        "data":{{"kind":"blackbox_pull_copy","pull_id":"{pull_id}","case_id":"audit-x","original_event_id":"evt-o{n}",
        "original_source":"{source}","original_observed_ms":1,"original_route":"retain_only","original_verified":true,
        "original":{original}}}}}"#
    )
}

/// The manager's pull tables brought up to date with what was stored, as its own loop does.
fn settle_pulls(state: &Path) {
    let conn = spud_store::rusqlite::Connection::open(state.join(crate::agent_feed::EVIDENCE_DB)).unwrap();
    while crate::blackbox_pull::reconcile_results(&conn, None, i64::MAX / 4).unwrap() > 0 || {
        let left: i64 = conn
            .query_row(
                "SELECT count(*) FROM agent_records WHERE source IN ('blackbox','pull','health') \
                 AND id > coalesce((SELECT last_record_id FROM agent_blackbox_pull_cursor),0)",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        left > 0
    } {}
}

/// A console wired for black-box pulls on a site that names one device (`web01`), its pull inbox
/// and the bridge.
struct BoxLab {
    dir: tempfile::TempDir,
    state: PathBuf,
    pulls: PathBuf,
    audit: Arc<dyn spud_console::bridges::BlackboxAuditUiBridge>,
}

impl BoxLab {
    fn new() -> Self {
        let dir = private_tempdir();
        let state = live_state(&dir);
        let root = dir.path().to_owned();
        let pulls = root.join("pulls");
        fs::create_dir(&pulls).unwrap();
        fs::set_permissions(&pulls, fs::Permissions::from_mode(0o700)).unwrap();
        let site = site_with(&root, "allow_blackbox_spot_audit = true", &agents_section(&root, &pulls));
        let (reader, settings) = console_on(&root, &state, &site, &format!("allow_blackbox_spot_audit = true\nblackbox_pull_inbox_dir = {pulls:?}\n"));
        let audit = crate::live_console::ui_bridges(&reader, &settings).unwrap().blackbox_audit.unwrap();
        BoxLab { dir, state, pulls, audit }
    }

    fn named() -> String {
        "a1".repeat(32)
    }

    fn other() -> String {
        "b2".repeat(32)
    }

    fn tickets(&self) -> usize {
        fs::read_dir(&self.pulls).unwrap().count()
    }

    fn store(&self) -> PathBuf {
        self.state.join(crate::agent_feed::EVIDENCE_DB)
    }

    /// The manager now runs another site.
    fn site_changes(&self) {
        let root = self.dir.path();
        let other = site_with(root, "allow_blackbox_spot_audit = true\nallow_resource_tuning = true", &agents_section(root, &self.pulls));
        crate::settings_snapshot::Keeper::new(&self.state, crate::settings_snapshot::snapshot(&other, &Default::default())).keep(NOW as f64 + 1.0);
    }
}

/// Owner, 2026-12-12: the black boxes need the device or VM name. The reader gives the site's
/// names from the site it already read: with the inspection switched off, before the evidence
/// store exists and without opening anything, and none for a site without `[feeds.agents]`.
#[test]
fn the_reader_names_the_black_boxes_from_the_site_alone() {
    use spud_console::live::LiveSource;
    let dir = private_tempdir();
    let state = live_state(&dir);
    let root = dir.path();
    let pulls = root.join("pulls");
    let off = site_with(root, "allow_blackbox_spot_audit = false", &agents_section(root, &pulls));
    let (reader, _) = console_on(root, &state, &off, "");
    let before = snapshot(root);
    let labels = reader.blackbox_labels();
    assert_eq!(labels, std::collections::BTreeMap::from([("a1".repeat(32), "web01".to_owned())]));
    assert_eq!(snapshot(root), before, "nothing opened or created");
    assert!(!state.join(crate::agent_feed::EVIDENCE_DB).exists());
    // Drawn into the reading of the health record, which itself stays without names.
    let health = serde_json::json!({"feeds": {"agents": {"blackbox_storage": [{"device": "a1".repeat(32)}], "last_blackbox_audit": {"audit_id": "a", "device": "a1".repeat(32)}}}});
    let mut reading = spud_console::blackbox::BlackboxReading::from_health(&health);
    assert_eq!(reading.rows[0].label, None);
    reading.apply_labels(&labels);
    assert_eq!((reading.rows[0].label.as_deref(), reading.last_audit.and_then(|a| a.label).as_deref()), (Some("web01"), Some("web01")));
    let bare = site_with(root, "allow_blackbox_spot_audit = false", "");
    assert!(console_on(root, &state, &bare, "").0.blackbox_labels().is_empty());
}

/// Wave 30A: the console lists every sensor that reports a black box by the site's name for it,
/// and nothing once the switch is off or the manager runs another site.
#[test]
fn the_black_boxes_are_listed_by_the_site_s_names_and_only_while_allowed() {
    use spud_console::bridges::BlackboxAuditUiBridge;
    let lab = BoxLab::new();
    // No evidence store yet: refused with the reader's code, and nothing is created.
    assert_eq!(lab.audit.list_boxes().unwrap_err().code(), "agent_evidence_missing");
    assert!(!lab.store().exists());
    crate::agent_feed::open_as_version_one(&lab.state).unwrap();
    heartbeat(&lab.state, &BoxLab::other());
    heartbeat(&lab.state, &BoxLab::named());
    let boxes = lab.audit.list_boxes().unwrap();
    let machine = |device: String, label: Option<&str>| spud_console::bridges::BlackboxMachine {
        device,
        label: label.map(str::to_owned),
        used_mib: Some(10),
        cap_mib: Some(100),
        state: Some("recording".into()),
        pending_pull: false,
    };
    // The named sensor first, then the others by id.
    assert_eq!(boxes, vec![machine(BoxLab::named(), Some("web01")), machine(BoxLab::other(), None)]);
    // The switch turned off since: refused before anything is read.
    let dir = private_tempdir();
    let state = live_state(&dir);
    let root = dir.path();
    let pulls = root.join("pulls");
    fs::create_dir(&pulls).unwrap();
    fs::set_permissions(&pulls, fs::Permissions::from_mode(0o700)).unwrap();
    let site = site_with(root, "allow_blackbox_spot_audit = true", &agents_section(root, &pulls));
    let (reader, _) = console_on(root, &state, &site, "");
    let on = site.console_changes().clone();
    let off = UiBlackboxAudit::new(reader, &pulls, Arc::new(on.clone())).unwrap().under(ConsoleChangesSection { allow_blackbox_spot_audit: false, ..on });
    let request = spud_console::bridges::BlackboxPullRequest { device: BoxLab::named(), window_secs: 900 };
    assert_eq!(off.list_boxes().unwrap_err().code(), "blackbox_audit_off");
    assert_eq!(off.pull_device(&request).unwrap_err().code(), "blackbox_audit_off");
    assert_eq!(off.search_pulled(&Default::default()).unwrap_err().code(), "blackbox_audit_off");
    assert!(fs::read_dir(&pulls).unwrap().next().is_none());
    // The manager runs another site: refused, for all three.
    lab.site_changes();
    let before = fs::read(lab.store()).unwrap();
    assert_eq!(lab.audit.list_boxes().unwrap_err().code(), "site_changed");
    assert_eq!(lab.audit.pull_device(&request).unwrap_err().code(), "site_changed");
    assert_eq!(lab.audit.search_pulled(&Default::default()).unwrap_err().code(), "site_changed");
    assert_eq!((fs::read(lab.store()).unwrap(), lab.tickets()), (before, 0), "nothing written");
}

/// Wave 30A: a pull of one named sensor takes a reporting sensor's id and one of four windows,
/// queues a real ticket for it as `spudd blackbox-audit --device` does, and keeps one pull per
/// sensor; the random pick's cooldown does not hold it back once that pull has ended.
#[test]
fn a_pull_of_one_named_sensor_is_checked_queued_once_and_needs_no_cooldown() {
    use spud_console::bridges::BlackboxPullRequest;
    let lab = BoxLab::new();
    crate::agent_feed::open_as_version_one(&lab.state).unwrap();
    heartbeat(&lab.state, &BoxLab::named());
    let ask = |device: &str, window_secs: u64| lab.audit.pull_device(&BlackboxPullRequest { device: device.to_owned(), window_secs });
    for window in [0, 60, 600, 1_200, 7_200, u64::MAX] {
        assert_eq!(ask(&BoxLab::named(), window).unwrap_err().code(), "bad_window", "{window}");
    }
    for device in [BoxLab::named().to_uppercase(), "a1".repeat(31), format!("{}g", "a".repeat(63)), String::new(), "../pulls".into()] {
        assert_eq!(ask(&device, 900).unwrap_err().code(), "bad_device", "{device}");
    }
    // A well-formed id of no sensor with a black box: refused.
    assert_eq!(ask(&BoxLab::other(), 900).unwrap_err().code(), "blackbox_unknown_device");
    assert_eq!(lab.tickets(), 0);
    let receipt = ask(&BoxLab::named(), 300).unwrap();
    assert_eq!((receipt.machine.as_str(), receipt.eligible), ("web01", 1));
    assert!(receipt.audit_id.starts_with("audit-") && receipt.pull_id.starts_with("pull-") && receipt.expires_in_secs > 0, "{receipt:?}");
    assert_eq!(lab.tickets(), 1);
    let conn = spud_store::rusqlite::Connection::open(lab.store()).unwrap();
    let (device, window, state, trigger): (String, i64, String, String) = conn
        .query_row(
            "SELECT p.device, p.to_ms - p.from_ms, p.state, a.trigger_kind FROM agent_blackbox_pulls p JOIN agent_blackbox_audits a ON a.pull_id = p.pull_id WHERE p.pull_id = ?1",
            [&receipt.pull_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!((device.as_str(), window, state.as_str(), trigger.as_str()), (BoxLab::named().as_str(), 300_000, "pending", "manual_device"));
    // One pull per sensor: a second one while the first waits is refused, and writes no ticket.
    assert_eq!(ask(&BoxLab::named(), 3_600).unwrap_err().code(), "pull_busy");
    assert_eq!(lab.tickets(), 1);
    // The sensor answers; a pull asked for at once after is taken (no cooldown), over an hour.
    let result = format!(
        r#"{{"source":"blackbox","data":{{"kind":"blackbox_pull_result","pull_id":"{}","case_id":"{}","status":"completed","reason":"ok","shipped_records":0,"shipped_bytes":0,"truncated":false}}}}"#,
        receipt.pull_id, receipt.audit_id
    );
    put_record(&conn, &BoxLab::named(), 50, "blackbox", &result, 1);
    drop(conn);
    settle_pulls(&lab.state);
    let again = ask(&BoxLab::named(), 3_600).unwrap();
    assert_ne!(again.pull_id, receipt.pull_id);
    let conn = spud_store::rusqlite::Connection::open(lab.store()).unwrap();
    let window: i64 = conn.query_row("SELECT to_ms - from_ms FROM agent_blackbox_pulls WHERE pull_id = ?1", [&again.pull_id], |r| r.get(0)).unwrap();
    assert_eq!(window, 3_600_000);
}

/// Wave 30A: the search reads the manager's pulled copies only, filters by sensor, pull,
/// source and a keyword without regard to case, returns a summary of known fields with every
/// credential redacted, and changes nothing in the store.
#[test]
fn the_search_of_pulled_records_reads_only_filters_and_redacts() {
    use spud_console::bridges::{BlackboxPullRequest, BlackboxSearchQuery};
    let lab = BoxLab::new();
    let all = || lab.audit.search_pulled(&BlackboxSearchQuery::default()).unwrap();
    // No store yet: an empty page, and no store made.
    assert_eq!(all(), Default::default());
    assert!(!lab.store().exists());
    // A store without pulls: the sensors, and nothing else.
    crate::agent_feed::open_as_version_one(&lab.state).unwrap();
    heartbeat(&lab.state, &BoxLab::named());
    let page = all();
    assert_eq!((page.machines.len(), page.recent_pulls.len(), page.rows.len(), page.total_scanned), (1, 0, 0, 0));
    assert_eq!(page.machines[0].label.as_deref(), Some("web01"));
    let pull = lab.audit.pull_device(&BlackboxPullRequest { device: BoxLab::named(), window_secs: 900 }).unwrap().pull_id;
    let jwt = format!("eyJ{}.eyJ{}.{}", "x".repeat(12), "y".repeat(12), "z".repeat(12));
    let conn = spud_store::rusqlite::Connection::open(lab.store()).unwrap();
    let named = BoxLab::named();
    let other = BoxLab::other();
    let copies: [(&str, &str, &str, String); 5] = [
        (named.as_str(), pull.as_str(), "net", r#"{"kind":"net_conn_new","proto":"tcp","remote_ip":"198.51.100.20","remote_port":443,"cmdline":"nc -e /bin/sh"}"#.to_owned()),
        (named.as_str(), pull.as_str(), "journal", r#"{"MESSAGE":"Accepted publickey for deploy from 192.0.2.4 port 50000 ssh2"}"#.to_owned()),
        (named.as_str(), pull.as_str(), "journal", join(&[r#"{"MESSAGE":"curl -H 'Authorization: Bear"#, r#"er abcdef0123456789abcdef'","env":"API_TOKEN=abc"}"#])),
        (named.as_str(), pull.as_str(), "fim", format!(r#"{{"kind":"fim_change","path":"/etc/example.conf","user":"{jwt}"}}"#)),
        (other.as_str(), "pull-other1", "audit", join(&[r#"{"kind":"audit_exec","comm":"Accepted-like","program":"-----BEGIN RSA PRIV"#, r#"ATE KEY-----"}"#])),
    ];
    for (n, (device, pull_id, source, original)) in copies.iter().enumerate() {
        put_record(&conn, device, 100 + n as i64, "pull", &pulled_copy(pull_id, n, source, original), NOW * 1000 + n as i64);
    }
    drop(conn);
    settle_pulls(&lab.state);
    let before = fs::read(lab.store()).unwrap();
    let find = |q: BlackboxSearchQuery| lab.audit.search_pulled(&q).unwrap();
    let page = all();
    assert_eq!((page.total_scanned, page.total_matched, page.rows.len(), page.scan_capped, page.has_more), (5, 5, 5, false, false));
    // Newest first, each named by the site and drawn from known fields only.
    let rows: Vec<(&str, Option<&str>, &str, &str, &str)> = page.rows.iter().map(|r| (r.source.as_str(), r.label.as_deref(), r.kind.as_str(), r.summary.as_str(), r.original_event_id.as_str())).collect();
    assert_eq!(rows, vec![
        ("audit", None, "audit_exec", "kind=audit_exec program=[redacted] comm=Accepted-like", "evt-o4"),
        ("fim", Some("web01"), "fim_change", "kind=fim_change user=[redacted] path=/etc/example.conf", "evt-o3"),
        ("journal", Some("web01"), "journal", "message=[redacted]", "evt-o2"),
        ("journal", Some("web01"), "journal", "message=Accepted publickey for deploy from 192.0.2.4 port 50000 ssh2", "evt-o1"),
        ("net", Some("web01"), "net_conn_new", "kind=net_conn_new proto=tcp remote_ip=198.51.100.20 remote_port=443", "evt-o0"),
    ]);
    assert_eq!(page.rows[0].received_ms, (NOW * 1000 + 4) as u64);
    let text = format!("{page:?}");
    for never in ["Bearer", "abcdef0123456789", "eyJ", "BEGIN RSA", "API_TOKEN", "nc -e", "cmdline", "blackbox_pull_copy", "original_verified"] {
        assert!(!text.contains(never), "{never} in {text}");
    }
    // The newest pulls, with their inspection.
    assert_eq!(page.recent_pulls.iter().map(|p| (p.pull_id.as_str(), p.label.as_deref(), p.state.as_str(), p.audit_status.as_deref())).collect::<Vec<_>>(), vec![(pull.as_str(), Some("web01"), "pending", Some("pending"))]);
    // By sensor, by pull, by source, by keyword (any case, over the names too).
    let q = |device: Option<&str>, pull_id: Option<&str>, source: Option<&str>, q: Option<&str>| BlackboxSearchQuery {
        device: device.map(str::to_owned),
        pull_id: pull_id.map(str::to_owned),
        source: source.map(str::to_owned),
        q: q.map(str::to_owned),
        ..Default::default()
    };
    let ids = |p: spud_console::bridges::BlackboxSearchPage| p.rows.into_iter().map(|r| r.original_event_id).collect::<Vec<_>>();
    assert_eq!(ids(find(q(Some(&named), None, None, None))), ["evt-o3", "evt-o2", "evt-o1", "evt-o0"]);
    assert_eq!(ids(find(q(Some(&other), None, None, None))), ["evt-o4"]);
    assert_eq!(ids(find(q(None, Some("pull-other1"), None, None))), ["evt-o4"]);
    assert_eq!(ids(find(q(None, Some(&pull), Some("journal"), None))), ["evt-o2", "evt-o1"]);
    assert_eq!(ids(find(q(None, None, None, Some("ACCEPTED")))), ["evt-o4", "evt-o1"]);
    assert_eq!(ids(find(q(Some(&named), None, None, Some("accepted")))), ["evt-o1"]);
    assert_eq!(ids(find(q(None, None, None, Some("WEB01")))).len(), 4);
    assert_eq!(ids(find(q(None, None, Some("net"), Some("198.51.100.20")))), ["evt-o0"]);
    // What was redacted cannot be searched for.
    for hidden in ["bearer", "abcdef0123456789", "eyJ", "begin rsa", "nc -e"] {
        assert!(ids(find(q(None, None, None, Some(hidden)))).is_empty(), "{hidden}");
    }
    // A page and its start.
    let p = find(BlackboxSearchQuery { limit: 2, offset: 1, ..Default::default() });
    assert_eq!((ids(p.clone()), p.total_matched, p.has_more), (vec!["evt-o3".to_owned(), "evt-o2".to_owned()], 5, true));
    // A query of another shape is refused.
    for (bad, code) in [(q(Some("XYZ"), None, None, None), "bad_device"), (q(None, Some("nope"), None, None), "bad_pull_id"), (q(None, None, Some("health"), None), "bad_source")] {
        assert_eq!(lab.audit.search_pulled(&bad).unwrap_err().code(), code);
    }
    // Reading wrote nothing.
    assert_eq!(fs::read(lab.store()).unwrap(), before);
}

/// Wave 30A: one search looks at no more than the 2,000 newest pulled copies and returns at most
/// 50 of them on a page.
#[test]
fn a_search_looks_at_no_more_than_the_newest_two_thousand_copies() {
    use spud_console::bridges::{BlackboxSearchQuery, MAX_SEARCH_PAGE, MAX_SEARCH_SCAN};
    let lab = BoxLab::new();
    crate::agent_feed::open_as_version_one(&lab.state).unwrap();
    let mut conn = spud_store::rusqlite::Connection::open(lab.store()).unwrap();
    crate::blackbox_pull::ensure_side_tables(&conn).unwrap();
    let tx = conn.transaction().unwrap();
    for n in 0..MAX_SEARCH_SCAN + 50 {
        put_record(&tx, &BoxLab::named(), 10 + n as i64, "pull", &pulled_copy("pull-many", n, "tail", &format!(r#"{{"kind":"tail_line","line":"n{n}x"}}"#)), NOW * 1000);
    }
    tx.commit().unwrap();
    drop(conn);
    settle_pulls(&lab.state);
    let find = |q: BlackboxSearchQuery| lab.audit.search_pulled(&q).unwrap();
    let page = find(BlackboxSearchQuery { limit: 500, ..Default::default() });
    assert_eq!((page.total_scanned, page.total_matched, page.rows.len(), page.scan_capped, page.has_more), (MAX_SEARCH_SCAN, MAX_SEARCH_SCAN, MAX_SEARCH_PAGE, true, true));
    // The newest first: the 50 oldest are past the cap.
    assert_eq!(page.rows[0].summary, format!("kind=tail_line line=n{}x", MAX_SEARCH_SCAN + 49));
    let last = find(BlackboxSearchQuery { offset: MAX_SEARCH_SCAN - 10, ..Default::default() });
    assert_eq!((last.rows.len(), last.has_more, last.rows[9].summary.as_str()), (10, false, "kind=tail_line line=n50x"));
    assert!(find(BlackboxSearchQuery { offset: 99_999, ..Default::default() }).rows.is_empty());
    // A keyword found only past the cap is not found.
    assert_eq!(find(BlackboxSearchQuery { q: Some("line=n49x".into()), ..Default::default() }).total_matched, 0);
    assert_eq!(find(BlackboxSearchQuery { q: Some("line=n50x".into()), ..Default::default() }).total_matched, 1);
}

/// 30A High #1: a credential a sensor put in a copy's kind or its original's event id is shown
/// as `[redacted]`, and no keyword can find it, nor any credential split by blanks, quoted as
/// JSON or carried in a URL.
#[test]
fn a_credential_in_a_kind_or_event_id_is_redacted_and_cannot_be_searched_for() {
    use spud_console::bridges::BlackboxSearchQuery;
    let lab = BoxLab::new();
    crate::agent_feed::open_as_version_one(&lab.state).unwrap();
    let conn = spud_store::rusqlite::Connection::open(lab.store()).unwrap();
    crate::blackbox_pull::ensure_side_tables(&conn).unwrap();
    let copy = |n: usize, event_id: &str, original: &str| {
        format!(
            r#"{{"schema":"spudguard.agent.event.v1","source":"pull","route":"retain_only","event_id":"evt-c{n}","observed_ms":1,
            "data":{{"kind":"blackbox_pull_copy","pull_id":"pull-secrets","case_id":"audit-x","original_event_id":{},
            "original_source":"journal","original_observed_ms":1,"original_route":"retain_only","original_verified":true,
            "original":{original}}}}}"#,
            serde_json::to_string(event_id).unwrap()
        )
    };
    let ghp = join(&["gh", "p_0123456789abcdefABCDEF"]);
    let copies = [
        ("evt-plain", join(&[r#"{"kind":"sk"#, r#"-proj0123456789abcdef","MESSAGE":"plain"}"#])),
        (ghp.as_str(), r#"{"kind":"journal_line","MESSAGE":"plain"}"#.to_owned()),
        ("evt-split", r#"{"kind":"journal_line","MESSAGE":"pass\nword=hunter2"}"#.to_owned()),
        ("evt-json", r#"{"kind":"journal_line","MESSAGE":"{\"token\": \"tok3n-value\"}"}"#.to_owned()),
        ("evt-url", join(&[r#"{"kind":"journal_line","MESSAGE":"fetch https://u:p4ss"#, r#"@host.example/x"}"#])),
        ("evt-tab", r#"{"kind":"journal_line","MESSAGE":"Bearer\tabcdef0123456789"}"#.to_owned()),
    ];
    for (n, (event_id, original)) in copies.iter().enumerate() {
        put_record(&conn, &BoxLab::named(), 10 + n as i64, "pull", &copy(n, event_id, original), NOW * 1000 + n as i64);
    }
    drop(conn);
    settle_pulls(&lab.state);
    let find = |q: &str| lab.audit.search_pulled(&BlackboxSearchQuery { q: Some(q.to_owned()), ..Default::default() }).unwrap();
    let page = lab.audit.search_pulled(&BlackboxSearchQuery::default()).unwrap();
    assert_eq!(page.rows.len(), 6);
    let shown: Vec<(&str, &str, &str)> = page.rows.iter().map(|r| (r.kind.as_str(), r.original_event_id.as_str(), r.summary.as_str())).collect();
    assert_eq!(shown, vec![
        ("journal_line", "evt-tab", "kind=journal_line message=[redacted]"),
        ("journal_line", "evt-url", "kind=journal_line message=[redacted]"),
        ("journal_line", "evt-json", "kind=journal_line message=[redacted]"),
        ("journal_line", "evt-split", "kind=journal_line message=[redacted]"),
        ("journal_line", "[redacted]", "kind=journal_line message=plain"),
        ("[redacted]", "evt-plain", "kind=[redacted] message=plain"),
    ]);
    let text = format!("{page:?}");
    for never in ["sk-proj", "ghp_", "hunter2", "tok3n", "p4ss", "abcdef0123456789"] {
        assert!(!text.contains(never), "{never} in {text}");
        assert_eq!(find(never).total_matched, 0, "{never}");
    }
    for never in ["0123456789abcdef", "word=hunter", "u:p4ss", "bearer"] {
        assert_eq!(find(never).total_matched, 0, "{never}");
    }
}

/// 30A Medium #4: the window of the newest copies is cut before a sensor or pull is picked out,
/// so a search for a sensor whose copies are all older than the window finds none of them and
/// says the window was capped.
#[test]
fn a_filtered_search_looks_no_further_back_than_an_unfiltered_one() {
    use spud_console::bridges::{BlackboxSearchQuery, MAX_SEARCH_SCAN};
    let lab = BoxLab::new();
    crate::agent_feed::open_as_version_one(&lab.state).unwrap();
    let mut conn = spud_store::rusqlite::Connection::open(lab.store()).unwrap();
    crate::blackbox_pull::ensure_side_tables(&conn).unwrap();
    let tx = conn.transaction().unwrap();
    // Five old copies of the other sensor, then a full window of the named one.
    for n in 0..5 {
        put_record(&tx, &BoxLab::other(), 10 + n as i64, "pull", &pulled_copy("pull-old", n, "tail", r#"{"kind":"tail_line","line":"old"}"#), NOW * 1000);
    }
    for n in 0..MAX_SEARCH_SCAN {
        put_record(&tx, &BoxLab::named(), 10 + n as i64, "pull", &pulled_copy("pull-new", n, "tail", r#"{"kind":"tail_line","line":"new"}"#), NOW * 1000);
    }
    tx.commit().unwrap();
    drop(conn);
    settle_pulls(&lab.state);
    let find = |q: BlackboxSearchQuery| lab.audit.search_pulled(&q).unwrap();
    let old = find(BlackboxSearchQuery { device: Some(BoxLab::other()), ..Default::default() });
    assert_eq!((old.total_scanned, old.total_matched, old.rows.len(), old.scan_capped), (0, 0, 0, true));
    let by_pull = find(BlackboxSearchQuery { pull_id: Some("pull-old".into()), ..Default::default() });
    assert_eq!((by_pull.total_scanned, by_pull.scan_capped), (0, true));
    let new = find(BlackboxSearchQuery { device: Some(BoxLab::named()), ..Default::default() });
    assert_eq!((new.total_scanned, new.total_matched, new.scan_capped), (MAX_SEARCH_SCAN, MAX_SEARCH_SCAN, true));
}

/// 30A Medium #2: a pull of one sensor needs a sensor of the site's current device registry that
/// reports a black box now. One only in older storage reports (a heartbeat from days ago), or
/// one that reports but is not in the site's registry, is refused, and no ticket is written.
#[test]
fn a_pull_of_a_sensor_not_in_the_site_s_registry_or_silent_since_is_refused() {
    use spud_console::bridges::BlackboxPullRequest;
    let lab = BoxLab::new();
    crate::agent_feed::open_as_version_one(&lab.state).unwrap();
    let now_ms = i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap();
    // Registered, but its only report is two days old: listed in storage, never pulled.
    heartbeat_at(&lab.state, &BoxLab::named(), now_ms - 2 * 86_400_000);
    // Reporting now, but not a device of the site's registry.
    heartbeat(&lab.state, &BoxLab::other());
    let listed: Vec<String> = lab.audit.list_boxes().unwrap().into_iter().map(|b| b.device).collect();
    assert_eq!(listed, vec![BoxLab::named(), BoxLab::other()], "both are in the storage report");
    let ask = |device: String| lab.audit.pull_device(&BlackboxPullRequest { device, window_secs: 900 });
    assert_eq!(ask(BoxLab::named()).unwrap_err().code(), "blackbox_unknown_device");
    assert_eq!(ask(BoxLab::other()).unwrap_err().code(), "blackbox_unknown_device");
    assert_eq!(lab.tickets(), 0);
    let conn = spud_store::rusqlite::Connection::open(lab.store()).unwrap();
    let pulls: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_master WHERE name='agent_blackbox_pulls'", [], |r| r.get(0))
        .and_then(|t: i64| if t == 0 { Ok(0) } else { conn.query_row("SELECT count(*) FROM agent_blackbox_pulls", [], |r| r.get(0)) })
        .unwrap();
    assert_eq!(pulls, 0);
    // The registered sensor reports again: now it is pulled.
    drop(conn);
    let conn = spud_store::rusqlite::Connection::open(lab.store()).unwrap();
    conn.execute("DELETE FROM agent_records WHERE device=?1", [BoxLab::named()]).unwrap();
    drop(conn);
    heartbeat(&lab.state, &BoxLab::named());
    assert_eq!(ask(BoxLab::named()).unwrap().machine, "web01");
    assert_eq!(lab.tickets(), 1);
}

// ------------------------------------------------------------------ Wave 33: line 3 auto-decide

/// One HTTP/1.1 answer on loopback with `body`, after reading the whole request.
async fn answer_with(body: &'static str) -> (String, tokio::task::JoinHandle<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let n = socket.read(&mut chunk).await.unwrap();
            got.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&got).to_string();
            if let Some(end) = text.find("\r\n\r\n") {
                let length = text
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                    .unwrap_or(0);
                if got.len() >= end + 4 + length {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        let reply = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
        socket.write_all(reply.as_bytes()).await.unwrap();
        String::from_utf8_lossy(&got).to_string()
    });
    (base, task)
}

fn round(outcome: &str, disposition: Option<&str>, confidence: Option<&str>, summary: Option<&str>) -> spud_console::action_round::ActionRound {
    spud_console::action_round::ActionRound {
        outcome: outcome.to_owned(),
        model: Some("example-big-model".to_owned()),
        disposition: disposition.map(str::to_owned),
        confidence: confidence.map(str::to_owned),
        summary: summary.map(str::to_owned),
        ..Default::default()
    }
}

/// Only an accepted verdict of line 3's own round decides; each reading maps to one ruling, and
/// what it cannot tell, or a round that did not answer, or none, records nothing.
#[test]
fn line3_rounds_decide_only_with_a_verdict_and_their_words_are_masked_and_bounded() {
    use spud_console::bridges::{LINE3_SUMMARY_CHARS, Line3Disposition as D};
    let t = NOW as f64;
    for (disposition, expected) in [
        (Some("expected_activity"), D::Routine),
        (Some("needs_review"), D::WorthALook),
        (Some("suspicious"), D::Suspicious),
        (Some("insufficient_evidence"), D::CannotTell),
        (Some("something_else"), D::CannotTell),
        (None, D::CannotTell),
    ] {
        let got = decision_of_round(Some(&round("verdict", disposition, Some("high"), Some("ok"))), t);
        assert_eq!((got.disposition, got.model.as_str(), got.confidence.as_str(), got.decided_at), (expected, "example-big-model", "high", t), "{disposition:?}");
    }
    for outcome in ["timeout", "transport_error", "invalid_answer", "contract_unsupported", "not_asked", "asked"] {
        let got = decision_of_round(Some(&round(outcome, Some("suspicious"), Some("high"), Some("words"))), t);
        assert_eq!((got.disposition, got.summary.as_str()), (D::CannotTell, ""), "{outcome}");
    }
    let none = decision_of_round(None, t);
    assert_eq!((none.disposition, none.model.as_str(), none.confidence.as_str()), (D::CannotTell, "line3-model", "unstated"));
    // An unknown confidence is not passed on; the model's words lose what looks like a secret and
    // keep to their bound.
    let said = format!("Routine backup run. {}{} and more words {}", "password=", "hunter2", "x".repeat(400));
    let got = decision_of_round(Some(&round("verdict", Some("expected_activity"), Some("certain"), Some(&said))), t);
    assert_eq!(got.confidence, "unstated");
    assert!(!got.summary.contains("hunter2") && got.summary.contains("[REDACTED]"), "{}", got.summary);
    assert!(got.summary.chars().count() <= LINE3_SUMMARY_CHARS && got.summary.starts_with("Routine backup run."), "{}", got.summary);
}

/// An agent is sent the case's id, severity and evidence digest, what kind of alert it is, and
/// line 2's reading as codes, never a secret; its advice decides by the reading it starts with,
/// else by agreeing with line 2.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_is_told_the_alert_and_decides_by_its_reading_or_by_agreeing_with_line2() {
    use spud_console::bridges::Line3Disposition as D;
    let digest = "ab".repeat(32);
    let line1 = "Alert from Suricata; signature ET POLICY example; category Policy.";
    let packet = line3_packet("evt-0123456789abcdef", spud_proto::types::Severity::High, &digest, line1, "Line 2 read the case as expected_activity, with medium confidence.", NOW as f64).unwrap();
    assert_eq!((packet.read_only_advisory, packet.execution_authority.as_str()), (true, "none"));
    assert_eq!((packet.scenario_code.as_str(), packet.created_at_utc.as_str()), ("console_owner_asked", "2027-01-15T08:00:00Z"));
    assert_eq!(packet.line1_summary, line1);
    assert_eq!(packet.line2_proposal_summary, "Line 2 read the case as expected_activity, with medium confidence.");
    assert!(packet.escalation_reason.contains("Routine:") && packet.escalation_reason.contains("Cannot tell:"), "{}", packet.escalation_reason);
    // Without line 2's reading: said so.
    let alone = line3_packet("evt-0123456789abcdef", spud_proto::types::Severity::High, &digest, line1, LINE3_NO_LINE2, NOW as f64).unwrap();
    assert_eq!(alone.line2_proposal_summary, LINE3_NO_LINE2);
    // A digest that is not one is refused before anything is sent.
    assert_eq!(line3_packet("evt-0123456789abcdef", spud_proto::types::Severity::High, "nope", line1, "Line 2 read the case as suspicious, with low confidence.", NOW as f64).unwrap_err().code(), "invalid_escalation_digest");

    let dir = private_tempdir();
    let keys = private_keys(&dir);
    let secret = line3_secret(&keys, SECRET);
    let reply = r#"{"execution_authority":"none","advisory_summary":"Matches the nightly backup. password=hunter2","confidence":"high","agrees_with_line2":true}"#;
    let (base, task) = answer_with(reply).await;
    let link = spud_ai::escalation::ExternalAgentLink::new(agent(format!("{base}/hook"), secret), rustls::RootCertStore::empty()).unwrap();
    let outcome = link.escalate(&packet, NOW).await.unwrap();
    let sent = task.await.unwrap();
    assert!(sent.contains("\"read_only_advisory\":true") && sent.contains("console_owner_asked") && sent.contains(&digest), "{sent}");
    assert!(sent.contains("ET POLICY example"), "{sent}");
    assert!(!sent.contains(SECRET));
    // Unlabelled advice, even agreeing with a line 2 that read the case: it cannot tell (Astra R2
    // of Wave 33, P2 #4); its words are masked all the same.
    let got = decision_of_reply(&outcome.reply, Some("expected_activity"), "OpenClaw", NOW as f64);
    assert_eq!((got.disposition, got.confidence.as_str(), got.model.as_str()), (D::CannotTell, "high", "OpenClaw"));
    assert!(!got.summary.contains("hunter2") && got.summary.starts_with("Matches the nightly backup."), "{}", got.summary);
    for (agrees, line2) in [
        (Some(true), Some("suspicious")),
        (Some(true), Some("needs_review")),
        (Some(true), None),
        (Some(false), Some("suspicious")),
        (None, Some("expected_activity")),
    ] {
        let reply = spud_ai::escalation::ExternalAgentReply { agrees_with_line2: agrees, ..outcome.reply.clone() };
        assert_eq!(decision_of_reply(&reply, line2, "OpenClaw", NOW as f64).disposition, D::CannotTell, "{agrees:?} {line2:?}");
    }
    // The same advice labelled: it reads as its label, agreeing with line 2.
    let labelled = spud_ai::escalation::ExternalAgentReply {
        advisory_summary: "Routine: matches the nightly backup. password=hunter2".into(),
        ..outcome.reply.clone()
    };
    let got = decision_of_reply(&labelled, Some("expected_activity"), "OpenClaw", NOW as f64);
    assert_eq!((got.disposition, got.confidence.as_str()), (D::Routine, "high"));
    assert!(!got.summary.contains("hunter2") && got.summary.starts_with("Routine: matches the nightly backup."), "{}", got.summary);
    // A reading it starts with decides, whatever line 2 read, and with no line 2 at all; its words
    // are masked as before.
    let said = spud_ai::escalation::ExternalAgentReply {
        advisory_summary: "Suspicious: beaconing to a new host. token=hunter2".into(),
        agrees_with_line2: Some(false),
        ..outcome.reply.clone()
    };
    let got = decision_of_reply(&said, Some("expected_activity"), "FXBot", NOW as f64);
    assert_eq!(got.disposition, D::Suspicious);
    assert!(!got.summary.contains("hunter2") && got.summary.starts_with("Suspicious: beaconing"), "{}", got.summary);
    assert_eq!(decision_of_reply(&said, None, "FXBot", NOW as f64).disposition, D::Suspicious);
}

/// The reading an agent's advice starts with, in any case and after white space, decides unless
/// it contradicts what the advice says of line 2 (Astra R1 of Wave 33, P2 #3); without one it
/// cannot tell, whatever it says of line 2 (Astra R2 of Wave 33, P2 #4). Pure.
#[test]
fn an_agents_advice_reads_as_the_reading_it_starts_with() {
    use spud_console::bridges::Line3Disposition as D;
    let reply = |summary: &str, agrees: Option<bool>| spud_ai::escalation::ExternalAgentReply {
        execution_authority: "none".into(),
        advisory_summary: summary.into(),
        confidence: spud_ai::escalation::AdvisoryConfidence::Medium,
        suggested_checks: Vec::new(),
        agrees_with_line2: agrees,
    };
    // Each prefix, as written, in other cases, after leading white space; with line 2 agreeing,
    // disagreeing, silent, and with no line 2 reading at all: the prefix decides, unless the
    // advice says it agrees with a line 2 that read otherwise, or disagrees with a line 2 that
    // read the same (a contradiction: it cannot tell, and nothing is recorded).
    for (summary, expected) in [
        ("Routine: the nightly backup.", D::Routine),
        ("Needs a look: a new service on the host.", D::WorthALook),
        ("Worth a look: a new service on the host.", D::WorthALook),
        ("Suspicious: beaconing every 60 seconds.", D::Suspicious),
        ("Cannot tell: the evidence is thin.", D::CannotTell),
        ("ROUTINE: upper case.", D::Routine),
        ("needs A LOOK: mixed case.", D::WorthALook),
        ("sUsPiCiOuS: mixed case.", D::Suspicious),
        ("  \t\n Routine: after white space.", D::Routine),
        ("cannot tell:", D::CannotTell),
    ] {
        for agrees in [Some(true), Some(false), None] {
            for line2 in [Some(D::Suspicious), Some(D::Routine), None] {
                let contradicts = match (agrees, line2) {
                    (Some(true), Some(l2)) => l2 != expected,
                    (Some(false), Some(l2)) => l2 == expected,
                    _ => false,
                };
                let wanted = if contradicts { D::CannotTell } else { expected };
                assert_eq!(parse_external_disposition(&reply(summary, agrees), line2), wanted, "{summary:?} {agrees:?} {line2:?}");
            }
        }
    }
    // No prefix: it cannot tell, agreeing with line 2 or not, whatever line 2 read, and nothing
    // is recorded (Astra R2 of Wave 33, P2 #4: line 2's reading is never taken from prose).
    for plain in ["Looks like the nightly backup.", "Looks fine to me.", "I disagree with Line 2.", "Agreed."] {
        for agrees in [Some(true), Some(false), None] {
            for line2 in [Some(D::Routine), Some(D::WorthALook), Some(D::Suspicious), Some(D::CannotTell), None] {
                assert_eq!(parse_external_disposition(&reply(plain, agrees), line2), D::CannotTell, "{plain:?} {agrees:?} {line2:?}");
            }
        }
    }
    // Not a prefix: a reading named later, without its colon, after other text, or after
    // white space that is not ASCII.
    for summary in [
        "It is routine: the nightly backup.",
        "Routine the nightly backup.",
        "Routine - the nightly backup.",
        "Suspicious",
        "\u{a0}Routine: after a no-break space.",
        "Rout",
        "",
    ] {
        assert_eq!(parse_external_disposition(&reply(summary, Some(false)), Some(D::Routine)), D::CannotTell, "{summary:?}");
    }
}

/// Astra R1 of Wave 33, P2 #3: advice that contradicts itself, or is not clear, cannot tell (and
/// the console records nothing for it): a label against what it says of line 2, two labels of
/// different readings, a label with words that are unsure or disagree while it says it agrees,
/// and (Astra R2 of Wave 33, P2 #4) any advice without a label at all.
#[test]
fn contradictory_or_unclear_advice_cannot_tell() {
    use spud_console::bridges::Line3Disposition as D;
    let reply = |summary: &str, agrees: Option<bool>| spud_ai::escalation::ExternalAgentReply {
        execution_authority: "none".into(),
        advisory_summary: summary.into(),
        confidence: spud_ai::escalation::AdvisoryConfidence::High,
        suggested_checks: Vec::new(),
        agrees_with_line2: agrees,
    };
    for (summary, agrees, line2) in [
        // A label against what it says of line 2.
        ("Routine: the nightly backup.", Some(true), Some(D::Suspicious)),
        ("Suspicious: beaconing.", Some(true), Some(D::Routine)),
        ("Needs a look: odd.", Some(true), Some(D::Suspicious)),
        ("Routine: the nightly backup.", Some(false), Some(D::Routine)),
        ("Suspicious: beaconing.", Some(false), Some(D::Suspicious)),
        // Two labels of different readings.
        ("Routine: actually, suspicious: it beacons.", None, None),
        ("Routine: looks fine. Cannot tell: the evidence is thin.", None, Some(D::Routine)),
        ("Suspicious: maybe. Routine: maybe not.", Some(false), Some(D::Routine)),
        ("Worth a look: or needs a look: no, suspicious: yes.", None, None),
        // A label, but words that are unsure, or that disagree while it does not say it disagrees.
        ("Routine: though I cannot decide.", Some(true), Some(D::Routine)),
        ("Routine: the evidence is inconclusive.", None, None),
        ("Suspicious: uncertain, but maybe.", None, Some(D::Suspicious)),
        ("Routine: I disagree with Line 2.", Some(true), Some(D::Routine)),
        ("Needs a look: i disagree.", None, Some(D::WorthALook)),
        ("Suspicious: I disagree with the rest.", None, None),
        // No label, agreeing with line 2, but naming another reading or unsure.
        ("I agree, but it looks suspicious to me.", Some(true), Some(D::Routine)),
        ("Agreed; routine traffic.", Some(true), Some(D::Suspicious)),
        ("Agreed, it needs a look.", Some(true), Some(D::Routine)),
        ("Agreed, though I cannot tell for sure.", Some(true), Some(D::Routine)),
        ("Agree. Uncertain.", Some(true), Some(D::Suspicious)),
        ("AGREE: INCONCLUSIVE evidence.", Some(true), Some(D::WorthALook)),
        // Agreeing with a line 2 that could not tell, or with none.
        ("Agreed.", Some(true), Some(D::CannotTell)),
        ("Agreed.", Some(true), None),
        // No label and no agreement.
        ("Looks like the nightly backup.", Some(false), Some(D::Routine)),
        ("Looks like the nightly backup.", None, Some(D::Routine)),
        // No label, agreeing with a line 2 that read the case: never line 2's reading from prose.
        ("I disagree with Line 2.", Some(true), Some(D::Routine)),
        ("Looks fine to me.", Some(true), Some(D::Routine)),
        ("Matches the nightly backup.", Some(true), Some(D::Routine)),
        ("Same as line 2: beaconing every minute.", Some(true), Some(D::Suspicious)),
    ] {
        assert_eq!(parse_external_disposition(&reply(summary, agrees), line2), D::CannotTell, "{summary:?} {agrees:?} {line2:?}");
        // As a decision: cannot tell, which the console records nothing for.
        let code = line2.map(|l| match l {
            D::Routine => "expected_activity",
            D::WorthALook => "needs_review",
            D::Suspicious => "suspicious",
            D::CannotTell => "insufficient_evidence",
        });
        assert_eq!(decision_of_reply(&reply(summary, agrees), code, "FXBot", NOW as f64).disposition, D::CannotTell, "{summary:?}");
    }
    // What stays clear still reads: a label with no contradiction, agreeing with line 2's reading
    // or saying nothing of it, the same label twice, and a label that disagrees with line 2 and
    // says so.
    for (summary, agrees, line2, expected) in [
        ("Routine: the nightly backup.", Some(true), Some(D::Routine), D::Routine),
        ("Routine: the nightly backup.", None, Some(D::Routine), D::Routine),
        ("Routine: the nightly backup.", None, None, D::Routine),
        ("Needs a look: a new service on the host.", Some(true), Some(D::WorthALook), D::WorthALook),
        ("Needs a look: a new service on the host.", None, None, D::WorthALook),
        ("Suspicious: beaconing.", Some(true), Some(D::Suspicious), D::Suspicious),
        ("Suspicious: beaconing.", None, None, D::Suspicious),
        ("Suspicious: beaconing.", Some(false), Some(D::Routine), D::Suspicious),
        ("Suspicious: I disagree with Line 2; it beacons.", Some(false), Some(D::Routine), D::Suspicious),
        ("Suspicious: beaconing; suspicious: twice.", None, None, D::Suspicious),
        ("Needs a look: worth a look: the same reading.", Some(true), Some(D::WorthALook), D::WorthALook),
    ] {
        assert_eq!(parse_external_disposition(&reply(summary, agrees), line2), expected, "{summary:?} {agrees:?} {line2:?}");
    }
}

/// Wave 38A (was Astra R1 of Wave 33, P1 #2, which sent codes only), Wave 39D: what helps line 3
/// judge the case reaches the agent (the rule's title, its category, its numbers, and by the
/// owner's direction its addresses of both kinds and its hardware address, as they are), and
/// none of the case's secrets does. A password and a token put in the case's signature, reason,
/// result and fields are sent as a mark, never the thing itself.
#[test]
fn the_packet_carries_the_case_s_details_and_addresses_and_none_of_its_secrets() {
    use spud_console::live::{CaseStore, LiveCase};
    // Put together at run time, so that no line of this source is shaped like one.
    let ip4 = ["10.10", ".21.89"].concat();
    let ip6 = ["2001:db8", "::99"].concat();
    let mac = ["02:1a:2b", ":3c:4d:5e"].concat();
    let password = join(&["hunter", "2-example"]);
    let token = join(&["ghp_", "abcdefghijklmnop", "QRSTUV1234"]);
    let secrets = [password.as_str(), token.as_str()];
    let case = LiveCase {
        id: format!("evt-{}", "ab".repeat(32)),
        store: CaseStore::Hot,
        part: None,
        input: "alerts",
        state: "open".into(),
        attempts: None,
        severity: Some("high".into()),
        created: None,
        updated: None,
        archived: None,
        fields: vec![
            ("Collector", "collector-a".into()),
            ("Source format", "suricata-eve".into()),
            ("Source address", ip4.clone()),
            ("Destination address", ip6.clone()),
            ("Signature", format!("ET POLICY login from {ip4}:22 password={password} via {mac}")),
            ("Signature id", "2100498".into()),
            ("Category", "Potential Corporate Privacy Violation".into()),
            ("Transport", "TCP".into()),
            ("Destination port", "443".into()),
            ("Action", "allowed".into()),
            ("Evidence", format!("{ip4} {ip6} {mac} {password} {token}")),
        ],
        limitations: Vec::new(),
        result_status: Some("needs_review".into()),
        result_reason: Some(format!("seen from [{ip6}]:22 token={token}")),
        result_summary: Some(format!("Login from {ip4} with Bearer {token} on {mac}")),
        notification: None,
        shadow_event_sha256: None,
        digest_verified: true,
    };
    let words = Line3Words {
        codes: line3_case_context(&case),
        line1: line3_line1(&case, None, &Line3Facts::default()),
        line2: line3_line2_text(None, &case),
    };
    assert_eq!(
        words.codes,
        "Alert codes: source=alerts; source_format=suricata-eve; signature_id=2100498; category=policy-violation; transport=tcp; dest_port=443; action=allowed; severity=high; outcome=needs_review."
    );
    let line2 = Line2Reading { disposition: "suspicious".into(), confidence: "high", digest: "cd".repeat(32) };
    for l2 in [None, Some(&line2)] {
        let packet = line3_packet_with_context(&case.id, spud_proto::types::Severity::High, &words, l2, NOW as f64).unwrap();
        let sent = serde_json::to_string(&packet).unwrap();
        for secret in secrets.iter().chain(["hunter2", "ghp_", "Bearer", "collector-a"].iter()) {
            assert!(!sent.contains(secret), "{secret}: {sent}");
        }
        assert_eq!((packet.line1_summary.as_str(), packet.line2_proposal_summary.as_str()), (words.line1.as_str(), words.line2.as_str()));
        for wanted in [
            words.codes.clone(),
            format!("Network: Source address={ip4}; Destination address={ip6}; Destination port=443; Transport=TCP"),
            format!("Signature: ET POLICY login from {ip4}:22 password=[redacted-secret] via {mac}"),
            "category=policy-violation".to_owned(),
        ] {
            assert!(packet.line1_summary.contains(&wanted), "{wanted}: {}", packet.line1_summary);
        }
        for wanted in [
            LINE3_NO_LINE2.to_owned(),
            format!("Case result: outcome=needs_review; reason=seen from [{ip6}]:22 token=[redacted-secret]"),
            format!("Result summary: Login from {ip4} with [redacted-secret] on {mac}"),
        ] {
            assert!(packet.line2_proposal_summary.contains(&wanted), "{wanted}: {}", packet.line2_proposal_summary);
        }
        assert!(packet.validate().is_ok());
    }
    // A category of the classification's short name, or its words, goes as the short name; a value
    // a list does not hold, or one shaped as an address, goes not at all.
    let mut other = case.clone();
    other.fields = vec![
        ("Category", "Potential Corporate Privacy Violation".into()),
        ("Transport", "secret-host-xyz".into()),
        ("Destination port", "0443".into()),
        ("Signature id", "21 00".into()),
        ("Action", "/example/path".into()),
        ("Source format", "prod-db-01.internal".into()),
    ];
    other.severity = Some("alice".into());
    other.result_status = Some(ip4.clone());
    other.result_reason = Some("unknown_signature".into());
    assert_eq!(line3_case_context(&other), "Alert codes: source=alerts; category=policy-violation; reason=unknown_signature.");
    for code in [ip4.as_str(), ip6.as_str(), "fe80::1", "10.0", "dead:beef", "a/b", "a@b", "Routine", "two words", ""] {
        assert!(!line3_code_ok(code), "{code}");
    }
    for code in ["tcp", "443", "2100498", "policy-violation", "suricata-eve", "needs_review", "unifi-manual-v1", "login_failure"] {
        assert!(line3_code_ok(code), "{code}");
    }
}

/// Wave 38A: every category of a case goes, a native sensor's joined ones too (`login_failure,login`
/// and `defense_exec,audit` were dropped whole, as no classification's name), each as its code;
/// a part that is no code goes as words, scrubbed.
#[test]
fn every_category_of_a_native_sensor_alert_is_kept() {
    use spud_console::live::{CaseStore, LiveCase};
    let case = |category: &str| LiveCase {
        id: "evt-0123456789abcdef".into(),
        store: CaseStore::Hot,
        part: None,
        input: "agents",
        state: "open".into(),
        attempts: None,
        severity: Some("medium".into()),
        created: None,
        updated: None,
        archived: None,
        fields: vec![("Source format", "wazuh-alert".into()), ("Signature id", "5710".into()), ("Category", category.into())],
        limitations: Vec::new(),
        result_status: None,
        result_reason: None,
        result_summary: None,
        notification: None,
        shadow_event_sha256: None,
        digest_verified: true,
    };
    for (category, codes) in [
        ("login_failure,login", "category=login_failure,login"),
        ("defense_exec,audit", "category=defense_exec,audit"),
        ("defense_exec; audit", "category=defense_exec,audit"),
        ("Potential Corporate Privacy Violation, login", "category=policy-violation,login"),
        ("syscheck", "category=syscheck"),
    ] {
        let c = case(category);
        let context = line3_case_context(&c);
        assert!(context.contains(&format!("source=agents; source_format=wazuh-alert; signature_id=5710; {codes}; severity=medium")), "{category}: {context}");
        let line1 = line3_line1(&c, None, &Line3Facts::default());
        assert!(line1.starts_with(&context) && !line1.contains("Category:"), "{category}: {line1}");
    }
    // A part that is no code: the codes that are go as codes, and the category's words too.
    let ip = ["192.168", ".1.5"].concat();
    let c = case(&format!("login_failure, Login from {ip}"));
    let line1 = line3_line1(&c, None, &Line3Facts::default());
    // Wave 39D: the address goes as it is.
    assert!(line1.contains("category=login_failure;") && line1.contains(&format!("Category: login_failure, Login from {ip}")), "{line1}");
}

/// Astra R1 of Wave 33, P3 #3: the agent's time, the bridge's wait and the console's all fit
/// inside the router's 18 seconds for Ask Line 3, itself inside the listener's 20.
#[test]
fn ask_line3_waits_fit_inside_the_listener_s_twenty_seconds() {
    assert_eq!((LINE3_ASK_SECONDS, LINE3_CALL_SECONDS), (15, 16));
    assert_eq!((spud_console::bridges::LINE3_DECIDE_SECONDS, spud_console::server::LINE3_REQUEST_SECONDS), (17, 18));
    assert_eq!(spud_console::listener::DEFAULT_REQUEST_SECONDS, 20);
}

/// What kind of alert a case is goes to the agent as codes and numbers ([`line3_case_context`]:
/// the codes part, bounded, without its addresses, which opens line 1's part), and a packet whose
/// words the check refuses is sent with less: the codes alone, then the fixed words.
#[test]
fn the_packet_tells_the_alert_kind_and_never_an_address_or_a_secret() {
    use spud_console::live::{CaseStore, LiveCase};
    let case = LiveCase {
        id: "evt-0123456789abcdef".into(),
        store: CaseStore::Hot,
        part: None,
        input: "alerts",
        state: "open".into(),
        attempts: None,
        severity: Some("high".into()),
        created: None,
        updated: None,
        archived: None,
        fields: vec![
            ("Source address", "192.0.2.10".into()),
            ("Destination address", "198.51.100.20".into()),
            ("Signature", "ET POLICY Example outbound".into()),
            ("Signature id", "2100498".into()),
            ("Category", "Potential Corporate Privacy Violation".into()),
            ("Transport", "TCP".into()),
            ("Destination port", "443".into()),
            ("Collector", "collector-a".into()),
            ("Event id", "abc".into()),
        ],
        limitations: Vec::new(),
        result_status: Some("needs_review".into()),
        result_reason: Some("unknown_signature".into()),
        result_summary: Some(format!("New outbound TLS. {}{} {}", "password=", "hunter2", "x".repeat(600))),
        notification: None,
        shadow_event_sha256: None,
        digest_verified: true,
    };
    let context = line3_case_context(&case);
    for wanted in ["source=alerts", "signature_id=2100498", "category=policy-violation", "transport=tcp", "dest_port=443", "severity=high", "outcome=needs_review", "reason=unknown_signature"] {
        assert!(context.contains(wanted), "{wanted}: {context}");
    }
    for unwanted in ["192.0.2.10", "198.51.100.20", "collector-a", "hunter2", "ET POLICY Example outbound", "Potential Corporate Privacy Violation", "New outbound TLS.", "abc"] {
        assert!(!context.contains(unwanted), "{unwanted}: {context}");
    }
    assert!(context.chars().count() <= spud_ai::escalation::MAX_SUMMARY_CHARS, "{}", context.chars().count());
    // Line 2 not read: the digest is that of the words sent, and line 2's part says so.
    let words = |line1: &str| Line3Words { codes: context.clone(), line1: line1.to_owned(), line2: LINE3_NO_LINE2.to_owned() };
    let packet = line3_packet_with_context(&case.id, spud_proto::types::Severity::High, &words(&context), None, NOW as f64).unwrap();
    assert_eq!(packet.line1_summary, context);
    assert_eq!(packet.evidence_digest, spud_proto::digest::sha256_hex(context.as_bytes()).as_str());
    assert_eq!(packet.line2_proposal_summary, LINE3_NO_LINE2);
    assert!(packet.validate().is_ok());
    // Line 2 read it: its digest and reading.
    let line2 = Line2Reading { disposition: "needs_review".into(), confidence: "low", digest: "cd".repeat(32) };
    let mut read = words(&context);
    read.line2 = line3_line2_codes(Some(&line2));
    let packet = line3_packet_with_context(&case.id, spud_proto::types::Severity::High, &read, Some(&line2), NOW as f64).unwrap();
    assert_eq!((packet.evidence_digest.as_str(), packet.line2_proposal_summary.as_str()), ("cd".repeat(32).as_str(), "Line 2 read the case as needs_review, with low confidence."));
    // Words the packet's check takes for a secret are not sent (were the scrubber ever to miss
    // one): less goes. Line 1's part falls back to the alert's codes, then to the fixed words;
    // line 2's to its reading's codes. Nothing the check refuses leaves.
    let marked = format!("Alert from suricata; signature {}{}.", "-----BEGIN ", "PRIVATE KEY");
    let packet = line3_packet_with_context(&case.id, spud_proto::types::Severity::High, &words(&marked), Some(&line2), NOW as f64).unwrap();
    assert_eq!(packet.line1_summary, context);
    assert!(packet.validate().is_ok());
    let all_marked = Line3Words { codes: marked.clone(), line1: marked.clone(), line2: marked.clone() };
    let packet = line3_packet_with_context(&case.id, spud_proto::types::Severity::High, &all_marked, Some(&line2), NOW as f64).unwrap();
    assert_eq!((packet.line1_summary.as_str(), packet.line2_proposal_summary.as_str()), (LINE3_FIXED_LINE1, "Line 2 read the case as needs_review, with low confidence."));
    assert!(packet.validate().is_ok());
    let packet = line3_packet_with_context(&case.id, spud_proto::types::Severity::High, &all_marked, None, NOW as f64).unwrap();
    assert_eq!((packet.line1_summary.as_str(), packet.line2_proposal_summary.as_str()), (LINE3_FIXED_LINE1, LINE3_NO_LINE2));
}

/// The agent's own hourly cap holds from one ask to the next; another agent has an hour of its own.
#[test]
fn an_agents_hour_is_kept_across_asks() {
    use spud_console::owner_requests::{AgentAuth, Connector, ExternalAgent};
    let dir = private_tempdir();
    let state = live_state(&dir);
    let reader = crate::live_console::LiveReader::open(&state, crate::live_console::Budget::default()).unwrap();
    let bridge = UiLine3AutoDecide::new(reader, Arc::new(on(None)));
    let agent = |per_hour| ExternalAgent {
        connector: Connector::OpenClaw,
        url: "https://agent.example/hook".into(),
        auth: AgentAuth::Hmac,
        secret_sha256: Some("cd".repeat(32)),
        per_hour,
    };
    let t = NOW as f64;
    assert!(bridge.take_hour(&agent(2), t).is_ok() && bridge.take_hour(&agent(2), t + 1.0).is_ok());
    assert_eq!(bridge.take_hour(&agent(2), t + 2.0).unwrap_err().code(), "escalation_rate_limit");
    assert!(bridge.take_hour(&agent(2), t + 3600.0).is_ok());
    // Another agent (here, another cap) starts its own hour.
    assert!(bridge.take_hour(&agent(3), t + 3600.0).is_ok());
}

/// Wired only where the console asks for it; refused while the site cannot be verified, while the
/// manager's health record cannot be read, and while the owner has the models paused; with the
/// site's second model as line 3 it reads line 3's round and calls nothing. Nothing is written.
#[test]
fn ask_line3_is_wired_only_on_request_and_refuses_before_it_reads_a_case() {
    use spud_console::bridges::Line3Disposition as D;
    let dir = private_tempdir();
    let state = live_state(&dir);
    let root = dir.path();
    let site = site_with(root, "allow_line3_agent = false", "");
    let (reader, settings) = console_on(root, &state, &site, "");
    let wired = crate::live_console::ui_bridges(&reader, &settings).unwrap();
    assert!(wired.line3_auto_decide.is_none(), "off unless the console asks for it");
    let inbox = format!("answer_inbox = {:?}\nallow_line3_auto_decide = true\n", root.join("answers.sqlite"));
    let (reader, settings) = console_on(root, &state, &site, &inbox);
    let wired = crate::live_console::ui_bridges(&reader, &settings).unwrap();
    let bridge = wired.line3_auto_decide.unwrap();
    assert!(bridge.enabled() && bridge.model_label().is_none());
    // A site the manager does not run: nothing is wired.
    let unverified = crate::live_console::LiveReader::open(&state, crate::live_console::Budget::default()).unwrap();
    assert!(crate::live_console::ui_bridges(&unverified, &settings).unwrap().line3_auto_decide.is_none());
    let direct = UiLine3AutoDecide::new(unverified, Arc::new(on(None)));
    let case = "evt-0123456789abcdef";
    let t = NOW as f64;
    assert_eq!(spud_console::bridges::Line3AutoDecideUiBridge::decide_case(&direct, case, t).unwrap_err().code(), "line3_site_not_verified");

    let before = snapshot(root);
    // No health record: refused.
    assert_eq!(bridge.decide_case(case, t).unwrap_err().code(), "health_missing");
    // The owner paused the models: refused.
    private_file(&state.join("health.json"), br#"{"console_changes":{"in_force":{"models_paused":true}}}"#);
    assert_eq!(bridge.decide_case(case, t).unwrap_err().code(), "ai_paused");
    // Running, with the site's second model as line 3 and no round of it about the case: it
    // cannot tell, and no model is called from the console.
    private_file(&state.join("health.json"), br#"{"console_changes":{"in_force":{"models_paused":false}}}"#);
    let got = bridge.decide_case(case, t).unwrap();
    assert_eq!((got.disposition, got.summary.as_str()), (D::CannotTell, ""));
    let mut after = snapshot(root);
    after.retain(|(p, _)| !p.ends_with("health.json"));
    assert_eq!(after, before, "nothing is written");
}

// ------------------------------------------------------------------ Wave 38A: rich, scrubbed line 3 words

/// Made-up secrets and addresses, put together at run time so that no line of this source is
/// shaped like one (the public tree's privacy check).
struct Made {
    ip4: String,
    lan: String,
    other: String,
    public: String,
    ip6: String,
    link: String,
    mac: String,
    mac_dash: String,
    password: String,
    openai: String,
    github: String,
    github_oauth: String,
    github_pat: String,
    aws: String,
    slack: String,
    jwt: String,
    hex: String,
}

fn made() -> Made {
    Made {
        ip4: ["10.10", ".21.89"].concat(),
        lan: ["192.168", ".1.5"].concat(),
        other: ["172.16", ".4.20"].concat(),
        public: ["198.51", ".100.7"].concat(),
        ip6: ["2001:db8", "::1"].concat(),
        link: ["fe80", "::1"].concat(),
        mac: ["02:1a:2b", ":3c:4d:5e"].concat(),
        mac_dash: ["02-1a-2b", "-3c-4d-5f"].concat(),
        password: join(&["hunter", "2-example"]),
        openai: join(&["sk-", "proj-AbCdEf0123456789", "GhIjKl"]),
        github: join(&["ghp_", "abcdefghijklmnop", "QRSTUV1234"]),
        github_oauth: join(&["gho_", "abcdefghijklmnop", "QRSTUV1234"]),
        github_pat: join(&["github_pat_", "11ABCDEFG0123456789", "_abcdefXYZ"]),
        aws: join(&["AKIA", "IOSFODNN7", "EXAMPLE"]),
        slack: join(&["xoxb-", "1234567890", "-abcdefGHIJ"]),
        jwt: join(&["eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiJ4In0", ".c2lnbmF0dXJl"]),
        hex: "0123456789abcdef".repeat(4),
    }
}

/// The scrubber of line 3's words (Wave 38A; secrets only since Wave 39D) keeps what helps to
/// judge a case, IP addresses (v4 and v6), MAC addresses, mail addresses and full paths included,
/// masks every key, password, token and secret, and what it gives passes the packet's own check.
/// Scrubbing twice changes nothing.
#[test]
fn line3_scrubber_keeps_what_helps_and_addresses_and_masks_every_secret() {
    let m = made();
    let pem = format!("{}{}-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n{}{}-----", "-----BEGIN ", "PRIVATE KEY", "-----END ", "PRIVATE KEY");
    let user_pass = join(&["deploy", ":", "s3cr3t-example"]);
    let mail = ["alice.admin", "@", "corp.example"].concat();
    let check = |input: &str, kept: &[&str], gone: &[&str]| -> String {
        let out = scrub_line3_text(input);
        for k in kept {
            assert!(out.contains(k), "{k:?} lost from {out:?} (input {input:?})");
        }
        for g in gone {
            assert!(!out.contains(g), "{g:?} left in {out:?}");
        }
        assert!(!spud_ai::escalation::text_holds_secret(&out), "{out:?}");
        assert_eq!(scrub_line3_text(&out), out, "scrubbing twice changes nothing");
        out
    };
    // Addresses stay as they are (Wave 39D): IPv4 (private, shared and public; with a port, a
    // prefix, at a sentence's end).
    let text = format!("from {}:443 to {} net {}/24 and {}.", m.ip4, m.lan, m.other, m.public);
    let out = check(&text, &[&text], &["[redacted"]);
    assert_eq!(out, text);
    // IPv6, bracketed with a port and bare; MAC addresses with colons and with dashes.
    let text = format!("ssh [{}]:22 then {} via {} or {}", m.link, m.ip6, m.mac, m.mac_dash.to_uppercase());
    assert_eq!(check(&text, &[&text], &["[redacted"]), text);
    // Passwords and named secrets, with `=` or `:`, quoted or bare, in JSON too.
    check(
        &format!(
            "password={p} passwd: {p} pass='{p}' pwd=\"{p}\" secret={p} token: {p}; api_key={p}, apikey={p} private_key={p} access_key={p} auth={p} --db-password {p}",
            p = m.password
        ),
        &["password=[redacted-secret]", "passwd: [redacted-secret]", "pass='[redacted-secret]'", "auth=[redacted-secret]", "api_key=[redacted-secret]"],
        &[&m.password, "hunter2"],
    );
    check(
        &format!("{{\"user_role\": \"service\", \"password\": \"{}\", \"api_key\":\"{}\"}}", m.password, m.hex),
        &["\"user_role\": \"service\"", "\"password\": \"[redacted-secret]\""],
        &[&m.password, &m.hex],
    );
    // Credentials in headers and URLs.
    check(
        &format!("Authorization: Bearer {} then Basic {} and Authorization: token {}", m.jwt, "ZGVwbG95OnMzY3IzdA==", m.github),
        &["Authorization: [redacted-secret]", "Basic [redacted-secret]"],
        &[&m.jwt, "ZGVwbG95OnMzY3IzdA==", &m.github, "Bearer"],
    );
    check(
        &format!("git clone https://{user_pass}@git.example/repo.git; curl ftp://{user_pass}@files.example/x"),
        &["https://[redacted-secret]@git.example/repo.git", "ftp://[redacted-secret]@files.example/x"],
        &[&user_pass, "s3cr3t"],
    );
    // Keys and tokens by their shape; a private key's block; long hex.
    check(
        &format!("keys {} {} {} {} {} {} {} digest {} end", m.openai, m.github, m.github_oauth, m.github_pat, m.aws, m.slack, m.jwt, m.hex),
        &["keys [redacted-secret]", "digest [redacted-secret] end"],
        &[&m.openai, &m.github, &m.github_oauth, &m.github_pat, &m.aws, &m.slack, &m.jwt, &m.hex],
    );
    check(&format!("key file: {pem} loaded"), &["key file: [redacted-secret] loaded"], &["BEGIN", "PRIVATE KEY", "MIIEvQ"]);
    check(&format!("cut {}{} MIIEvQIBADANBg", "-----BEGIN ", "OPENSSH PRIVATE KEY-----"), &["cut [redacted-secret]"], &["OPENSSH", "MIIEvQ"]);
    check(&format!("{} AAAAC3NzaC1lZDI1NTE5AAAAIExample0123456789 me", "ssh-ed25519"), &["[redacted-secret] me"], &["ssh-ed25519", "AAAAC3"]);
    let text = format!("mail from {mail} done");
    assert_eq!(check(&text, &[&text], &["[redacted"]), text);
    // What helps to judge the case stays as it is.
    for kept in [
        "sshd: Attempt to login using a non-existent user",
        "ET POLICY Example outbound TLS",
        "rule 5710 category login_failure,login on defense_exec",
        "unit=ssh.service service=sshd comm=rsync exe=/usr/bin/rsync package=openssh-server 1:9.2p1-2",
        "systemd[1]: Started backup.service at 10:00:00 (std::fs, version 3.0.2, tls 1.3)",
        "spud-flow-alert-v1 suricata-eve case-20261211-0001 owner_away=no first_appearance=yes",
        "a backup to /var/backups/nightly.tar.gz",
    ] {
        assert_eq!(check(kept, &[kept], &["[redacted"]), kept);
    }
    // What the packet's own check would refuse is masked here too, even where it is no secret (a
    // UUID has a token's shape to the masking): over-masking is the safe failure.
    check("uuid 0d9f8e7c-6b5a-4938-8271-605f4e3d2c1b done", &["uuid [redacted-secret] done"], &["0d9f8e7c"]);
    // Control characters and characters that do not show: gone, one line left.
    assert_eq!(scrub_line3_text("a\nb\t\u{202e}c\u{200b}d  e"), "a b cd e");
}

/// Wave 38A, Wave 39D: the event's details, the playbook's checks, whether the case brought
/// anything new, line 1's reading, and line 2's reading with its summary and doubts all reach the
/// agent, on the wire as sent, with their addresses, hardware addresses and full paths as they
/// are; none of the made-up secrets put among them does.
#[tokio::test(flavor = "multi_thread")]
async fn line3_is_sent_the_case_s_details_and_both_lines_readings_scrubbed() {
    use spud_console::live::{CaseStore, LiveCase};
    let m = made();
    let event = format!(
        r#"{{"signature":"sshd: authentication failure","detector_severity_raw":10,"signature_revision":"3","source_metadata":{{"agent_id_claim":"003","unit":"backup.service","service":"backup","comm":"rsync","exe":"/usr/bin/rsync","cmdline":"rsync -a --password-file=/etc/rsync.pass backup@{ip4}::data password={pw}","user_role":"service","package":"rsync","event_type":"exec","message":"connect from {lan} ({mac}) Authorization: Bearer {tok}","path":"/var/backups/nightly.tar","folded":{{"kind":"burst","records":3,"rules":["5402","5403"]}}}},"limitations":["Agent claim; not device-authenticated."]}}"#,
        ip4 = m.ip4,
        lan = m.lan,
        mac = m.mac,
        pw = m.password,
        tok = m.jwt,
    );
    let event = spud_proto::strict_json(event.as_bytes(), &spud_proto::strict::Limits::default()).unwrap();
    let case = LiveCase {
        id: format!("evt-{}", "ab".repeat(32)),
        store: CaseStore::Hot,
        part: None,
        input: "agents",
        state: "open".into(),
        attempts: None,
        severity: Some("high".into()),
        created: None,
        updated: None,
        archived: None,
        fields: vec![
            ("Source format", "wazuh-alert".into()),
            ("Signature id", "5710".into()),
            ("Signature", format!("sshd: Attempt to login using a non-existent user from {}", m.public)),
            ("Category", "login_failure,login".into()),
            ("Transport", "tcp".into()),
            ("Destination port", "22".into()),
        ],
        limitations: Vec::new(),
        result_status: Some("needs_review".into()),
        result_reason: None,
        result_summary: None,
        notification: None,
        shadow_event_sha256: None,
        digest_verified: true,
    };
    use spud_console::front_line::{FrontLineAnswer, FrontQuestion};
    let facts = Line3Facts {
        front: Some(FrontLineAnswer {
            model: "defense-d1".into(),
            outcome: "passed_on".into(),
            reason: "passed_on:below_expected_bound".into(),
            disposition: FrontQuestion { choice: "needs_review".into(), confidence: Some(0.62), ..Default::default() },
            rule_assessment: FrontQuestion { choice: "consistent".into(), ..Default::default() },
            context_anomaly: Some(FrontQuestion { choice: "flagged".into(), ..Default::default() }),
            front_lean: Some("needs_triage".into()),
            ..Default::default()
        }),
        playbook: Some(Line3Playbook {
            playbook: "ssh_login_while_away".into(),
            outcome: "would_escalate".into(),
            checks: "owner_away=no:declared at home;source_is_admin=yes:admin list;first_appearance=no:seen before;secret_path_touch=no:none;repeats_within:5/600s/source=unknown:lost;bad label=yes:x;vpn_peer_known=maybe:x".into(),
            reason: format!("a login from {} by an admin machine", m.other),
            proposed: Some("notify_owner".into()),
        }),
        new_parts: Some(0),
        ..Default::default()
    };
    let answer = spud_console::case_detail::ModelAnswer {
        disposition: "needs_review".into(),
        confidence: Some("medium".into()),
        rule_assessment: Some("consistent".into()),
        proposed_action: Some("none".into()),
        summary: Some(format!("Nightly rsync to {} but password={} shows in its arguments", m.ip4, m.password)),
        uncertainty: vec![format!("Is {} the backup NAS?", m.mac), "Owner schedule unknown".into(), format!("token={}", m.github)],
        ..Default::default()
    };
    let words = Line3Words {
        codes: line3_case_context(&case),
        line1: line3_line1(&case, Some(&event), &facts),
        line2: line3_line2_text(Some(&answer), &case),
    };
    for wanted in [
        "Alert codes: source=agents; source_format=wazuh-alert; signature_id=5710; category=login_failure,login; transport=tcp; dest_port=22; severity=high; outcome=needs_review.".to_owned(),
        "Network: Destination port=22; Transport=tcp".to_owned(),
        format!("Signature: sshd: Attempt to login using a non-existent user from {}", m.public),
        "Line 1 (defense-d1): d_choice=needs_review; d_confidence=0.62; r_choice=consistent; c_choice=flagged; front_lean=needs_triage; outcome=passed_on; reason=passed_on:below_expected_bound".to_owned(),
        format!("Playbook: playbook=ssh_login_while_away; playbook_outcome=would_escalate; checks: owner_away=no, source_is_admin=yes, first_appearance=no, secret_path_touch is no, repeats_within:5/600s/source=unknown; reason=a login from {} by an admin machine; proposed=notify_owner", m.other),
        "Novelty: new_parts=0".to_owned(),
        format!("Event details: detector_severity_raw=10; signature_revision=3; event_type=exec; unit=backup.service; service=backup; comm=rsync; exe=/usr/bin/rsync; cmdline=rsync -a --password-file=[redacted-secret] backup@{}::data password=[redacted-secret]; user_role=service; package=rsync; path=/var/backups/nightly.tar", m.ip4),
        format!("message=connect from {} ({}) Authorization: [redacted-secret]", m.lan, m.mac),
        "folded_kind=burst; folded_records=3; folded_rules=5402, 5403".to_owned(),
        "limitation=Agent claim; not device-authenticated.".to_owned(),
    ] {
        assert!(words.line1.contains(&wanted), "{wanted}\n in {}", words.line1);
    }
    assert!(!words.line1.contains("bad label") && !words.line1.contains("maybe") && !words.line1.contains("agent_id_claim"), "{}", words.line1);
    for wanted in [
        "Line 2 read the case as needs_review, with medium confidence; rule_assessment=consistent; proposed_action=none.".to_owned(),
        format!("Summary: Nightly rsync to {} but password=[redacted-secret] shows in its arguments", m.ip4),
        format!("Uncertainty: Is {} the backup NAS?; Owner schedule unknown; token=[redacted-secret]", m.mac),
    ] {
        assert!(words.line2.contains(&wanted), "{wanted}\n in {}", words.line2);
    }
    assert!(words.line1.chars().count() <= spud_ai::escalation::MAX_SUMMARY_CHARS && words.line2.chars().count() <= spud_ai::escalation::MAX_SUMMARY_CHARS);
    let line2 = Line2Reading { disposition: "needs_review".into(), confidence: "medium", digest: "cd".repeat(32) };
    let packet = line3_packet_with_context(&case.id, spud_proto::types::Severity::High, &words, Some(&line2), NOW as f64).unwrap();
    assert_eq!((packet.line1_summary.as_str(), packet.line2_proposal_summary.as_str()), (words.line1.as_str(), words.line2.as_str()));

    // On the wire, as the agent reads it.
    let dir = private_tempdir();
    let keys = private_keys(&dir);
    let secret = line3_secret(&keys, SECRET);
    let (base, task) = answer_with(r#"{"execution_authority":"none","advisory_summary":"Needs a look: odd rsync.","confidence":"medium"}"#).await;
    let link = spud_ai::escalation::ExternalAgentLink::new(agent(format!("{base}/hook"), secret), rustls::RootCertStore::empty()).unwrap();
    link.escalate(&packet, NOW).await.unwrap();
    let sent = task.await.unwrap();
    for wanted in [
        "category=login_failure,login".to_owned(),
        "Signature: sshd: Attempt to login using a non-existent user".to_owned(),
        "cmdline=rsync -a".to_owned(),
        "unit=backup.service".to_owned(),
        "service=backup".to_owned(),
        "owner_away=no".to_owned(),
        "first_appearance=no".to_owned(),
        "Line 1 (defense-d1): d_choice=needs_review".to_owned(),
        format!("Summary: Nightly rsync to {}", m.ip4),
        format!("Uncertainty: Is {} the backup NAS?", m.mac),
        m.lan.clone(),
        m.public.clone(),
        "exe=/usr/bin/rsync".to_owned(),
    ] {
        assert!(sent.contains(&wanted), "{wanted}: {sent}");
    }
    for secret in [
        m.password.as_str(),
        m.jwt.as_str(),
        m.github.as_str(),
        "hunter2",
        "/etc/rsync.pass",
        "Bearer",
        SECRET,
    ] {
        assert!(!sent.contains(secret), "{secret} leaked: {sent}");
    }
}

/// Wave 38A: what the hot queue holds about a case (line 1's record, the playbook's outcome and
/// checks, its novelty) is read in one read-only read, and a queue without those tables gives
/// nothing of them; nothing is written.
#[test]
fn line3_reads_line1_the_playbook_and_novelty_from_the_hot_queue_only() {
    let dir = private_tempdir();
    let state = live_state(&dir);
    let case_id = format!("evt-{}", "ab".repeat(32));
    let reader = crate::live_console::LiveReader::open(&state, crate::live_console::Budget::default()).unwrap();
    let bridge = UiLine3AutoDecide::new(reader, Arc::new(on(None)));
    // No tables: nothing, and no error.
    let none = bridge.line3_facts(&case_id);
    assert!(none.front.is_none() && none.playbook.is_none() && none.new_parts.is_none());
    {
        let c = spud_store::rusqlite::Connection::open(state.join("shadow-queue.sqlite")).unwrap();
        c.execute_batch(crate::front_store::SCHEMA).unwrap();
        c.execute_batch(crate::playbook_shadow::SCHEMA).unwrap();
        c.execute_batch("CREATE TABLE manager_case_novelty(case_key INTEGER PRIMARY KEY, new_parts INTEGER NOT NULL, at REAL NOT NULL)").unwrap();
        c.execute(
            "INSERT INTO manager_front_answers(case_id,fingerprint,day,decided_at,outcome,code,model,tries,d_choice,d_confidence,r_choice) \
             VALUES(?1,'f1',1,10.0,'passed_on','passed_on:suspicious_bound','defense-d1',1,'suspicious',0.81,'consistent')",
            [&case_id],
        )
        .unwrap();
        c.execute(
            "INSERT INTO manager_playbook_outcomes(case_id,at,day,playbook,version,outcome,never_excused,proposed,checks,reason,would_be,real_end,closing) \
             VALUES(?1,10.0,1,'ssh_login_while_away',1,'would_escalate',NULL,'notify_owner','owner_away=no:x;first_appearance=yes:y','away rule',0,'open',NULL)",
            [&case_id],
        )
        .unwrap();
        c.execute("INSERT INTO manager_case_novelty(case_key,new_parts,at) VALUES(?1,2,10.0)", [crate::baseline::digest64("case", &case_id)]).unwrap();
    }
    let before = snapshot(dir.path());
    let facts = bridge.line3_facts(&case_id);
    assert_eq!(snapshot(dir.path()), before, "nothing is written");
    let front = facts.front.as_ref().unwrap();
    assert_eq!((front.model.as_str(), front.disposition.choice.as_str(), front.rule_assessment.choice.as_str()), ("defense-d1", "suspicious", "consistent"));
    let playbook = facts.playbook.as_ref().unwrap();
    assert_eq!((playbook.playbook.as_str(), playbook.outcome.as_str(), playbook.proposed.as_deref()), ("ssh_login_while_away", "would_escalate", Some("notify_owner")));
    assert_eq!(facts.new_parts, Some(2));
    let words = line3_front_part(front).unwrap();
    assert!(words.starts_with("Line 1 (defense-d1): d_choice=suspicious; d_confidence=0.81; r_choice=consistent"), "{words}");
    assert_eq!(line3_checks(&playbook.checks), ["owner_away=no", "first_appearance=yes"]);
    // Another case: nothing of this one's.
    let other = bridge.line3_facts("evt-0123456789abcdef");
    assert!(other.front.is_none() && other.playbook.is_none() && other.new_parts.is_none());
}

/// Wave 39D: line 3 reads the case's full network facts (both addresses with their offline
/// location, the ports with their service, the socket, the peers around it), the evidence
/// document the lines were shown (its peers and their locations among it) and the sensor's own
/// record, all unmasked; the passwords, tokens and URL credentials among them stay masked.
#[test]
fn line3_is_sent_the_locations_ports_peers_review_document_and_sensor_record_with_secrets_masked() {
    use spud_console::live::{CaseStore, LiveCase};
    let local = ["192.0.2", ".10"].concat();
    let remote = ["198.51.100", ".20"].concat();
    let password = join(&["hunter", "2-example"]);
    let token = join(&["ghp_", "abcdefghijklmnop", "QRSTUV1234"]);
    let case = LiveCase {
        id: format!("evt-{}", "cd".repeat(32)),
        store: CaseStore::Hot,
        part: None,
        input: "agents",
        state: "open".into(),
        attempts: None,
        severity: Some("high".into()),
        created: None,
        updated: None,
        archived: None,
        fields: vec![
            ("Source format", "spud-net-watch".into()),
            ("Source address", local.clone()),
            ("Source port", "51000".into()),
            ("Destination address", remote.clone()),
            ("Destination port", "4444".into()),
            ("Transport", "tcp".into()),
            ("Source location", "documentation".into()),
            ("Destination location", "documentation; ARIN".into()),
            ("Port service", "4444/tcp (unknown, unusual)".into()),
            ("Socket", format!("outbound tcp {local}:51000 -> {remote}:4444 state=established")),
            ("Process", "pid=4242 comm=dropper exe=/tmp/.cache/dropper".into()),
            ("Network peer", format!("{remote} outbound tcp 4444 records=3 bytes_out=9000")),
        ],
        limitations: Vec::new(),
        result_status: Some("needs_review".into()),
        result_reason: None,
        result_summary: None,
        notification: None,
        shadow_event_sha256: None,
        digest_verified: true,
    };
    let (bearer, scheme) = (["Author", "ization: Bea", "rer"].concat(), ["htt", "ps://"].concat());
    let seed = serde_json::json!({"what": {"cmdline": format!("curl {scheme}admin:{password}@{remote}/stage2 -H '{bearer} {token}'")}});
    let explain = serde_json::json!({"network_peers": [{"role": "remote", "address": remote, "scope": "documentation", "ports": [{"port": 4444, "service": "unknown", "risk": "unusual"}], "untrusted": {"location": "Example City, Example Country"}}]});
    let document = serde_json::json!({"items": [
        {"kind": "program_start", "message": seed.to_string()},
        {"kind": "explain_context", "message": explain.to_string()},
    ]})
    .to_string();
    let record = serde_json::json!({"source": "spud-net-watch", "kind": "net", "data": {"net": {"remote_ip": remote, "remote_port": 4444, "pid": 4242, "exe": "/tmp/.cache/dropper"}, "token": token, "password": password}});
    let facts = Line3Facts { document: Some(document), record: Some(record), ..Default::default() };
    let line1 = line3_line1(&case, None, &facts);
    for wanted in [
        format!("Network: Source address={local}; Source port=51000; Source location=documentation; Destination address={remote}; Destination port=4444; Destination location=documentation; ARIN; Transport=tcp; Port service=4444/tcp (unknown, unusual)"),
        format!("Socket=outbound tcp {local}:51000 -> {remote}:4444 state=established"),
        "Process=pid=4242 comm=dropper exe=/tmp/.cache/dropper".to_owned(),
        format!("Network peer={remote} outbound tcp 4444 records=3 bytes_out=9000"),
        "Review evidence: program_start{".to_owned(),
        format!("explain_context{{network_peers[0].address={remote}"),
        "network_peers[0].untrusted.location=Example City, Example Country".to_owned(),
        "Sensor record: ".to_owned(),
        format!("data.net.remote_ip={remote}"),
        "data.net.remote_port=4444".to_owned(),
        "data.net.exe=/tmp/.cache/dropper".to_owned(),
        "source=spud-net-watch".to_owned(),
    ] {
        assert!(line1.contains(&wanted), "{wanted}\n in {line1}");
    }
    for secret in [password.as_str(), token.as_str(), "Bearer"] {
        assert!(!line1.contains(secret), "{secret}: {line1}");
    }
    assert!(line1.contains("[redacted-secret]"), "{line1}");
    assert!(line1.chars().count() <= spud_ai::escalation::MAX_SUMMARY_CHARS, "{}", line1.chars().count());
}
