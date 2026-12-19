//! Hermetic real mTLS, agent spool, manager SQLite/detector tests. No sockets.
#![forbid(unsafe_code)]
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use spud_agent::{
    event::{AgentEvent, EventSink, Route, Source},
    spool::SpoolSink,
    uplink::PinnedUplink,
};
use spud_detect::{Id, Level};
use spud_proto::Value;
use spud_store::{Db, DbPath, OpenOptions};
use spud_wire::{
    ids::{AssetId, DeviceId},
    limits::{ALPN_WIRE, PROTOCOL_VERSION, PULL_VERSION, SESSION_VERSION},
    msg::{Data, Hello, Message, WireEvent},
    tls::{self, ManagerPins, SpkiPin},
};
use spudd::{
    gateway::{Budgets, Enrollment, Gateway, Registry},
    runtime::Manager,
};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
struct Pki {
    ca: CertificateDer<'static>,
    server: CertificateDer<'static>,
    sk: Vec<u8>,
    client: CertificateDer<'static>,
    ck: Vec<u8>,
    /// Four more client certificates and keys from the same CA.
    extra: Vec<(CertificateDer<'static>, Vec<u8>)>,
}
fn pki() -> Pki {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let key = KeyPair::generate().unwrap();
    let cert = ca.self_signed(&key).unwrap();
    let issuer = Issuer::new(ca, key);
    let mut leaf = CertificateParams::new(vec!["manager.test".into()]).unwrap();
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    let sk = KeyPair::generate().unwrap();
    let server = leaf.signed_by(&sk, &issuer).unwrap();
    let ck = KeyPair::generate().unwrap();
    let client = leaf.signed_by(&ck, &issuer).unwrap();
    let extra = (0..4)
        .map(|_| {
            let k = KeyPair::generate().unwrap();
            (leaf.signed_by(&k, &issuer).unwrap().der().clone(), k.serialize_der())
        })
        .collect();
    Pki {
        ca: cert.der().clone(),
        server: server.der().clone(),
        sk: sk.serialize_der(),
        client: client.der().clone(),
        ck: ck.serialize_der(),
        extra,
    }
}
fn key(b: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(b.to_vec()))
}
fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn state(root: &Path, name: &str) -> PathBuf {
    let p = root.join(name);
    std::fs::create_dir(&p).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
    p
}
fn enrollment(p: &Pki) -> Enrollment {
    Enrollment {
        device: SpkiPin::from_cert(&p.client).unwrap().device_id(),
        asset: AssetId::new("fixture").unwrap(),
        detector_device: Id([1; 16]),
        enrollment: Id([2; 16]),
        boot: Id([3; 16]),
        target: Id([4; 16]),
        vantage: Id([5; 16]),
        epoch: 1,
        policy: spud_proto::digest::sha256_hex(b"policy"),
        generation: 1,
        sources: ["journal", "tail", "audit", "fim", "health", "canary", "gap", "quarantine", "policy"]
            .into_iter()
            .map(|s| (s.to_owned(), Level::High))
            .collect(),
    }
}
fn gateway(p: &Pki, e: &Enrollment, m: Arc<Mutex<Manager>>, b: Budgets) -> (Gateway, Arc<Registry>) {
    let r = Arc::new(Registry::from_trusted_enrollments(vec![e.clone()]).unwrap());
    (Gateway::new(std::slice::from_ref(&p.ca), vec![p.server.clone()], key(&p.sk), r.clone(), m, b).unwrap(), r)
}
fn uplink(p: &Pki) -> PinnedUplink {
    PinnedUplink::new(
        std::slice::from_ref(&p.ca),
        ManagerPins::single(SpkiPin::from_cert(&p.server).unwrap()),
        vec![p.client.clone()],
        key(&p.ck),
        ServerName::try_from("manager.test").unwrap(),
    )
    .unwrap()
}
fn db(path: &Path) -> Db {
    spud_store::open_rw(&DbPath::new(path.join("offline-queue.sqlite")).unwrap(), &OpenOptions::python_shared())
        .unwrap()
}
fn event(source: Source, n: i64) -> AgentEvent {
    AgentEvent::build(source, Route::RetainOnly, n, spud_proto::map_of([("sequence", Value::from(n))])).unwrap()
}
async fn send<S: AsyncWrite + Unpin>(io: &mut S, msg: Message) {
    let b = msg.encode().unwrap();
    io.write_all(&(b.len() as u32).to_be_bytes()).await.unwrap();
    io.write_all(&b).await.unwrap();
    io.flush().await.unwrap();
}
async fn read<S: AsyncRead + Unpin>(io: &mut S) -> Option<Message> {
    let mut h = [0; 4];
    io.read_exact(&mut h).await.ok()?;
    let n = u32::from_be_bytes(h) as usize;
    assert!(n <= 262144);
    let mut b = vec![0; n];
    io.read_exact(&mut b).await.ok()?;
    Some(Message::decode(&b).unwrap())
}
async fn connect<S: AsyncRead + AsyncWrite + Unpin>(p: &Pki, io: S) -> tokio_rustls::client::TlsStream<S> {
    let cfg = tls::client_config(
        std::slice::from_ref(&p.ca),
        ManagerPins::single(SpkiPin::from_cert(&p.server).unwrap()),
        vec![p.client.clone()],
        key(&p.ck),
        ALPN_WIRE,
    )
    .unwrap();
    tokio_rustls::TlsConnector::from(cfg).connect(ServerName::try_from("manager.test").unwrap(), io).await.unwrap()
}
async fn deliver(
    g: &Gateway,
    p: &Pki,
    s: &SpoolSink<'_>,
) -> (spudd::Result<()>, Result<usize, spud_wire::error::WireError>) {
    let (a, b) = tokio::io::duplex(65536);
    let u = uplink(p);
    tokio::join!(g.serve(b), u.deliver(a, s, s.hello("untrusted-boot", 1, Default::default()).unwrap(), 4))
}
async fn batch(g: &Gateway, p: &Pki, s: &SpoolSink<'_>, data: Data) -> (spudd::Result<()>, Option<Message>) {
    let (a, b) = tokio::io::duplex(65536);
    let client = async {
        let mut io = connect(p, a).await;
        send(&mut io, Message::Hello(s.hello("untrusted", 1, Default::default()).unwrap())).await;
        assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
        send(&mut io, Message::Data(data)).await;
        read(&mut io).await
    };
    tokio::join!(g.serve(b), client)
}
fn count(db: &Db, table: &str) -> i64 {
    db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap()
}

#[tokio::test]
async fn repaired_retired_audit_preserves_unknown_boot_and_original_time_through_manager_ack() {
    use spud_agent::supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor};
    for known_boot in [true, false] {
        let p = pki();
        let e = enrollment(&p);
        let manager_dir = dir();
        let path = state(manager_dir.path(), "offline-manager-audit");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let input = dir();
        let ad = dir();
        let audit_path = input.path().join("audit");
        let tail_path = input.path().join("tail");
        std::fs::write(&audit_path, b"type=SYSCALL msg=audit(1.0:7): pid=12\n").unwrap();
        std::fs::write(&tail_path, b"").unwrap();
        for f in [&audit_path, &tail_path] {
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let source = |id: &str, kind, path: &Path, boot: &str| SourceConfig {
            id: id.into(),
            kind,
            path: Some(path.into()),
            expected_uid: spud_store::fs::current_uid(),
            boot_id: boot.into(),
            root: None,
            root_id: String::new(),
            interval_ms: 1000, idle_look_ms: None, record_baseline_and_closing: false,
            hash_content: false,
            argv_mode: spud_agent::audit_exec::ArgvMode::Strict,
            message_text: Vec::new(),
            line_text: false,
            detect: false,
            extra_roots: Vec::new(),
            from_start: false,
            coalesce_seconds: 0,
            box_exec: false,
            secret_watch: None,
            product_logins: Vec::new(),
            journal_reader: Default::default(),
            delivery: Default::default(),
            watch_ports: Vec::new(),
            fanout_hosts: 0,
            fanout_ports: 0,
        };
        let config = |sources| Config {
            state_dir: ad.path().into(),
            device: e.device.to_string(),
            epoch: e.epoch,
            policy_digest: e.policy.as_str().into(),
            sources,
            uplink: None,
            tick_ms: 1000,
            max_records: 16,
            max_bytes: 256 * 1024,
            turn: Default::default(),
            spool: Default::default(),
            blackbox: None,
            keep_local: Vec::new(),
            config_sha256: "03".repeat(32),
        };
        let mut agent = Supervisor::open(
            config(vec![source("a", Kind::Audit, &audit_path, "configured-boot")]),
            100000,
            Default::default(),
        )
        .unwrap();
        agent.tick(100000, &Cancellation::default()).unwrap();
        assert_eq!(count(agent.db(), "endpoint_audit"), 1);
        if !known_boot {
            // Model legacy retained groups whose immutable boot metadata was
            // never recorded. Their retirement must carry explicit uncertainty.
            agent.db().execute("UPDATE endpoint_audit_state SET boot=NULL WHERE source='a'", []).unwrap();
        }
        drop(agent);
        // The old source is removed and its path is unavailable. A backwards
        // restart rebases scheduling, never the pending observation timestamp.
        std::fs::rename(&audit_path, input.path().join("retained-audit")).unwrap();
        let mut agent =
            Supervisor::open(config(vec![source("other", Kind::Tail, &tail_path, "")]), 1000, Default::default())
                .unwrap();
        agent.tick(2000, &Cancellation::default()).unwrap();
        assert_eq!(count(agent.db(), "endpoint_audit"), 0);
        assert_eq!(
            agent
                .db()
                .query_row("SELECT status FROM endpoint_sources WHERE id='a'", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "retired"
        );
        let s = SpoolSink::new(agent.db(), e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        let pending = s.offer(Default::default()).unwrap().unwrap();
        let audit = pending.events.iter().find(|w| w.record.source == "audit").unwrap();
        let data = audit.record.body.get("data").unwrap();
        assert_eq!(data.get("first_observed_ms"), Some(&100000.into()));
        assert_eq!(data.get("assembly_complete"), Some(&false.into()));
        assert_eq!(data.get("boot_id_known"), Some(&known_boot.into()));
        assert_eq!(
            data.get("boot_id").and_then(Value::as_str),
            Some(if known_boot { "configured-boot" } else { "unresolved" })
        );
        assert_eq!(data.get("native_origin_verified"), Some(&false.into()));
        assert_eq!(data.get("completion").and_then(Value::as_str), Some("source_retired"));
        // The envelope carries the audit event's own time (`audit(1.0:7)`), not the time of the
        // turn that retired the source (2000); when it was first read is in `first_observed_ms`.
        assert_eq!(audit.record.observed_ms, 1000);
        let original: Vec<_> = pending.events.iter().map(|w| w.record.clone()).collect();
        let (_, result) = deliver(&g, &p, &s).await;
        assert_eq!(result.unwrap(), 1);
        assert!(s.offer(Default::default()).unwrap().is_none());
        let ev = m.lock().unwrap().verified_evidence(100).unwrap();
        let rows = ev.as_array().unwrap();
        assert_eq!(rows.len(), original.len());
        for (row, record) in rows.iter().zip(original) {
            let bytes = record.canonical_bytes(16384).unwrap();
            let value = spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::EVENT).unwrap();
            assert_eq!(row.get("record"), Some(&value));
            assert_eq!(row.get("native_verified"), Some(&false.into()));
            assert_eq!(row.get("action_authority"), Some(&false.into()));
        }
        let database = db(&path);
        assert_eq!(count(&database, "events"), 0);
        assert_eq!(count(&database, "detection_findings"), 0);
        assert_eq!(count(&database, "notifications"), 0);
        drop(g);
        drop(m);
        drop(database);
        assert_eq!(Manager::open(&path).unwrap().verified_evidence(100).unwrap(), ev);
    }
}

#[tokio::test]
async fn genuine_agent_spool_pinned_uplink_verified_manager_atomic_evidence_health_restart() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-wire");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Tail, 1)]).unwrap();
    spud_agent::health::runtime_report(&adb, &mut s, 2, false, "fixture-policy").unwrap();
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let (server, client) = deliver(&g, &p, &s).await;
    assert!(server.is_ok() || server.unwrap_err().code() == "manager_io_failure");
    assert_eq!(client.unwrap(), 1);
    assert!(s.offer(Default::default()).unwrap().is_none());
    let database = db(&path);
    assert_eq!(count(&database, "manager_wire_records"), 2);
    assert_eq!(count(&database, "detection_evidence"), 2);
    assert_eq!(count(&database, "events"), 0);
    assert_eq!(count(&database, "notifications"), 0);
    assert!(m.lock().unwrap().simulated_peer(e.detector_device, 1).is_err());
    let ev = m.lock().unwrap().verified_evidence(100).unwrap();
    assert_eq!(ev.as_array().unwrap().len(), 2);
    assert_eq!(ev.as_array().unwrap()[0].get("native_verified"), Some(&Value::Bool(false)));
    assert_eq!(m.lock().unwrap().verified_health().unwrap().get("health_records").unwrap().as_i64(), Some(1));
    drop(g);
    drop(m);
    drop(database);
    let reopened = Manager::open(&path).unwrap();
    assert_eq!(reopened.verified_evidence(100).unwrap(), ev);
    assert_eq!(reopened.verified_health().unwrap().get("live_verified"), Some(&Value::Bool(false)));
}
#[tokio::test]
async fn lost_ack_restart_hello_repair_and_exact_duplicate_do_not_recount() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-wire");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Health, 1)]).unwrap();
    let data = s.offer(Default::default()).unwrap().unwrap();
    let (_, ack) = batch(&g, &p, &s, data.clone()).await;
    assert!(matches!(ack, Some(Message::CommitAck(_)))); // Deliberately lose ACK before spool consumption.
    let (_, ack) = batch(&g, &p, &s, data).await;
    let Some(Message::CommitAck(ack)) = ack else { panic!("ack") };
    assert_eq!(ack.duplicates, 1);
    assert_eq!(ack.accepted, 0);
    assert!(s.offer(Default::default()).unwrap().is_some());
    drop(g);
    drop(m);
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let (_, r) = deliver(&g, &p, &s).await;
    assert_eq!(r.unwrap(), 0);
    assert!(s.offer(Default::default()).unwrap().is_none());
    assert_eq!(m.lock().unwrap().verified_health().unwrap().get("health_records").unwrap().as_i64(), Some(1));
}
#[tokio::test]
async fn all_required_commit_failures_rollback_cursor_evidence_and_agent_deletion() {
    for table in [
        "manager_wire_records",
        "detection_evidence",
        "detection_checkpoint",
        "manager_wire_cursors",
        "manager_wire_health",
    ] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-wire");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let database = db(&path);
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Health, 1)]).unwrap();
        // Checkpoint trigger is installed after Hello enrollment, before Data.
        let (a, b) = tokio::io::duplex(65536);
        let client = async {
            let mut io = connect(&p, a).await;
            send(&mut io, Message::Hello(s.hello("untrusted", 1, Default::default()).unwrap())).await;
            assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
            let op = if table == "detection_checkpoint" { "UPDATE" } else { "INSERT" };
            database
                .execute_batch(&format!(
                    "CREATE TRIGGER refuse BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'fixture'); END;"
                ))
                .unwrap();
            send(&mut io, Message::Data(s.offer(Default::default()).unwrap().unwrap())).await;
            assert!(read(&mut io).await.is_none());
        };
        let (r, ()) = tokio::join!(g.serve(b), client);
        assert!(r.is_err(), "{table}");
        assert_eq!(count(&database, "manager_wire_records"), 0);
        assert_eq!(count(&database, "detection_evidence"), 0);
        assert_eq!(count(&database, "manager_wire_cursors"), 0);
        assert!(s.offer(Default::default()).unwrap().is_some());
        database.execute_batch("DROP TRIGGER refuse").unwrap();
        let (_, r) = deliver(&g, &p, &s).await;
        r.unwrap();
        assert!(s.offer(Default::default()).unwrap().is_none());
    }
}
#[tokio::test]
async fn changed_sequence_event_id_source_outer_provenance_and_policy_refuse() {
    for kind in ["body", "event_id", "source", "outer", "policy", "epoch", "device", "stream", "sequence", "native"] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-wire");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Tail, 1)]).unwrap();
        let original = s.offer(Default::default()).unwrap().unwrap();
        let (_, ack) = batch(&g, &p, &s, original.clone()).await;
        assert!(matches!(ack, Some(Message::CommitAck(_))));
        let mut data = original.clone();
        match kind {
            "body" => {
                let other = event(Source::Tail, 2);
                let record = &mut data.events[0].record;
                record.body = other.to_value().unwrap();
                record.cursor = Some(other.id().as_str().into());
                record.observed_ms = 2;
                record.received_ms = 2;
            }
            "event_id" => {
                data.first_seq = 2;
                data.events[0].seq = 2;
            }
            "source" => {
                data.events[0].record.source = "health".into();
            }
            "outer" => {
                data.events[0].record.boot_id = Some("claimed".into());
            }
            "native" => {
                if let Value::Object(o) = &mut data.events[0].record.body {
                    o.insert("native_verified".into(), true.into());
                }
            }
            "policy" => {
                data.policy_digest = spud_proto::digest::sha256_hex(b"wrong");
            }
            "epoch" => {
                data.epoch = 2;
            }
            "device" => {
                data.device = DeviceId::from_bytes([9; 32]);
            }
            "stream" => {
                data.stream = spud_wire::ids::StreamName::new("other").unwrap();
            }
            "sequence" => {
                data.first_seq = 3;
                data.events[0].seq = 3;
            }
            _ => unreachable!(),
        }
        data.events[0].sha256 = spud_proto::digest::sha256_hex(&data.events[0].record.canonical_bytes(16384).unwrap());
        let (r, ack) = batch(&g, &p, &s, data).await;
        assert!(r.is_err(), "{kind}");
        assert!(ack.is_none(), "{kind}");
        let database = db(&path);
        assert_eq!(count(&database, "manager_wire_records"), 1);
        assert_eq!(count(&database, "detection_evidence"), 1);
        let seq: i64 = database.query_row("SELECT seq FROM manager_wire_cursors", [], |r| r.get(0)).unwrap();
        assert_eq!(seq, 1);
        assert!(s.offer(Default::default()).unwrap().is_some());
    }
}
#[tokio::test]
async fn revoked_peer_stale_pin_generation_and_hello_claims_have_no_ack() {
    for kind in ["revoked", "generation", "epoch", "policy", "device", "stream"] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-wire");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, r) = gateway(&p, &e, m, Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let client = async {
            let mut io = connect(&p, a).await;
            let mut h = s.hello("claimed", 1, Default::default()).unwrap();
            match kind {
                "revoked" => r.revoke(e.device).unwrap(),
                "generation" => h.pin_generation = 2,
                "epoch" => h.epoch = 2,
                "policy" => h.policy_digest = spud_proto::digest::sha256_hex(b"wrong"),
                "device" => h.device = DeviceId::from_bytes([9; 32]),
                "stream" => h.streams[0].stream = spud_wire::ids::StreamName::new("other").unwrap(),
                _ => unreachable!(),
            };
            send(&mut io, Message::Hello(h)).await;
            read(&mut io).await
        };
        let (server, ack) = tokio::join!(g.serve(b), client);
        assert!(server.is_err(), "{kind}");
        assert!(ack.is_none());
        assert_eq!(count(&db(&path), "manager_wire_records"), 0);
    }
}
#[tokio::test]
async fn wrong_ca_pin_unenrolled_peer_and_alpn_fail_real_handshake() {
    for kind in ["pin", "ca", "peer", "alpn", "expired_pin", "no_certificate"] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-wire");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let mut registered = e.clone();
        if kind == "peer" {
            registered.device = DeviceId::from_bytes([8; 32]);
        }
        let (g, _) = gateway(&p, &registered, m.clone(), Default::default());
        let roots = if kind == "ca" { vec![pki().ca] } else { vec![p.ca.clone()] };
        let pin = if kind == "pin" { SpkiPin::from_bytes([8; 32]) } else { SpkiPin::from_cert(&p.server).unwrap() };
        let pins = if kind == "expired_pin" {
            ManagerPins::new(1, vec![tls::PinEntry { pin, not_after_unix: Some(1) }]).unwrap()
        } else {
            ManagerPins::single(pin)
        };
        let before = m.lock().unwrap().verified_health().unwrap();
        let cfg = tls::client_config(
            &roots,
            pins,
            vec![p.client.clone()],
            key(&p.ck),
            if kind == "alpn" { b"wrong/1" } else { ALPN_WIRE },
        )
        .unwrap();
        let cfg = if kind == "no_certificate" {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(p.ca.clone()).unwrap();
            let mut config = rustls::ClientConfig::builder_with_provider(tls::provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![ALPN_WIRE.to_vec()];
            Arc::new(config)
        } else { cfg };
        let (a, b) = tokio::io::duplex(65536);
        let client = async {
            let c =
                tokio_rustls::TlsConnector::from(cfg).connect(ServerName::try_from("manager.test").unwrap(), a).await;
            match c {
                Err(_) => None,
                Ok(mut io) => read(&mut io).await,
            }
        };
        let (r, ack) = tokio::join!(g.serve(b), client);
        assert!(r.is_err(), "{kind}");
        assert!(ack.is_none());
        assert_eq!(m.lock().unwrap().verified_health().unwrap(), before, "{kind}");
        assert_eq!(m.lock().unwrap().verified_evidence(100).unwrap().as_array().unwrap().len(), 0);
        assert!(m.lock().unwrap().simulated_peer(e.detector_device, 1).is_err());
        let database = db(&path);
        for table in ["manager_wire_peers", "manager_wire_health", "detection_evidence"] {
            assert_eq!(count(&database, table), 0, "{kind}: {table}");
        }
    }
}
#[tokio::test]
async fn oversize_deadline_cancellation_and_session_record_budget_preserve_spool() {
    for kind in ["oversize", "deadline", "cancel", "records", "bytes", "frames", "revoke_data"] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-wire");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let b = Budgets {
            records: 1,
            io: Duration::from_millis(50),
            lifetime: Duration::from_millis(500),
            frames: if kind == "frames" { 2 } else { 8 },
            bytes: if kind == "bytes" { 1024 } else { 512 * 1024 },
        };
        let (g, r) = gateway(&p, &e, m, b);
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Tail, 1), event(Source::Tail, 2)]).unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let client = async {
            let mut io = connect(&p, a).await;
            if kind == "deadline" {
                assert!(read(&mut io).await.is_none());
                return;
            }
            // An older agent (version 1): these budgets refuse a connection that exceeds them.
            // A version-2 session ends before it could (see `kept_session_*` below).
            let mut hello = s.hello("claim", 1, Default::default()).unwrap();
            hello.versions = vec![1];
            send(&mut io, Message::Hello(hello)).await;
            assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
            if kind == "cancel" {
                return;
            }
            if kind == "oversize" {
                io.write_all(&262145u32.to_be_bytes()).await.unwrap();
                io.flush().await.unwrap();
            } else if kind == "frames" {
                let one = s.offer(spud_wire::limits::SessionLimits::default().with_window(1, 1)).unwrap().unwrap();
                send(&mut io, Message::Data(one)).await;
                assert!(matches!(read(&mut io).await, Some(Message::CommitAck(_))));
                return;
            } else {
                if kind == "revoke_data" {
                    r.revoke(e.device).unwrap();
                }
                send(&mut io, Message::Data(s.offer(Default::default()).unwrap().unwrap())).await;
            }
            assert!(read(&mut io).await.is_none());
        };
        let (server, ()) = tokio::join!(g.serve(b), client);
        if kind != "cancel" {
            assert!(server.is_err(), "{kind}");
        }
        assert!(s.offer(Default::default()).unwrap().is_some());
        assert_eq!(count(&db(&path), "manager_wire_records"), if kind == "frames" { 1 } else { 0 });
    }
}
#[tokio::test]
async fn sqlite_full_and_ordinary_capacity_of_one_source_refuse_without_evidence_loss() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-wire");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m, Default::default());
    let database = db(&path);
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    // One source alone may use all of its device's allowance (a source was once held to 128): here
    // the 900 places for records that are not health records. The next one is refused.
    for n in 1..=900 {
        s.admit(&[event(Source::Tail, n)]).unwrap();
        if n % 60 == 0 {
            let (_, r) = deliver(&g, &p, &s).await;
            r.unwrap();
        }
    }
    assert_eq!(count(&database, "manager_wire_records"), 900);
    s.admit(&[event(Source::Tail, 901)]).unwrap();
    let (r, c) = deliver(&g, &p, &s).await;
    assert_eq!(r.unwrap_err().code(), "manager_admission_full");
    assert!(c.is_err());
    assert_eq!(count(&database, "manager_wire_records"), 900);
    assert!(s.offer(Default::default()).unwrap().is_some());
    // Real SQLITE_FULL on a second isolated database, retaining earlier evidence.
    let d2 = dir();
    let path2 = state(d2.path(), "offline-manager-full");
    let m = Arc::new(Mutex::new(Manager::open(&path2).unwrap()));
    let (g, _) = gateway(&p, &e, m, Default::default());
    let database = db(&path2);
    let ad2 = dir();
    let adb2 = spud_agent::state::open_state(ad2.path(), 1).unwrap();
    let mut s2 = SpoolSink::new(&adb2, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    s2.admit(&[event(Source::Health, 1)]).unwrap();
    database.execute_batch("CREATE TABLE fixture_fill(body BLOB); CREATE TRIGGER full_fixture BEFORE INSERT ON manager_wire_records BEGIN INSERT INTO fixture_fill VALUES(zeroblob(33554432)); END;").unwrap();
    let (r, c) = deliver(&g, &p, &s2).await;
    assert!(r.is_err());
    assert!(c.is_err());
    assert_eq!(count(&database, "manager_wire_records"), 0);
    assert_eq!(count(&database, "detection_evidence"), 0);
    assert_eq!(count(&database, "fixture_fill"), 0);
    assert!(s2.offer(Default::default()).unwrap().is_some());
    database.execute_batch("DROP TRIGGER full_fixture").unwrap();
    let (_, c) = deliver(&g, &p, &s2).await;
    c.unwrap();
    assert!(s2.offer(Default::default()).unwrap().is_none());
}

#[tokio::test]
async fn restart_and_duplicate_refuse_missing_checkpoint_evidence_health_cursor_or_binding() {
    for sql in [
        "UPDATE detection_checkpoint SET digest='bad'",
        "UPDATE detection_evidence SET digest='bad'",
        "UPDATE manager_wire_records SET digest='bad'",
        "UPDATE manager_wire_health SET records=9",
        "UPDATE manager_wire_cursors SET seq=9",
        "UPDATE manager_wire_peers SET binding=x'00'",
    ] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-wire");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Health, 1)]).unwrap();
        let data = s.offer(Default::default()).unwrap().unwrap();
        let (_, ack) = batch(&g, &p, &s, data.clone()).await;
        assert!(matches!(ack, Some(Message::CommitAck(_))));
        db(&path).execute_batch(sql).unwrap();
        // Hello must also validate the downstream state before advertising a cursor.
        let (a, b) = tokio::io::duplex(65536);
        let client = async {
            let mut io = connect(&p, a).await;
            send(&mut io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await;
            read(&mut io).await
        };
        let (r, ack) = tokio::join!(g.serve(b), client);
        assert!(r.is_err(), "{sql}");
        assert!(ack.is_none());
        assert!(s.offer(Default::default()).unwrap().is_some());
        drop(g);
        drop(m);
        assert!(Manager::open(&path).is_err(), "{sql}");
    }
}
#[tokio::test]
async fn authenticated_payload_native_claims_stay_unknown_and_health_never_creates_cases() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-wire");
    let m = Arc::new(Mutex::new(
        Manager::open_with_detection(&path, spud_detect::Config { rules_enabled: true, ..Default::default() }).unwrap(),
    ));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    let data = spud_proto::map_of([
        ("native_context_verified", Value::Bool(true)),
        ("root", true.into()),
        ("fact", "account_change".into()),
        ("target", "other-host".into()),
        ("severity", "low".into()),
    ]);
    s.admit(&[AgentEvent::build(Source::Journal, Route::Alert, 1, data).unwrap(), event(Source::Health, 2)]).unwrap();
    let (_, r) = deliver(&g, &p, &s).await;
    r.unwrap();
    let database = db(&path);
    assert_eq!(count(&database, "events"), 0);
    assert_eq!(count(&database, "notifications"), 0);
    assert_eq!(count(&database, "detection_findings"), 0);
    let body: Vec<u8> =
        database.query_row("SELECT body FROM detection_evidence ORDER BY rowid LIMIT 1", [], |r| r.get(0)).unwrap();
    let v = spud_proto::strict::parse(&body, &spud_proto::strict::Limits::EVENT).unwrap();
    let effective = v.get("effective").unwrap();
    assert_eq!(effective.get("native_context_verified"), Some(&false.into()));
    assert_eq!(effective.get("severity").unwrap().as_str(), Some("high"));
    assert_eq!(effective.get("fact").unwrap().get("kind").unwrap().as_str(), Some("context"));
    assert_eq!(effective.get("delivery").unwrap().as_str(), Some("spooled"));
    let view = spudd::runtime::ReadView::open(&path).unwrap();
    assert_eq!(view.verified_evidence(100).unwrap(), m.lock().unwrap().verified_evidence(100).unwrap());
    assert_eq!(view.verified_health().unwrap().get("model_jobs"), Some(&0.into()));
}
#[tokio::test]
async fn future_cancellation_releases_slot_and_no_ack_deletes_spool() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-wire");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m, Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Tail, 1)]).unwrap();
    let (a, b) = tokio::io::duplex(65536);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = async {
        tokio::select! {r=g.serve(b)=>panic!("unexpected completion: {r:?}"),_=rx=>{}}
    };
    let client = async {
        let mut io = connect(&p, a).await;
        send(&mut io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await;
        assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
        tx.send(()).unwrap();
        assert!(read(&mut io).await.is_none());
    };
    tokio::join!(server, client);
    assert!(s.offer(Default::default()).unwrap().is_some());
    let (_, r) = deliver(&g, &p, &s).await;
    r.unwrap();
    assert!(s.offer(Default::default()).unwrap().is_none());
}
#[tokio::test]
async fn simultaneous_same_device_session_is_refused_and_other_admission_cannot_rebind_epoch() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-wire");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    let (a, b) = tokio::io::duplex(65536);
    let client = async {
        let mut io = connect(&p, a).await;
        send(&mut io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await;
        assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
        let (c, d) = tokio::io::duplex(65536);
        let second = async {
            let mut io = connect(&p, c).await;
            read(&mut io).await
        };
        let (r, ack) = tokio::join!(g.serve(d), second);
        assert_eq!(r.unwrap_err().code(), "device_session_conflict");
        assert!(ack.is_none());
    };
    let _ = tokio::join!(g.serve(b), client);
    drop(g);
    let mut changed = e.clone();
    changed.epoch = 2;
    let (g, _) = gateway(&p, &changed, m, Default::default());
    let ad2 = dir();
    let adb2 = spud_agent::state::open_state(ad2.path(), 1).unwrap();
    let s2 = SpoolSink::new(&adb2, e.device, 2, e.policy.clone(), Default::default()).unwrap();
    let (r, client) = deliver(&g, &p, &s2).await;
    assert_eq!(r.unwrap_err().code(), "enrollment_binding_conflict");
    assert!(client.is_err());
}
/// Handshakes in progress hold no session slot: with more pending than there are slots, an
/// enrolled device still completes a session. Sessions of authenticated devices are bounded:
/// with four of them open, a fifth authenticated device is refused.
#[tokio::test]
async fn session_slots_are_held_only_by_authenticated_devices() {
    let p = pki();
    let e = enrollment(&p);
    let mut all = vec![e.clone()];
    for (n, (cert, _)) in (10u8..).zip(&p.extra) {
        let mut x = e.clone();
        x.device = SpkiPin::from_cert(cert).unwrap().device_id();
        x.asset = AssetId::new(format!("fixture-{n}")).unwrap();
        x.detector_device = Id([n; 16]);
        all.push(x);
    }
    let d = dir();
    let path = state(d.path(), "offline-manager-wire");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let r = Arc::new(Registry::from_trusted_enrollments(all).unwrap());
    let g = Arc::new(
        Gateway::new(std::slice::from_ref(&p.ca), vec![p.server.clone()], key(&p.sk), r, m, Default::default()).unwrap(),
    );
    // Six pending TLS accepts, polled once, with no client behind them.
    let mut holds = Vec::new();
    let mut peers = Vec::new();
    for _ in 0..6 {
        let (a, b) = tokio::io::duplex(64);
        peers.push(a);
        holds.push(Box::pin(g.serve(b)));
    }
    std::future::poll_fn(|cx| {
        for f in &mut holds {
            assert!(std::future::Future::poll(f.as_mut(), cx).is_pending());
        }
        std::task::Poll::Ready(())
    })
    .await;
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Tail, 1)]).unwrap();
    let (server, client) = deliver(&g, &p, &s).await;
    assert!(server.is_ok() || server.unwrap_err().code() == "manager_io_failure");
    assert_eq!(client.unwrap(), 1);
    drop(holds);
    drop(peers);
    // Four authenticated devices hold the four slots (each waits for its HELLO).
    let mut open = Vec::new();
    let mut served = Vec::new();
    for (cert, k) in &p.extra {
        let (a, b) = tokio::io::duplex(65536);
        let gateway = Arc::clone(&g);
        served.push(tokio::spawn(async move { gateway.serve(b).await }));
        let cfg = tls::client_config(
            std::slice::from_ref(&p.ca),
            ManagerPins::single(SpkiPin::from_cert(&p.server).unwrap()),
            vec![cert.clone()],
            key(k),
            ALPN_WIRE,
        )
        .unwrap();
        open.push(tokio_rustls::TlsConnector::from(cfg).connect(ServerName::try_from("manager.test").unwrap(), a).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (a, b) = tokio::io::duplex(65536);
    let gateway = Arc::clone(&g);
    let fifth = tokio::spawn(async move { gateway.serve(b).await });
    let _client = connect(&p, a).await;
    let refused = tokio::time::timeout(Duration::from_secs(5), fifth).await.unwrap().unwrap();
    assert_eq!(refused.unwrap_err().code(), "global_session_capacity");
    drop(open);
    for task in served {
        let _ = task.await;
    }
}

#[tokio::test]
async fn total_capacity_and_health_reserve_are_durable_without_eviction() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-wire");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    let sources = [
        Source::Journal,
        Source::Tail,
        Source::Audit,
        Source::Fim,
        Source::Canary,
        Source::Gap,
        Source::Quarantine,
        Source::Policy,
    ];
    for n in 1..=900 {
        s.admit(&[event(sources[(n - 1) / 128], n as i64)]).unwrap();
        if n % 64 == 0 || n == 900 {
            let (_, r) = deliver(&g, &p, &s).await;
            r.unwrap();
        }
    }
    // A valid ordinary projection at the next sequence is refused. It was never
    // admitted into the agent spool: no evidence/counter removal is needed.
    s.admit(&[event(Source::Health, 901)]).unwrap();
    let mut ordinary = s.offer(Default::default()).unwrap().unwrap();
    let other = event(Source::Policy, 901);
    let r = &mut ordinary.events[0].record;
    r.source = "policy".into();
    r.body = other.to_value().unwrap();
    r.cursor = Some(other.id().as_str().into());
    ordinary.events[0].sha256 =
        spud_proto::digest::sha256_hex(&ordinary.events[0].record.canonical_bytes(16384).unwrap());
    let (r, ack) = batch(&g, &p, &s, ordinary).await;
    assert_eq!(r.unwrap_err().code(), "manager_admission_full");
    assert!(ack.is_none());
    for n in 902..=1000 {
        s.admit(&[event(Source::Health, n)]).unwrap();
    }
    let (_, r) = deliver(&g, &p, &s).await;
    r.unwrap();
    assert!(s.offer(Default::default()).unwrap().is_none());
    let database = db(&path);
    assert_eq!(count(&database, "manager_wire_records"), 1000);
    assert_eq!(count(&database, "detection_evidence"), 1000);
    assert_eq!(m.lock().unwrap().verified_health().unwrap().get("health_records"), Some(&100.into()));
    s.admit(&[event(Source::Health, 1001)]).unwrap();
    let (r, c) = deliver(&g, &p, &s).await;
    assert_eq!(r.unwrap_err().code(), "manager_admission_full");
    assert!(c.is_err());
    assert_eq!(count(&database, "manager_wire_records"), 1000);
    drop(g);
    drop(m);
    drop(database);
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m, Default::default());
    let (r, c) = deliver(&g, &p, &s).await;
    assert_eq!(r.unwrap_err().code(), "manager_admission_full");
    assert!(c.is_err());
    assert!(s.offer(Default::default()).unwrap().is_some());
}
#[tokio::test]
async fn health_bounds_channel_and_source_allowlist_refuse_with_no_case_or_ack() {
    for kind in ["size", "channel", "route", "allowlist"] {
        let p = pki();
        let mut e = enrollment(&p);
        if kind == "allowlist" {
            e.sources.remove("health");
        }
        let d = dir();
        let path = state(d.path(), "offline-manager-wire");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m, Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
        let data = match kind {
            "size" => spud_proto::map_of([("rich", true.into()), ("padding", Value::from("x".repeat(4096)))]),
            "channel" => spud_proto::map_of([("channel", Value::from("health"))]),
            _ => Default::default(),
        };
        let source = if kind == "channel" { Source::Tail } else { Source::Health };
        let route = if kind == "route" { Route::Alert } else { Route::RetainOnly };
        s.admit(&[AgentEvent::build(source, route, 1, data).unwrap()]).unwrap();
        let (r, c) = deliver(&g, &p, &s).await;
        assert!(r.is_err(), "{kind}");
        assert!(c.is_err());
        assert!(s.offer(Default::default()).unwrap().is_some());
        let database = db(&path);
        assert_eq!(count(&database, "events"), 0);
        assert_eq!(count(&database, "notifications"), 0);
        assert_eq!(count(&database, "manager_wire_records"), 0);
    }
}
#[tokio::test]
async fn absolute_session_deadline_and_handshake_deadline_close_streams() {
    for absolute in [false, true] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-wire");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let budgets = Budgets {
            io: Duration::from_millis(if absolute { 100 } else { 20 }),
            lifetime: Duration::from_millis(if absolute { 20 } else { 100 }),
            ..Default::default()
        };
        let (g, _) = gateway(&p, &e, m, budgets);
        let (a, b) = tokio::io::duplex(64);
        let client = async {
            let mut a = a;
            let mut byte = [0];
            assert_eq!(a.read(&mut byte).await.unwrap(), 0);
        };
        let (r, ()) = tokio::join!(g.serve(b), client);
        assert_eq!(r.unwrap_err().code(), if absolute { "session_deadline" } else { "handshake_deadline" });
    }
}

// Independent integration-review fixtures. All inputs are generated in-process.
#[tokio::test]
async fn review_evidence_index_corruption_must_refuse_hello_repair() {
    for column in ["id", "event_id"] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-index");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Tail, 1)]).unwrap();
        let (_, ack) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
        assert!(matches!(ack, Some(Message::CommitAck(_)))); // deliberately lost to spool
        let database = db(&path);
        database.execute(&format!("UPDATE detection_evidence SET {column}=?1"), ["00".repeat(32)]).unwrap();
        let readback_accepted = m.lock().unwrap().verified_evidence(100).is_ok();
        let (_, result) = deliver(&g, &p, &s).await;
        let spool_deleted = s.offer(Default::default()).unwrap().is_none();
        drop(g);
        drop(m);
        drop(database);
        let restart_accepted = Manager::open(&path).is_ok();
        println!(
            "INDEX column={column} readback_accepted={readback_accepted} repair={result:?} spool_deleted={spool_deleted} restart_accepted={restart_accepted}"
        );
        assert!(
            !readback_accepted && !spool_deleted && !restart_accepted,
            "malformed evidence identity must fence repair"
        );
    }
}

#[tokio::test]
async fn repaired_lookup_identity_fences_duplicate_and_new_data_after_valid_hello() {
    for column in ["id", "event_id"] {
        for new_data in [false, true] {
            let p = pki();
            let e = enrollment(&p);
            let d = dir();
            let path = state(d.path(), "offline-manager-identity");
            let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
            let (g, _) = gateway(&p, &e, m.clone(), Default::default());
            let ad = dir();
            let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
            let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
            s.admit(&[event(Source::Tail, 1)]).unwrap();
            let (_, ack) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
            assert!(matches!(ack, Some(Message::CommitAck(_))));
            if new_data {
                s.admit(&[event(Source::Tail, 2)]).unwrap();
            }
            let database = db(&path);
            let (a, b) = tokio::io::duplex(65536);
            let client = async {
                let mut io = connect(&p, a).await;
                send(&mut io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await;
                assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
                database.execute(&format!("UPDATE detection_evidence SET {column}=?1"), ["ab".repeat(32)]).unwrap();
                let mut data = s.offer(Default::default()).unwrap().unwrap();
                if new_data {
                    data.events.retain(|w| w.seq == 2);
                    data.first_seq = 2;
                    data.count = 1;
                }
                send(&mut io, Message::Data(data)).await;
                assert!(read(&mut io).await.is_none());
            };
            let (result, ()) = tokio::join!(g.serve(b), client);
            assert!(result.is_err());
            assert!(s.offer(Default::default()).unwrap().is_some());
            assert_eq!(count(&database, "manager_wire_records"), 1);
            assert_eq!(count(&database, "detection_evidence"), 1);
            assert!(m.lock().unwrap().verified_evidence(100).is_err());
            assert!(m.lock().unwrap().verified_health().is_err());
            drop(g);
            drop(m);
            drop(database);
            assert!(Manager::open(&path).is_err());
        }
    }
}

#[tokio::test]
async fn repaired_health_requires_exact_positive_device_counts_and_cursor_membership() {
    for change in [
        "DELETE FROM manager_wire_health",
        "UPDATE manager_wire_health SET records=0",
        "UPDATE manager_wire_health SET through_seq=2",
        "UPDATE manager_wire_health SET records=1.5",
        "INSERT INTO manager_wire_health VALUES('orphan',0,0,0)",
        "UPDATE manager_wire_health SET device='orphan',records=1,through_seq=1",
    ] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-health");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Health, 1)]).unwrap();
        let data = s.offer(Default::default()).unwrap().unwrap();
        let (_, ack) = batch(&g, &p, &s, data).await;
        assert!(matches!(ack, Some(Message::CommitAck(_))));
        let database = db(&path);
        database.execute_batch(change).unwrap();
        assert!(m.lock().unwrap().verified_health().is_err());
        let (_, result) = deliver(&g, &p, &s).await;
        assert!(result.is_err());
        assert!(s.offer(Default::default()).unwrap().is_some());
        assert_eq!(count(&database, "manager_wire_records"), 1);
        drop(g);
        drop(m);
        drop(database);
        assert!(Manager::open(&path).is_err());
    }
}

#[tokio::test]
async fn repaired_peer_binding_accepts_bounded_maximum_context_without_upgrading_claims() {
    let p = pki();
    let mut e = enrollment(&p);
    e.detector_device = Id([255; 16]);
    e.enrollment = Id([255; 16]);
    e.boot = Id([255; 16]);
    e.target = Id([255; 16]);
    e.vantage = Id([255; 16]);
    e.epoch = i64::MAX;
    let d = dir();
    let path = state(d.path(), "offline-manager-max-context");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Tail, i64::MAX)]).unwrap();
    // The spool carries the epoch; Hello's second argument is the pinned
    // manager generation, independent of the endpoint's boot claim.
    let (a, b) = tokio::io::duplex(65536);
    let u = uplink(&p);
    let (_, result) = tokio::join!(g.serve(b), u.deliver(a, &s, s.hello("claim", 1, Default::default()).unwrap(), 4));
    result.unwrap();
    assert!(s.offer(Default::default()).unwrap().is_none());
    let rows = m.lock().unwrap().verified_evidence(100).unwrap();
    assert_eq!(rows.as_array().unwrap()[0].get("native_verified"), Some(&false.into()));
    assert_eq!(rows.as_array().unwrap()[0].get("action_authority"), Some(&false.into()));
    drop(g);
    drop(m);
    assert_eq!(Manager::open(&path).unwrap().verified_evidence(100).unwrap(), rows);
}

#[tokio::test]
async fn repaired_evidence_v2_refuses_legacy_state_without_recreating_or_resetting_it() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-legacy");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Tail, 1)]).unwrap();
    let (_, result) = deliver(&g, &p, &s).await;
    result.unwrap();
    drop(g);
    drop(m);
    let database = db(&path);
    let original: Vec<u8> = database.query_row("SELECT body FROM detection_evidence", [], |r| r.get(0)).unwrap();
    database.execute("UPDATE detection_origin SET schema='spudguard.durable-offline-detection.v1'", []).unwrap();
    assert!(Manager::open(&path).is_err());
    assert_eq!(count(&database, "detection_evidence"), 1);
    assert_eq!(count(&database, "manager_wire_records"), 1);
    let retained: Vec<u8> = database.query_row("SELECT body FROM detection_evidence", [], |r| r.get(0)).unwrap();
    assert_eq!(original, retained);
    assert_eq!(
        database.query_row("SELECT schema FROM detection_origin", [], |r| r.get::<_, String>(0)).unwrap(),
        "spudguard.durable-offline-detection.v1"
    );
}

#[tokio::test]
async fn repaired_health_and_evidence_accept_two_authenticated_devices_with_distinct_counts() {
    let p = pki();
    let other = pki();
    let e = enrollment(&p);
    let mut second = enrollment(&other);
    second.asset = AssetId::new("fixture-second").unwrap();
    second.detector_device = Id([9; 16]);
    second.enrollment = Id([8; 16]);
    let d = dir();
    let path = state(d.path(), "offline-manager-two-devices");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let registry = Arc::new(Registry::from_trusted_enrollments(vec![e.clone(), second.clone()]).unwrap());
    let roots = [p.ca.clone(), other.ca.clone()];
    let g = Gateway::new(&roots, vec![p.server.clone()], key(&p.sk), registry, m.clone(), Default::default()).unwrap();
    let first_dir = dir();
    let second_dir = dir();
    let first_db = spud_agent::state::open_state(first_dir.path(), 1).unwrap();
    let second_db = spud_agent::state::open_state(second_dir.path(), 1).unwrap();
    let mut first = SpoolSink::new(&first_db, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
    first.admit(&[event(Source::Health, 1)]).unwrap();
    let (_, result) = deliver(&g, &p, &first).await;
    result.unwrap();
    let mut second_spool =
        SpoolSink::new(&second_db, second.device, second.epoch, second.policy.clone(), Default::default()).unwrap();
    second_spool.admit(&[event(Source::Health, 1), event(Source::Health, 2)]).unwrap();
    let u = PinnedUplink::new(
        &roots,
        ManagerPins::single(SpkiPin::from_cert(&p.server).unwrap()),
        vec![other.client.clone()],
        key(&other.ck),
        ServerName::try_from("manager.test").unwrap(),
    )
    .unwrap();
    let (a, b) = tokio::io::duplex(65536);
    let (_, result) = tokio::join!(
        g.serve(b),
        u.deliver(a, &second_spool, second_spool.hello("claim", 1, Default::default()).unwrap(), 4)
    );
    result.unwrap();
    assert!(second_spool.offer(Default::default()).unwrap().is_none());
    assert_eq!(m.lock().unwrap().verified_health().unwrap().get("health_records"), Some(&3.into()));
    let before = m.lock().unwrap().verified_evidence(100).unwrap();
    assert_eq!(before.as_array().unwrap().len(), 3);
    let (_, retry) = deliver(&g, &p, &first).await;
    retry.unwrap();
    assert_eq!(m.lock().unwrap().verified_evidence(100).unwrap(), before);
    drop(g);
    drop(m);
    assert_eq!(Manager::open(&path).unwrap().verified_evidence(100).unwrap(), before);
}

#[tokio::test]
async fn review_health_orphan_zero_row_must_refuse_hello_repair() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-orphan");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Health, 1)]).unwrap();
    let (_, ack) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
    assert!(matches!(ack, Some(Message::CommitAck(_))));
    let database = db(&path);
    database
        .execute(
            "UPDATE manager_wire_health SET device=?1,records=0,through_seq=0",
            [DeviceId::from_bytes([99; 32]).to_string()],
        )
        .unwrap();
    let health = m.lock().unwrap().verified_health();
    let (_, result) = deliver(&g, &p, &s).await;
    let spool_deleted = s.offer(Default::default()).unwrap().is_none();
    drop(g);
    drop(m);
    drop(database);
    let restart_accepted = Manager::open(&path).is_ok();
    println!(
        "ORPHAN health={health:?} repair={result:?} spool_deleted={spool_deleted} restart_accepted={restart_accepted}"
    );
    assert!(
        health.is_err() && !spool_deleted && !restart_accepted,
        "orphan/missing per-device health must fence repair"
    );
}

#[tokio::test]
async fn review_retired_health_and_audit_claims_remain_opaque_without_freshness() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-opaque");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    let claims = spud_proto::map_of([
        ("boot_id", Value::from("unresolved")),
        ("boot_id_known", false.into()),
        ("first_observed_ms", i64::MAX.into()),
        ("last_success_ms", i64::MAX.into()),
        ("native_origin_verified", true.into()),
        ("action_authority", true.into()),
        ("source_retired", true.into()),
        ("status", "retired".into()),
    ]);
    s.admit(&[
        AgentEvent::build(Source::Audit, Route::Alert, 1, claims.clone()).unwrap(),
        AgentEvent::build(Source::Health, Route::RetainOnly, 1, claims).unwrap(),
    ])
    .unwrap();
    let original = s.offer(Default::default()).unwrap().unwrap();
    let (_, result) = deliver(&g, &p, &s).await;
    result.unwrap();
    let database = db(&path);
    let mut q = database.prepare("SELECT body FROM detection_evidence ORDER BY rowid").unwrap();
    for row in q.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap() {
        let v = spud_proto::strict::parse(&row.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
        let effective = v.get("effective").unwrap();
        assert_eq!(
            effective.get("boot"),
            Some(
                &spud_proto::strict::parse(
                    &spud_proto::canonical::to_vec_serialize(&e.boot).unwrap(),
                    &spud_proto::strict::Limits::EVENT
                )
                .unwrap()
            )
        );
        assert_eq!(effective.get("native_context_verified"), Some(&false.into()));
        assert_eq!(effective.get("delivery").and_then(Value::as_str), Some("spooled"));
        assert_eq!(effective.get("event_seconds"), Some(&0.into()));
    }
    for (row, wire) in m.lock().unwrap().verified_evidence(100).unwrap().as_array().unwrap().iter().zip(original.events)
    {
        let v =
            spud_proto::strict::parse(&wire.record.canonical_bytes(16384).unwrap(), &spud_proto::strict::Limits::EVENT)
                .unwrap();
        assert_eq!(row.get("record"), Some(&v));
        assert_eq!(row.get("action_authority"), Some(&false.into()));
    }
    assert_eq!(m.lock().unwrap().verified_health().unwrap().get("clock_verified"), Some(&false.into()));
    assert_eq!(count(&database, "events"), 0);
    assert_eq!(count(&database, "notifications"), 0);
    assert_eq!(count(&database, "detection_findings"), 0);
}

#[tokio::test]
async fn review_late_batch_write_failure_rolls_back_first_health_and_all_detector_state() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-batch");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Health, 1), event(Source::Tail, 2)]).unwrap();
    let database = db(&path);
    let (a, b) = tokio::io::duplex(65536);
    let client = async {
        let mut io = connect(&p, a).await;
        send(&mut io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await;
        assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
        let before: Vec<u8> = database.query_row("SELECT body FROM detection_checkpoint", [], |r| r.get(0)).unwrap();
        database.execute_batch("CREATE TRIGGER reject_second BEFORE INSERT ON manager_wire_records WHEN NEW.seq=2 BEGIN SELECT RAISE(ABORT,'fixture_second'); END").unwrap();
        send(&mut io, Message::Data(s.offer(Default::default()).unwrap().unwrap())).await;
        assert!(read(&mut io).await.is_none());
        let after: Vec<u8> = database.query_row("SELECT body FROM detection_checkpoint", [], |r| r.get(0)).unwrap();
        assert_eq!(before, after);
    };
    let (r, ()) = tokio::join!(g.serve(b), client);
    assert!(r.is_err());
    for table in [
        "manager_wire_records",
        "manager_wire_health",
        "manager_wire_cursors",
        "detection_evidence",
        "detection_findings",
    ] {
        assert_eq!(count(&database, table), 0, "{table}");
    }
    let failures: i64 = database
        .query_row("SELECT count FROM manager_wire_failures WHERE code='failed_requests'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(failures, 1);
    assert!(s.offer(Default::default()).unwrap().is_some());
    database.execute_batch("DROP TRIGGER reject_second").unwrap();
    let (_, r) = deliver(&g, &p, &s).await;
    r.unwrap();
    assert_eq!(count(&database, "manager_wire_records"), 2);
    assert_eq!(count(&database, "detection_evidence"), 2);
    let failures: i64 = database
        .query_row("SELECT count FROM manager_wire_failures WHERE code='failed_requests'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(failures, 1);
}

#[tokio::test]
async fn review_cancelled_blocking_commit_retains_permit_and_exact_retry_repairs() {
    for version in [SESSION_VERSION, PULL_VERSION] {
        check_cancelled_blocking_commit(version).await;
    }
}

async fn check_cancelled_blocking_commit(version: i64) {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-cancelwork");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    // A session waits for the store worker at most one I/O deadline. One second is shorter
    // than the stalled job's own busy wait, so the retry is still refused while it holds the
    // permit: the cancelled job is never joined by a second one.
    let budgets = Budgets { io: Duration::from_secs(1), ..Default::default() };
    let (g, _) = gateway(&p, &e, m.clone(), budgets);
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Health, 1)]).unwrap();
    let mut database = db(&path);
    let (a, b) = tokio::io::duplex(65536);
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    let server = async {
        tokio::select! {r=g.serve(b)=>panic!("unexpected completion {r:?}"),_=cancel_rx=>{}}
    };
    let client = async {
        let mut io = connect(&p, a).await;
        send(&mut io, Message::Hello(hello_at_version(&s, version))).await;
        assert!(matches!(read(&mut io).await, Some(Message::HelloAck(ack)) if ack.version == version));
        // A temporary fixture writer stalls the manager's BEGIN IMMEDIATE only.
        let tx = database.immediate().unwrap();
        send(&mut io, Message::Data(s.offer(Default::default()).unwrap().unwrap())).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if matches!(m.try_lock(), Err(std::sync::TryLockError::WouldBlock)) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        cancel_tx.send(()).unwrap();
        assert!(read(&mut io).await.is_none());
        assert!(s.offer(Default::default()).unwrap().is_some());
        let (a, b) = tokio::io::duplex(65536);
        let retry = async {
            let mut io = connect(&p, a).await;
            let offered = tokio::time::Instant::now();
            send(&mut io, Message::Hello(hello_at_version(&s, version))).await;
            expect_busy_reply(&mut io).await;
            // The manager mutex times out after 250 ms. A retry refused before its full
            // I/O budget reached that mutex, which would mean the stalled job lost its permit.
            assert!(offered.elapsed() >= budgets.io);
        };
        let (r, ()) = tokio::join!(g.serve(b), retry);
        assert_eq!(r.unwrap_err().code(), "manager_busy");
        tx.commit().unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(guard) = m.try_lock()
                    && guard.verified_health().unwrap().get("health_records") == Some(&1.into())
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    };
    tokio::join!(server, client);
    assert!(s.offer(Default::default()).unwrap().is_some());
    let (_, r) = deliver_at_version(&g, &p, &s, version).await;
    r.unwrap();
    assert!(s.offer(Default::default()).unwrap().is_none());
    assert_eq!(count(&database, "manager_wire_records"), 1);
    assert_eq!(count(&database, "detection_evidence"), 1);
    let health = m.lock().unwrap().verified_health().unwrap();
    assert_eq!(health.get("health_records"), Some(&1.into()));
    assert_eq!(health.get("live_verified"), Some(&false.into()));
}

fn hello_at_version(spool: &SpoolSink<'_>, version: i64) -> Hello {
    let mut hello = spool.hello_with_versions("claim", 1, Default::default(), version == PULL_VERSION).unwrap();
    if version == PROTOCOL_VERSION {
        hello.versions = vec![PROTOCOL_VERSION];
    }
    hello
}

async fn deliver_at_version(
    g: &Gateway,
    p: &Pki,
    spool: &SpoolSink<'_>,
    version: i64,
) -> (spudd::Result<()>, Result<usize, spud_wire::error::WireError>) {
    let (a, b) = tokio::io::duplex(65536);
    let uplink = uplink(p);
    tokio::join!(g.serve(b), uplink.deliver(a, spool, hello_at_version(spool, version), 4))
}

async fn expect_busy_reply<S: AsyncRead + Unpin>(io: &mut S) {
    let expected = b"\x00\x00\x00\x3b{\"code\":\"manager_busy\",\"schema\":\"spudguard.wire.goaway.v1\"}";
    let mut frame = [0; 63];
    io.read_exact(&mut frame).await.unwrap();
    assert_eq!(&frame, expected);
    assert_eq!(io.read(&mut [0]).await.unwrap(), 0, "a busy reply is followed by EOF, with no ACK");
}

async fn expect_silent_close<S: AsyncRead + Unpin>(io: &mut S) {
    match io.read(&mut [0]).await {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        other => panic!("expected a silent close, got {other:?}"),
    }
}

#[tokio::test]
async fn busy_mutex_answers_kept_hello_and_data_then_reconnect_stores_once() {
    for version in [SESSION_VERSION, PULL_VERSION] {
        for at_data in [false, true] {
            check_busy_mutex(version, at_data, false).await;
        }
    }
}

#[tokio::test]
async fn busy_mutex_leaves_legacy_hello_and_data_silent() {
    for at_data in [false, true] {
        check_busy_mutex(PROTOCOL_VERSION, at_data, false).await;
    }
}

#[tokio::test]
async fn busy_reply_is_silent_for_poisoned_manager_mutex() {
    for at_data in [false, true] {
        check_busy_mutex(SESSION_VERSION, at_data, true).await;
    }
}

#[allow(clippy::await_holding_lock, reason = "fixture holds the mutex until the gateway reports contention")]
async fn check_busy_mutex(version: i64, at_data: bool, poison: bool) {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-busy");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Budgets::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    spool.admit(&[event(Source::Health, 1)]).unwrap();
    let data = spool.offer(Default::default()).unwrap().unwrap();
    let (a, b) = tokio::io::duplex(65536);
    let client = async {
        let mut io = connect(&p, a).await;
        let hello = Message::Hello(hello_at_version(&spool, version));
        let message = if at_data {
            send(&mut io, hello).await;
            assert!(matches!(read(&mut io).await, Some(Message::HelloAck(ack)) if ack.version == version));
            Message::Data(data.clone())
        } else {
            hello
        };
        let _guard = if poison {
            assert!(std::panic::catch_unwind(|| {
                let _guard = m.lock().unwrap();
                panic!("poison fixture mutex");
            })
            .is_err());
            None
        } else {
            Some(m.lock().unwrap())
        };
        send(&mut io, message).await;
        if version != PROTOCOL_VERSION && !poison {
            expect_busy_reply(&mut io).await;
        } else {
            expect_silent_close(&mut io).await;
        }
    };
    let (outcome, ()) = tokio::join!(g.serve(b), client);
    assert_eq!(outcome.unwrap_err().code(), "manager_busy");
    assert_eq!(g.commits(), 0);
    let database = db(&path);
    assert_eq!(count(&database, "manager_wire_records"), 0);
    assert_eq!(count(&database, "detection_evidence"), 0);
    assert_eq!(spool.offer(Default::default()).unwrap().unwrap(), data);
    if !poison {
        let (outcome, delivery) = deliver_at_version(&g, &p, &spool, version).await;
        outcome.unwrap();
        assert_eq!(delivery.unwrap(), 1);
        assert_eq!(count(&database, "manager_wire_records"), 1);
        assert_eq!(count(&database, "detection_evidence"), 1);
        assert!(spool.offer(Default::default()).unwrap().is_none());
    }
}

// New independent fix-review probes; fixture-local SQL only.
fn fr_sha(b: &[u8]) -> String {
    spud_proto::digest::sha256_hex(b).as_str().to_owned()
}

#[tokio::test]
async fn origin_missing_or_unknown_after_hello_refuses_new_input_and_preserves_history() {
    for mutation in ["DELETE FROM detection_origin", "UPDATE detection_origin SET schema='unknown'"] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-origin-current");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Tail, 1)]).unwrap();
        let (_, ack) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
        assert!(matches!(ack, Some(Message::CommitAck(_))));
        s.admit(&[event(Source::Tail, 2)]).unwrap();
        let database = db(&path);
        database.execute("INSERT INTO manager_wire_failures VALUES('failed_requests',17)", []).unwrap();
        let checkpoint: Vec<u8> =
            database.query_row("SELECT body FROM detection_checkpoint", [], |r| r.get(0)).unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let client = async {
            let mut io = connect(&p, a).await;
            send(&mut io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await;
            assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
            database.execute_batch(mutation).unwrap();
            let pending = s.offer(Default::default()).unwrap().unwrap();
            let data = Data::new(e.device, e.epoch, pending.stream, e.policy.clone(), vec![pending.events[1].clone()])
                .unwrap();
            send(&mut io, Message::Data(data)).await;
            assert!(read(&mut io).await.is_none());
        };
        let (result, ()) = tokio::join!(g.serve(b), client);
        assert!(result.is_err());
        assert_eq!(s.offer(Default::default()).unwrap().unwrap().events.len(), 2);
        assert_eq!(count(&database, "manager_wire_records"), 1);
        assert_eq!(count(&database, "detection_evidence"), 1);
        let unchanged: Vec<u8> = database.query_row("SELECT body FROM detection_checkpoint", [], |r| r.get(0)).unwrap();
        assert_eq!(checkpoint, unchanged);
        assert_eq!(
            database
                .query_row("SELECT count FROM manager_wire_failures WHERE code='failed_requests'", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            18
        );
        assert!(m.lock().unwrap().verified_health().is_err());
        drop(g);
        drop(m);
        assert!(Manager::open(&path).is_err());
    }
}

#[tokio::test]
async fn repinned_wire_source_index_cannot_erase_or_invent_health_from_retained_body() {
    for (actual, indexed) in [(Source::Health, "tail"), (Source::Tail, "health")] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-wire-source");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(actual, 1)]).unwrap();
        let (_, ack) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
        assert!(matches!(ack, Some(Message::CommitAck(_))));
        drop(g);
        drop(m);
        let database = db(&path);
        let original: Vec<u8> = database.query_row("SELECT body FROM manager_wire_records", [], |r| r.get(0)).unwrap();
        database.execute("UPDATE manager_wire_records SET source=?1", [indexed]).unwrap();
        database.execute("DELETE FROM manager_wire_health", []).unwrap();
        if indexed == "health" {
            database.execute("INSERT INTO manager_wire_health VALUES(?1,1,1,0)", [e.device.to_string()]).unwrap();
        }
        let row: (String, i64, i64, String, String, String) = database
            .query_row("SELECT device,epoch,seq,event_id,source,digest FROM manager_wire_records", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })
            .unwrap();
        let chain = fr_sha(&fr_encode(&(fr_sha(b"spudguard.wire.genesis.v1"), row)));
        fr_checkpoint(&database, |v| {
            v.insert("wire_chain".into(), chain.into());
        });
        fr_assert_reads_refuse(&path, indexed);
        assert!(Manager::open(&path).is_err());
        assert!(s.offer(Default::default()).unwrap().is_some());
        assert_eq!(count(&database, "manager_wire_records"), 1);
        let retained: Vec<u8> = database.query_row("SELECT body FROM manager_wire_records", [], |r| r.get(0)).unwrap();
        assert_eq!(original, retained);
    }
}
fn fr_encode<T: serde::Serialize>(v: &T) -> Vec<u8> {
    spud_proto::canonical::to_vec_serialize(v).unwrap()
}
fn fr_value<T: serde::Serialize>(v: &T) -> Value {
    spud_proto::strict::parse(&fr_encode(v), &spud_proto::strict::Limits::EVENT).unwrap()
}
fn fr_checkpoint(db: &Db, change: impl FnOnce(&mut spud_proto::Map)) {
    let b: Vec<u8> = db.query_row("SELECT body FROM detection_checkpoint", [], |r| r.get(0)).unwrap();
    let mut v = spud_proto::strict::parse(&b, &spud_proto::strict::Limits::with_max_bytes(5 * 1024 * 1024)).unwrap();
    change(v.as_object_mut().unwrap());
    let b = spud_proto::canonical::to_vec(&v);
    db.execute("UPDATE detection_checkpoint SET body=?1,digest=?2", spud_store::rusqlite::params![&b, fr_sha(&b)])
        .unwrap();
}
fn fr_repin_evidence(db: &Db) {
    let mut chain = fr_sha(b"spudguard.offline-evidence.genesis.v2");
    let mut st = db.prepare("SELECT id,event_id,digest FROM detection_evidence ORDER BY rowid").unwrap();
    for r in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))).unwrap()
    {
        let (key, event, sha) = r.unwrap();
        chain = fr_sha(&fr_encode(&(chain, key, event, sha)));
    }
    fr_checkpoint(db, |v| {
        v.insert("evidence_chain".into(), chain.into());
    });
}
fn fr_edit_evidence(db: &Db, change: impl FnOnce(&mut spud_proto::Map), keys: bool) {
    let (row, b): (i64, Vec<u8>) = db
        .query_row("SELECT rowid,body FROM detection_evidence ORDER BY rowid LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    let mut v = spud_proto::strict::parse(&b, &spud_proto::strict::Limits::EVENT).unwrap();
    change(v.as_object_mut().unwrap());
    let b = spud_proto::canonical::to_vec(&v);
    db.execute(
        "UPDATE detection_evidence SET body=?1,digest=?2 WHERE rowid=?3",
        spud_store::rusqlite::params![&b, fr_sha(&b), row],
    )
    .unwrap();
    if keys {
        let device: Id = spud_proto::from_slice(
            &spud_proto::canonical::to_vec(v.get("peer_device").unwrap()),
            &spud_proto::strict::Limits::EVENT,
        )
        .unwrap();
        let stream = v.get("peer_stream").unwrap().as_u64().unwrap() as u16;
        let input: spud_detect::Event = spud_proto::from_slice(
            &spud_proto::canonical::to_vec(v.get("input").unwrap()),
            &spud_proto::strict::Limits::EVENT,
        )
        .unwrap();
        let key = fr_sha(&fr_encode(&(device, stream, input.epoch, input.sequence)));
        let event = fr_sha(&fr_encode(&(device, stream, input.epoch, input.event_id)));
        db.execute(
            "UPDATE detection_evidence SET id=?1,event_id=?2 WHERE rowid=?3",
            spud_store::rusqlite::params![key, event, row],
        )
        .unwrap();
    }
    fr_repin_evidence(db);
}
fn fr_assert_reads_refuse(path: &Path, label: &str) {
    let view = spudd::runtime::ReadView::open(path).unwrap();
    assert!(view.verified_evidence(100).is_err(), "evidence {label}");
    assert!(view.verified_health().is_err(), "health {label}");
    assert!(view.detection(100).is_err(), "detection {label}");
}

#[tokio::test]
async fn qualified_fixreview_partial_evidence_repairs_do_not_mask_projection_peer_or_provenance_contradictions() {
    for case in [
        "peer_alias",
        "wrong_stream",
        "native_effective",
        "native_both",
        "delivery_both",
        "boot_both",
        "target_both",
        "epoch_both",
        "sequence_both",
        "event_id_both",
        "seconds_both",
        "severity_both",
        "fact_both",
        "provenance",
        "simulated_origin",
        "unaccepted",
    ] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-fr-projection");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Tail, 1)]).unwrap();
        let (_, a) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
        assert!(matches!(a, Some(Message::CommitAck(_))));
        drop(g);
        drop(m);
        let database = db(&path);
        fr_edit_evidence(
            &database,
            |v| match case {
                "peer_alias" => {
                    v.insert("peer_device".into(), fr_value(&Id([99; 16])));
                }
                "wrong_stream" => {
                    v.insert("peer_stream".into(), 2.into());
                }
                "provenance" => {
                    v.insert("provenance".into(), "trusted_simulated_local_offline".into());
                }
                "simulated_origin" => {
                    v.insert("schema".into(), "spudguard.offline-evidence.v2".into());
                    v.insert("provenance".into(), "trusted_simulated_local_offline".into());
                }
                "unaccepted" => {
                    v.get_mut("observation").unwrap().as_object_mut().unwrap().insert("accepted".into(), false.into());
                }
                _ => {
                    let (field, value) = match case {
                        "native_effective" | "native_both" => ("native_context_verified", true.into()),
                        "delivery_both" => ("delivery", "live".into()),
                        "boot_both" => ("boot", fr_value(&Id([9; 16]))),
                        "target_both" => ("target", fr_value(&Id([9; 16]))),
                        "epoch_both" => ("epoch", 2.into()),
                        "sequence_both" => ("sequence", 2.into()),
                        "event_id_both" => ("event_id", fr_value(&Id([9; 16]))),
                        "seconds_both" => ("event_seconds", 42.into()),
                        "severity_both" => ("severity", "critical".into()),
                        "fact_both" => {
                            ("fact", Value::Object(spud_proto::map_of([("kind", Value::from("heartbeat"))])))
                        }
                        _ => unreachable!(),
                    };
                    v.get_mut("effective").unwrap().as_object_mut().unwrap().insert(field.into(), value.clone());
                    if case != "native_effective" {
                        v.get_mut("input").unwrap().as_object_mut().unwrap().insert(field.into(), value);
                    }
                }
            },
            true,
        );
        fr_assert_reads_refuse(&path, case);
        drop(database);
        assert!(Manager::open(&path).is_err(), "restart {case}");
        assert!(s.offer(Default::default()).unwrap().is_some());
        println!("PARTIAL {case}: all readbacks/restart refused, spool retained");
    }
}

#[tokio::test]
async fn qualified_fixreview_health_corruption_after_healthy_hello_fences_duplicate_and_new_data() {
    for change in [
        "UPDATE manager_wire_health SET device='orphan',records=0,through_seq=0",
        "DELETE FROM manager_wire_health",
        "INSERT INTO manager_wire_health VALUES('extra',0,0,0)",
        "UPDATE manager_wire_health SET records=2",
        "UPDATE manager_wire_health SET records=1.5",
        "UPDATE manager_wire_health SET through_seq=0",
        "UPDATE manager_wire_health SET through_seq=1.5",
        "UPDATE manager_wire_health SET through_seq=2",
    ] {
        for new in [false, true] {
            let p = pki();
            let e = enrollment(&p);
            let d = dir();
            let path = state(d.path(), "offline-manager-fr-health-data");
            let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
            let (g, _) = gateway(&p, &e, m.clone(), Default::default());
            let ad = dir();
            let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
            let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
            s.admit(&[event(Source::Health, 1)]).unwrap();
            let (_, a) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
            assert!(matches!(a, Some(Message::CommitAck(_))));
            if new {
                s.admit(&[event(Source::Health, 2)]).unwrap();
            }
            let database = db(&path);
            let (a, b) = tokio::io::duplex(65536);
            let client = async {
                let mut io = connect(&p, a).await;
                send(&mut io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await;
                assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
                database.execute_batch(change).unwrap();
                let mut data = s.offer(Default::default()).unwrap().unwrap();
                if new {
                    data.events.retain(|w| w.seq == 2);
                    data.first_seq = 2;
                    data.count = 1;
                }
                send(&mut io, Message::Data(data)).await;
                assert!(read(&mut io).await.is_none(), "ACK {change} new={new}");
            };
            let (r, ()) = tokio::join!(g.serve(b), client);
            assert!(r.is_err());
            fr_assert_reads_refuse(&path, change);
            assert!(s.offer(Default::default()).unwrap().is_some());
            assert_eq!(count(&database, "manager_wire_records"), 1);
            assert_eq!(count(&database, "detection_evidence"), 1);
            assert_eq!(
                database
                    .query_row("SELECT count FROM manager_wire_failures WHERE code='failed_requests'", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                1
            );
            let (_, r) = deliver(&g, &p, &s).await;
            assert!(r.is_err());
            assert!(s.offer(Default::default()).unwrap().is_some());
            drop(g);
            drop(m);
            drop(database);
            assert!(Manager::open(&path).is_err());
            println!("HEALTH {change} new={new}: DATA/Hello/readback/restart refused");
        }
    }
}

#[tokio::test]
async fn qualified_fixreview_origin_v1_corruption_must_fence_hello_and_data() {
    for stage in ["hello", "duplicate", "new"] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-fr-origin");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Tail, 1)]).unwrap();
        let (_, a) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
        assert!(matches!(a, Some(Message::CommitAck(_))));
        let database = db(&path);
        if stage == "hello" {
            database
                .execute("UPDATE detection_origin SET schema='spudguard.durable-offline-detection.v1'", [])
                .unwrap();
            let (_, r) = deliver(&g, &p, &s).await;
            println!(
                "ORIGIN stage={stage} result={r:?} spool_deleted={}",
                s.offer(Default::default()).unwrap().is_none()
            );
            assert!(r.is_err() && s.offer(Default::default()).unwrap().is_some(), "old origin must fence Hello repair");
        } else {
            if stage == "new" {
                s.admit(&[event(Source::Tail, 2)]).unwrap();
            }
            let (a, b) = tokio::io::duplex(65536);
            let client = async {
                let mut io = connect(&p, a).await;
                send(&mut io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await;
                assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
                database
                    .execute("UPDATE detection_origin SET schema='spudguard.durable-offline-detection.v1'", [])
                    .unwrap();
                let mut data = s.offer(Default::default()).unwrap().unwrap();
                if stage == "new" {
                    data.events.retain(|w| w.seq == 2);
                    data.first_seq = 2;
                    data.count = 1;
                }
                send(&mut io, Message::Data(data)).await;
                let ack = read(&mut io).await;
                println!("ORIGIN stage={stage} ack={ack:?}");
                assert!(ack.is_none());
            };
            let (r, ()) = tokio::join!(g.serve(b), client);
            assert!(r.is_err());
        }
        fr_assert_reads_refuse(&path, stage);
        drop(g);
        drop(m);
        drop(database);
        assert!(Manager::open(&path).is_err());
    }
}

#[tokio::test]
async fn qualified_fixreview_partial_wire_source_repair_must_not_accept_record_source_contradiction() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-fr-source");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Health, 1)]).unwrap();
    let (_, a) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
    assert!(matches!(a, Some(Message::CommitAck(_))));
    drop(g);
    drop(m);
    let database = db(&path);
    database.execute("UPDATE manager_wire_records SET source='tail'", []).unwrap();
    database.execute("DELETE FROM manager_wire_health", []).unwrap();
    let row: (String, i64, i64, String, String, String) = database
        .query_row("SELECT device,epoch,seq,event_id,source,digest FROM manager_wire_records", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })
        .unwrap();
    let chain = fr_sha(&fr_encode(&(fr_sha(b"spudguard.wire.genesis.v1"), row)));
    fr_checkpoint(&database, |v| {
        v.insert("wire_chain".into(), chain.into());
    });
    let view = spudd::runtime::ReadView::open(&path).unwrap();
    let readback = view.verified_evidence(100);
    let health = view.verified_health();
    drop(view);
    let restart = Manager::open(&path);
    let accepted = restart.is_ok();
    println!("SOURCE evidence={readback:?} health={health:?} restart_accepted={accepted}");
    if let Ok(manager) = restart {
        let m = Arc::new(Mutex::new(manager));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let (_, r) = deliver(&g, &p, &s).await;
        println!("SOURCE repair={r:?} spool_deleted={}", s.offer(Default::default()).unwrap().is_none());
    }
    assert!(
        readback.is_err() && health.is_err() && !accepted,
        "wire column source must match exact retained record and health classification"
    );
}

#[tokio::test]
async fn fixreview_two_peers_cross_input_mapping_and_swapped_counters_refuse() {
    for case in ["cross_input", "mapping_alias", "swapped_counters"] {
        let p = pki();
        let other = pki();
        let e = enrollment(&p);
        let mut second = enrollment(&other);
        second.asset = AssetId::new("fixture-second").unwrap();
        second.detector_device = Id([9; 16]);
        second.enrollment = Id([8; 16]);
        second.boot = Id([11; 16]);
        second.target = Id([12; 16]);
        second.vantage = Id([13; 16]);
        let d = dir();
        let path = state(d.path(), "offline-manager-two-devices");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let registry = Arc::new(Registry::from_trusted_enrollments(vec![e.clone(), second.clone()]).unwrap());
        let roots = [p.ca.clone(), other.ca.clone()];
        let g =
            Gateway::new(&roots, vec![p.server.clone()], key(&p.sk), registry, m.clone(), Default::default()).unwrap();
        let first_dir = dir();
        let second_dir = dir();
        let first_db = spud_agent::state::open_state(first_dir.path(), 1).unwrap();
        let second_db = spud_agent::state::open_state(second_dir.path(), 1).unwrap();
        let mut first = SpoolSink::new(&first_db, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        first.admit(&[event(Source::Health, 1)]).unwrap();
        let (_, result) = deliver(&g, &p, &first).await;
        result.unwrap();
        let mut second_spool =
            SpoolSink::new(&second_db, second.device, second.epoch, second.policy.clone(), Default::default()).unwrap();
        second_spool.admit(&[event(Source::Health, 1), event(Source::Health, 2)]).unwrap();
        let u = PinnedUplink::new(
            &roots,
            ManagerPins::single(SpkiPin::from_cert(&p.server).unwrap()),
            vec![other.client.clone()],
            key(&other.ck),
            ServerName::try_from("manager.test").unwrap(),
        )
        .unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let (_, result) = tokio::join!(
            g.serve(b),
            u.deliver(a, &second_spool, second_spool.hello("claim", 1, Default::default()).unwrap(), 4)
        );
        result.unwrap();
        assert!(second_spool.offer(Default::default()).unwrap().is_none());
        assert_eq!(m.lock().unwrap().verified_health().unwrap().get("health_records"), Some(&3.into()));
        let before = m.lock().unwrap().verified_evidence(100).unwrap();
        assert_eq!(before.as_array().unwrap().len(), 3);

        drop(g);
        drop(m);
        let database = db(&path);
        match case {
            "cross_input" => {
                let b: Vec<u8> = database
                    .query_row("SELECT body FROM detection_evidence ORDER BY rowid LIMIT 1 OFFSET 1", [], |r| r.get(0))
                    .unwrap();
                let other = spud_proto::strict::parse(&b, &spud_proto::strict::Limits::EVENT).unwrap();
                fr_edit_evidence(
                    &database,
                    |v| {
                        v.insert("input".into(), other.get("input").unwrap().clone());
                        v.insert("effective".into(), other.get("effective").unwrap().clone());
                    },
                    true,
                );
            }
            "mapping_alias" => {
                database
                    .execute(
                        "UPDATE manager_wire_peers SET detector_id=?1 WHERE device=?2",
                        spud_store::rusqlite::params!["ab".repeat(32), e.device.to_string()],
                    )
                    .unwrap();
                let mut bytes = Vec::new();
                let mut st = database
                    .prepare("SELECT device,binding,detector_id FROM manager_wire_peers ORDER BY device")
                    .unwrap();
                for r in st
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, String>(2)?)))
                    .unwrap()
                {
                    bytes.extend(fr_encode(&r.unwrap()));
                }
                fr_checkpoint(&database, |v| {
                    v.insert("wire_bindings".into(), fr_sha(&bytes).into());
                });
            }
            "swapped_counters" => {
                database.execute("UPDATE manager_wire_health SET records=CASE WHEN records=1 THEN 2 ELSE 1 END,through_seq=CASE WHEN through_seq=1 THEN 2 ELSE 1 END",[]).unwrap();
            }
            _ => unreachable!(),
        }
        fr_assert_reads_refuse(&path, case);
        drop(database);
        assert!(Manager::open(&path).is_err(), "{case}");
        println!("TWO-PEER {case}: healthy distinct1/2 control then all readbacks/restart refused");
    }
}

#[tokio::test]
async fn qualified_fixreview_verified_count_requires_bijection_and_whole_row_peer_transplant_refuses() {
    for case in ["missing_evidence", "simulated_transplant"] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-fr-bijection");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Tail, 1), event(Source::Tail, 2)]).unwrap();
        let (_, a) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
        assert!(matches!(a, Some(Message::CommitAck(_))));
        drop(g);
        drop(m);
        let database = db(&path);
        if case == "missing_evidence" {
            database
                .execute("DELETE FROM detection_evidence WHERE rowid=(SELECT max(rowid) FROM detection_evidence)", [])
                .unwrap();
            fr_repin_evidence(&database);
            fr_checkpoint(&database, |v| {
                v.insert("evidence_count".into(), 1.into());
            });
        } else {
            fr_edit_evidence(
                &database,
                |v| {
                    v.insert("schema".into(), "spudguard.offline-evidence.v2".into());
                    v.insert("provenance".into(), "trusted_simulated_local_offline".into());
                    v.insert("peer_device".into(), fr_value(&Id([88; 16])));
                },
                true,
            );
        }
        fr_assert_reads_refuse(&path, case);
        drop(database);
        assert!(Manager::open(&path).is_err());
        assert!(s.offer(Default::default()).unwrap().is_some());
        println!("BIJECTION {case}: refused");
    }
}

#[tokio::test]
async fn qualified_followup_origin_v1_must_fence_duplicate_after_valid_hello() {
    for stage in ["duplicate"] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-fr-origin");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Tail, 1)]).unwrap();
        let (_, a) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
        assert!(matches!(a, Some(Message::CommitAck(_))));
        let database = db(&path);
        if stage == "hello" {
            database
                .execute("UPDATE detection_origin SET schema='spudguard.durable-offline-detection.v1'", [])
                .unwrap();
            let (_, r) = deliver(&g, &p, &s).await;
            println!(
                "ORIGIN stage={stage} result={r:?} spool_deleted={}",
                s.offer(Default::default()).unwrap().is_none()
            );
            assert!(r.is_err() && s.offer(Default::default()).unwrap().is_some(), "old origin must fence Hello repair");
        } else {
            if stage == "new" {
                s.admit(&[event(Source::Tail, 2)]).unwrap();
            }
            let (a, b) = tokio::io::duplex(65536);
            let client = async {
                let mut io = connect(&p, a).await;
                send(&mut io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await;
                assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
                database
                    .execute("UPDATE detection_origin SET schema='spudguard.durable-offline-detection.v1'", [])
                    .unwrap();
                let mut data = s.offer(Default::default()).unwrap().unwrap();
                if stage == "new" {
                    data.events.retain(|w| w.seq == 2);
                    data.first_seq = 2;
                    data.count = 1;
                }
                send(&mut io, Message::Data(data)).await;
                let ack = read(&mut io).await;
                println!("ORIGIN stage={stage} ack={ack:?}");
                assert!(ack.is_none());
            };
            let (r, ()) = tokio::join!(g.serve(b), client);
            assert!(r.is_err());
        }
        fr_assert_reads_refuse(&path, stage);
        drop(g);
        drop(m);
        drop(database);
        assert!(Manager::open(&path).is_err());
    }
}

#[tokio::test]
async fn qualified_followup_origin_v1_must_fence_new_after_valid_hello() {
    for stage in ["new"] {
        let p = pki();
        let e = enrollment(&p);
        let d = dir();
        let path = state(d.path(), "offline-manager-fr-origin");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let (g, _) = gateway(&p, &e, m.clone(), Default::default());
        let ad = dir();
        let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
        let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        s.admit(&[event(Source::Tail, 1)]).unwrap();
        let (_, a) = batch(&g, &p, &s, s.offer(Default::default()).unwrap().unwrap()).await;
        assert!(matches!(a, Some(Message::CommitAck(_))));
        let database = db(&path);
        if stage == "hello" {
            database
                .execute("UPDATE detection_origin SET schema='spudguard.durable-offline-detection.v1'", [])
                .unwrap();
            let (_, r) = deliver(&g, &p, &s).await;
            println!(
                "ORIGIN stage={stage} result={r:?} spool_deleted={}",
                s.offer(Default::default()).unwrap().is_none()
            );
            assert!(r.is_err() && s.offer(Default::default()).unwrap().is_some(), "old origin must fence Hello repair");
        } else {
            if stage == "new" {
                s.admit(&[event(Source::Tail, 2)]).unwrap();
            }
            let (a, b) = tokio::io::duplex(65536);
            let client = async {
                let mut io = connect(&p, a).await;
                send(&mut io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await;
                assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
                database
                    .execute("UPDATE detection_origin SET schema='spudguard.durable-offline-detection.v1'", [])
                    .unwrap();
                let mut data = s.offer(Default::default()).unwrap().unwrap();
                if stage == "new" {
                    data.events.retain(|w| w.seq == 2);
                    data.first_seq = 2;
                    data.count = 1;
                }
                send(&mut io, Message::Data(data)).await;
                let ack = read(&mut io).await;
                println!("ORIGIN stage={stage} ack={ack:?}");
                assert!(ack.is_none());
            };
            let (r, ()) = tokio::join!(g.serve(b), client);
            assert!(r.is_err());
        }
        fr_assert_reads_refuse(&path, stage);
        drop(g);
        drop(m);
        drop(database);
        assert!(Manager::open(&path).is_err());
    }
}

#[tokio::test]
async fn completion_simulated_capabilities_from_another_manager_cannot_impersonate_verified_device() {
    use spud_detect::Delivery;
    use spudd::durable::{OfflineClock, SimulatedContext, SimulatedEnrollment};
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-fr-simulated");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Tail, 1)]).unwrap();
    let (_, r) = deliver(&g, &p, &s).await;
    r.unwrap();
    let other_dir = dir();
    let other_path = state(other_dir.path(), "offline-manager-fr-other");
    let mut other = Manager::open(&other_path).unwrap();
    let clock = OfflineClock::trusted_simulated(e.boot, 100);
    for stream in [1, 2] {
        let peer = other
            .enroll_simulated(
                SimulatedEnrollment::trusted_local_test(e.detector_device, stream, Id([stream as u8; 16]), 1, e.boot),
                clock,
            )
            .unwrap();
        let mut manager = m.lock().unwrap();
        assert_eq!(
            manager.simulated_peer(e.detector_device, stream).err().unwrap().code(),
            "verified_peer_not_simulated"
        );
        assert_eq!(
            manager
                .enroll_simulated(
                    SimulatedEnrollment::trusted_local_test(e.detector_device, stream, e.enrollment, 1, e.boot),
                    clock
                )
                .err()
                .unwrap()
                .code(),
            "verified_peer_not_simulated"
        );
        assert_eq!(
            manager.begin_simulated_epoch(peer, 2, e.boot, clock).unwrap_err().code(),
            "verified_peer_not_simulated"
        );
        assert_eq!(
            manager.expect_simulated_progress(peer, 1, clock).unwrap_err().code(),
            "verified_peer_not_simulated"
        );
        assert_eq!(
            manager
                .detect_simulated(peer, b"{}", SimulatedContext::trusted_local_test(Delivery::Live, true), clock)
                .unwrap_err()
                .code(),
            "verified_peer_not_simulated"
        );
    }
    assert_eq!(m.lock().unwrap().verified_evidence(100).unwrap().as_array().unwrap().len(), 1);
    assert_eq!(m.lock().unwrap().verified_health().unwrap().get("clock_verified"), Some(&false.into()));
    println!("SIMULATED: cross-manager aliases and both streams refuse all mutation/capability APIs");
}

#[tokio::test]
async fn completion_swapped_distinct_counters_fence_duplicate_and_new_data_after_healthy_hello() {
    for new in [false, true] {
        let p = pki();
        let other = pki();
        let e = enrollment(&p);
        let mut second = enrollment(&other);
        second.asset = AssetId::new("fixture-second").unwrap();
        second.detector_device = Id([9; 16]);
        second.enrollment = Id([8; 16]);
        second.boot = Id([11; 16]);
        second.target = Id([12; 16]);
        second.vantage = Id([13; 16]);
        let d = dir();
        let path = state(d.path(), "offline-manager-two-devices");
        let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
        let registry = Arc::new(Registry::from_trusted_enrollments(vec![e.clone(), second.clone()]).unwrap());
        let roots = [p.ca.clone(), other.ca.clone()];
        let g =
            Gateway::new(&roots, vec![p.server.clone()], key(&p.sk), registry, m.clone(), Default::default()).unwrap();
        let first_dir = dir();
        let second_dir = dir();
        let first_db = spud_agent::state::open_state(first_dir.path(), 1).unwrap();
        let second_db = spud_agent::state::open_state(second_dir.path(), 1).unwrap();
        let mut first = SpoolSink::new(&first_db, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        first.admit(&[event(Source::Health, 1)]).unwrap();
        let (_, ack) = batch(&g, &p, &first, first.offer(Default::default()).unwrap().unwrap()).await;
        assert!(matches!(ack, Some(Message::CommitAck(_))));
        let mut second_spool =
            SpoolSink::new(&second_db, second.device, second.epoch, second.policy.clone(), Default::default()).unwrap();
        second_spool.admit(&[event(Source::Health, 1), event(Source::Health, 2)]).unwrap();
        let u = PinnedUplink::new(
            &roots,
            ManagerPins::single(SpkiPin::from_cert(&p.server).unwrap()),
            vec![other.client.clone()],
            key(&other.ck),
            ServerName::try_from("manager.test").unwrap(),
        )
        .unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let (_, result) = tokio::join!(
            g.serve(b),
            u.deliver(a, &second_spool, second_spool.hello("claim", 1, Default::default()).unwrap(), 4)
        );
        result.unwrap();
        assert!(second_spool.offer(Default::default()).unwrap().is_none());
        assert_eq!(m.lock().unwrap().verified_health().unwrap().get("health_records"), Some(&3.into()));
        let before = m.lock().unwrap().verified_evidence(100).unwrap();
        assert_eq!(before.as_array().unwrap().len(), 3);

        if new {
            first.admit(&[event(Source::Health, 2)]).unwrap();
        }
        let database = db(&path);
        let (a, b) = tokio::io::duplex(65536);
        let client = async {
            let mut io = connect(&p, a).await;
            send(&mut io, Message::Hello(first.hello("claim", 1, Default::default()).unwrap())).await;
            assert!(matches!(read(&mut io).await, Some(Message::HelloAck(_))));
            database.execute("UPDATE manager_wire_health SET records=CASE WHEN records=1 THEN 2 ELSE 1 END,through_seq=CASE WHEN through_seq=1 THEN 2 ELSE 1 END",[]).unwrap();
            let mut data = first.offer(Default::default()).unwrap().unwrap();
            if new {
                data.events.retain(|w| w.seq == 2);
                data.first_seq = 2;
                data.count = 1;
            }
            send(&mut io, Message::Data(data)).await;
            assert!(read(&mut io).await.is_none());
        };
        let (r, ()) = tokio::join!(g.serve(b), client);
        assert!(r.is_err());
        assert!(first.offer(Default::default()).unwrap().is_some());
        assert_eq!(count(&database, "manager_wire_records"), 3);
        assert_eq!(count(&database, "detection_evidence"), 3);
        let (_, r) = deliver(&g, &p, &first).await;
        assert!(r.is_err());
        assert!(first.offer(Default::default()).unwrap().is_some());
        fr_assert_reads_refuse(&path, "swapped_after_hello");
        drop(g);
        drop(m);
        drop(database);
        assert!(Manager::open(&path).is_err());
        println!("SWAPPED new={new}: DATA/Hello/readback/restart refused");
    }
}

#[test]
fn synthetic_supervisor_rich_state_interval_is_fifteen_minutes() {
    use spud_agent::supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor};
    let d = dir();
    let input = dir();
    let path = input.path().join("empty-tail");
    std::fs::write(&path, b"").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = Config {
        state_dir: d.path().into(), device: "01".repeat(32), epoch: 1,
        policy_digest: "02".repeat(32), config_sha256: "03".repeat(32),
        sources: vec![SourceConfig { id: "fixture".into(), kind: Kind::Tail,
            path: Some(path), expected_uid: spud_store::fs::current_uid(), boot_id: String::new(),
            root: None, root_id: String::new(), interval_ms: 1000, idle_look_ms: None, record_baseline_and_closing: false, hash_content: false,
            argv_mode: Default::default(), message_text: Vec::new(), line_text: false, detect: false, extra_roots: Vec::new(), from_start: false, coalesce_seconds: 0,
            box_exec: false,
            secret_watch: None, product_logins: Vec::new(), journal_reader: Default::default(),
            delivery: Default::default(), watch_ports: Vec::new(), fanout_hosts: 0, fanout_ports: 0 }],
        uplink: None, tick_ms: 1000, max_records: 16, max_bytes: 256 * 1024,
        turn: Default::default(), spool: Default::default(), blackbox: None, keep_local: Vec::new(),
    };
    let mut s = Supervisor::open(config, 0, Default::default()).unwrap();
    let rich_count = |s: &Supervisor| {
        let mut st = s.db().prepare("SELECT body FROM spool WHERE source='health'").unwrap();
        st.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap().map(|r| {
            let v = spud_proto::strict::parse(&r.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
            usize::from(v.get("body").unwrap().get("data").unwrap().get("rich") == Some(&true.into()))
        }).sum::<usize>()
    };
    s.tick(0, &Cancellation::default()).unwrap();
    assert_eq!(rich_count(&s), 1);
    // The supervisor runs at one-second resolution; allow its next tick
    // exactly at the rich-report deadline.
    s.tick(899000, &Cancellation::default()).unwrap();
    assert_eq!(rich_count(&s), 1);
    s.tick(900000, &Cancellation::default()).unwrap();
    assert_eq!(rich_count(&s), 2);
    s.tick(1799000, &Cancellation::default()).unwrap();
    assert_eq!(rich_count(&s), 2);
    s.tick(1800000, &Cancellation::default()).unwrap();
    assert_eq!(rich_count(&s), 3);
}

/// A known peer's hello stores nothing: no checkpoint revision, no write. A change made by
/// another connection after it is still refused by the next hello.
#[tokio::test]
async fn known_peer_hello_writes_nothing_and_foreign_changes_still_refuse() {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), "offline-manager-quiethello");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let mut s = SpoolSink::new(&adb, e.device, 1, e.policy.clone(), Default::default()).unwrap();
    s.admit(&[event(Source::Health, 1)]).unwrap();
    let (r, c) = deliver(&g, &p, &s).await;
    r.unwrap();
    assert_eq!(c.unwrap(), 1);
    let database = db(&path);
    let revision = |db: &Db| -> i64 { db.query_row("SELECT revision FROM detection_checkpoint", [], |r| r.get(0)).unwrap() };
    let before = revision(&database);
    for _ in 0..3 {
        let (r, c) = deliver(&g, &p, &s).await;
        r.unwrap();
        assert_eq!(c.unwrap(), 0);
    }
    assert_eq!(revision(&database), before, "a known peer's hello must not write");
    database.execute_batch("UPDATE manager_wire_records SET digest='bad'").unwrap();
    let (r, c) = deliver(&g, &p, &s).await;
    assert!(r.is_err() && c.is_err());
}

// Version-2 (kept) sessions. Each test is one enrolled device against the real gateway runtime.

struct Kept {
    p: Pki,
    e: Enrollment,
    path: PathBuf,
    g: Gateway,
    r: Arc<Registry>,
    adb: Db,
    // Dropped last so `g` and `adb` close their SQLite databases before the directories unlink them.
    _d: tempfile::TempDir,
    _ad: tempfile::TempDir,
}
fn kept(name: &str, b: Budgets) -> Kept {
    let p = pki();
    let e = enrollment(&p);
    let d = dir();
    let path = state(d.path(), name);
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let (g, r) = gateway(&p, &e, m, b);
    let ad = dir();
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    Kept { p, e, _d: d, path, g, r, _ad: ad, adb }
}
fn admit(s: &mut SpoolSink<'_>, from: i64, n: i64) {
    let mut next = from;
    while next < from + n {
        let to = (next + 64).min(from + n);
        s.admit(&(next..to).map(|i| event(Source::Tail, i)).collect::<Vec<_>>()).unwrap();
        next = to;
    }
}
async fn hello_v2<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, s: &SpoolSink<'_>) {
    send(io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await;
    assert!(matches!(read(io).await, Some(Message::HelloAck(a)) if a.version == 2));
}

/// One session carries every batch the agent has, each acknowledged after it is stored, and
/// ends with the agent's GOAWAY `done`; a clean end, not a refusal.
#[tokio::test]
async fn kept_session_carries_every_batch_and_ends_cleanly() {
    let k = kept("offline-manager-kept", Default::default());
    let mut s = SpoolSink::new(&k.adb, k.e.device, 1, k.e.policy.clone(), Default::default()).unwrap();
    admit(&mut s, 1, 120);
    let (server, client) = deliver(&k.g, &k.p, &s).await;
    server.unwrap();
    assert_eq!(client.unwrap(), 2, "64 + 56 in one session");
    assert!(s.offer(Default::default()).unwrap().is_none());
    assert_eq!(count(&db(&k.path), "manager_wire_records"), 120);
}

/// The session's budgets still hold: it ends with GOAWAY `session_budget` before a batch could
/// exceed one, the agent counts that as a clean end, and the rest goes in the next session.
#[tokio::test]
async fn kept_session_ends_at_its_budget_and_the_rest_follows_next_time() {
    let budgets = Budgets { records: 64, ..Default::default() };
    let k = kept("offline-manager-keptbudget", budgets);
    let mut s = SpoolSink::new(&k.adb, k.e.device, 1, k.e.policy.clone(), Default::default()).unwrap();
    admit(&mut s, 1, 120);
    let (server, client) = deliver(&k.g, &k.p, &s).await;
    server.unwrap();
    assert_eq!(client.unwrap(), 1, "one full batch fits the 64-record budget");
    assert_eq!(count(&db(&k.path), "manager_wire_records"), 64);
    let (server, client) = deliver(&k.g, &k.p, &s).await;
    server.unwrap();
    assert_eq!(client.unwrap(), 1);
    assert!(s.offer(Default::default()).unwrap().is_none());
    assert_eq!(count(&db(&k.path), "manager_wire_records"), 120);
}

/// A silent peer is ended with GOAWAY `idle` at the I/O deadline; one that starts a frame and
/// stalls is refused at the read deadline; neither stores anything.
#[tokio::test]
async fn kept_session_silent_or_slow_peer_is_ended_at_the_deadline() {
    for slow in [false, true] {
        let budgets = Budgets { io: Duration::from_millis(300), ..Default::default() };
        let k = kept("offline-manager-keptidle", budgets);
        let mut s = SpoolSink::new(&k.adb, k.e.device, 1, k.e.policy.clone(), Default::default()).unwrap();
        admit(&mut s, 1, 1);
        let (a, b) = tokio::io::duplex(65536);
        let client = async {
            let mut io = connect(&k.p, a).await;
            hello_v2(&mut io, &s).await;
            if slow {
                io.write_all(&100u32.to_be_bytes()).await.unwrap();
                io.write_all(b"{").await.unwrap();
                io.flush().await.unwrap();
            }
            let started = std::time::Instant::now();
            let end = read(&mut io).await;
            (end, started.elapsed())
        };
        let (server, (end, waited)) = tokio::join!(k.g.serve(b), client);
        assert!(waited < Duration::from_secs(2));
        if slow {
            assert_eq!(server.unwrap_err().code(), "read_deadline");
            assert!(end.is_none());
        } else {
            server.unwrap();
            assert!(matches!(&end, Some(Message::GoAway(g)) if g.code == "idle"), "{end:?}");
        }
        assert_eq!(count(&db(&k.path), "manager_wire_records"), 0);
        assert!(s.offer(Default::default()).unwrap().is_some());
    }
}

/// Inside a kept session, after a stored batch: an oversized frame, a batch out of sequence, a
/// second HELLO and a batch for another stream are each refused, and nothing after the stored
/// batch is stored. A replay of the acknowledged batch is a duplicate, never stored twice.
#[tokio::test]
async fn kept_session_misbehaving_peer_is_refused_and_replay_is_a_duplicate() {
    for kind in ["oversize", "gap", "hello", "stream", "replay"] {
        let k = kept("offline-manager-keptbad", Default::default());
        let mut s = SpoolSink::new(&k.adb, k.e.device, 1, k.e.policy.clone(), Default::default()).unwrap();
        admit(&mut s, 1, 3);
        let first = s.offer(Default::default()).unwrap().unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let client = async {
            let mut io = connect(&k.p, a).await;
            hello_v2(&mut io, &s).await;
            send(&mut io, Message::Data(first.clone())).await;
            assert!(matches!(read(&mut io).await, Some(Message::CommitAck(c)) if c.committed_through == 3));
            match kind {
                "oversize" => {
                    io.write_all(&262_145u32.to_be_bytes()).await.unwrap();
                    io.flush().await.unwrap();
                }
                "gap" => {
                    let later = WireEvent::new(9, first.events[0].record.clone()).unwrap();
                    let data =
                        Data::new(first.device, 1, first.stream.clone(), first.policy_digest.clone(), vec![later]).unwrap();
                    send(&mut io, Message::Data(data)).await;
                }
                "hello" => send(&mut io, Message::Hello(s.hello("claim", 1, Default::default()).unwrap())).await,
                "stream" => {
                    let mut other = first.clone();
                    other.stream = spud_wire::ids::StreamName::new("other").unwrap();
                    send(&mut io, Message::Data(other)).await;
                }
                _ => {
                    send(&mut io, Message::Data(first.clone())).await;
                    let again = read(&mut io).await;
                    assert!(
                        matches!(&again, Some(Message::CommitAck(c)) if c.accepted == 0 && c.duplicates == 3),
                        "{again:?}"
                    );
                    send(&mut io, Message::goaway("done")).await;
                }
            }
            read(&mut io).await
        };
        let (server, last) = tokio::join!(k.g.serve(b), client);
        let expected = match kind {
            "oversize" => Some("frame_too_large"),
            "gap" => Some("wire_sequence_gap"),
            "hello" => Some("unexpected_message"),
            "stream" => Some("data_identity_policy"),
            _ => None,
        };
        match expected {
            Some(code) => {
                assert_eq!(server.unwrap_err().code(), code, "{kind}");
                assert!(last.is_none(), "{kind}: no acknowledgement after a refusal");
            }
            None => server.unwrap(),
        }
        assert_eq!(count(&db(&k.path), "manager_wire_records"), 3, "{kind}");
    }
}

/// A device revoked while its session waits is cut off within the re-check time: GOAWAY
/// `revoked`, the session refused, and a batch sent after that is never stored.
#[tokio::test]
async fn kept_session_is_cut_off_when_the_device_is_revoked() {
    let k = kept("offline-manager-keptrevoke", Default::default());
    let mut s = SpoolSink::new(&k.adb, k.e.device, 1, k.e.policy.clone(), Default::default()).unwrap();
    admit(&mut s, 1, 2);
    let (a, b) = tokio::io::duplex(65536);
    let client = async {
        let mut io = connect(&k.p, a).await;
        hello_v2(&mut io, &s).await;
        let revoked = std::time::Instant::now();
        k.r.revoke(k.e.device).unwrap();
        let end = read(&mut io).await;
        assert!(revoked.elapsed() < Duration::from_millis(1500), "{:?}", revoked.elapsed());
        assert!(matches!(&end, Some(Message::GoAway(g)) if g.code == "revoked"), "{end:?}");
        // A batch the peer sends anyway is not read, let alone stored.
        let data = s.offer(Default::default()).unwrap().unwrap();
        let bytes = Message::Data(data).encode().unwrap();
        let _ = io.write_all(&(bytes.len() as u32).to_be_bytes()).await;
        let _ = io.write_all(&bytes).await;
        let _ = io.flush().await;
        read(&mut io).await
    };
    let (server, after) = tokio::join!(k.g.serve(b), client);
    assert_eq!(server.unwrap_err().code(), "peer_not_enrolled");
    assert!(after.is_none());
    assert_eq!(count(&db(&k.path), "manager_wire_records"), 0);
    assert!(s.offer(Default::default()).unwrap().is_some());
}

#[tokio::test]
async fn v3_blackbox_pull_round_trip_delivers_descriptor_and_stages_routine_evidence() {
    use spud_agent::supervisor::{Cancellation, Config, DeliveryMode, Kind, SourceConfig, Supervisor};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    let p = pki();
    let mut e = enrollment(&p);
    e.sources.insert("net".into(), Level::High);
    // H3: a pull is handed out only to a sensor enrolled for its copies and its result.
    e.sources.insert("pull".into(), Level::High);
    e.sources.insert("blackbox".into(), Level::High);
    let mgr_dir = dir();
    let path = state(mgr_dir.path(), "offline-manager-v3pull");
    let m = Arc::new(Mutex::new(Manager::open(&path).unwrap()));
    let inbox_dir = dir();
    let (g_base, _reg) = gateway(&p, &e, m, Budgets::default());
    let g = g_base.with_pulls(Arc::new(spudd::blackbox_pull::PullInbox::new(inbox_dir.path().to_path_buf())));

    let now_wall_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let ticket = spudd::blackbox_pull::PullTicket {
        schema: spudd::blackbox_pull::PULL_TICKET_SCHEMA.into(),
        device: e.device.to_string(),
        request: spud_wire::msg::BlackboxPullRequest {
            pull_id: "pull-e2e-1".into(),
            case_id: "case-e2e-1".into(),
            from_ms: 0,
            to_ms: 100_000,
            sources: vec!["net".into()],
            max_records: 64,
            max_bytes: 256 * 1024,
            expires_ms: 0,
        },
        created_ms: now_wall_ms - 1_000,
        expires_ms: now_wall_ms + 300_000,
        origin: "manual".into(),
    };
    let ticket_bytes = spud_proto::canonical::to_vec_serialize(&ticket).unwrap();
    spud_store::fs::write_private_file_atomic(&inbox_dir.path().join(format!("{}.json", e.device)), &ticket_bytes)
        .unwrap();

    let ad = dir();
    let proc_net = dir();
    let hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    let hex_v4 = |ip: Ipv4Addr| format!("{:08X}", u32::from_ne_bytes(ip.octets()));
    let tcp_line = |l: Ipv4Addr, lp: u16, r: Ipv4Addr, rp: u16, st: u8| {
        format!(
            "   0: {}:{:04X} {}:{:04X} {:02X} 00000000:00000000 00:00000000 00000000  1000        0 12345\n",
            hex_v4(l), lp, hex_v4(r), rp, st
        )
    };
    let mut step1 = String::from(hdr);
    step1.push_str(&tcp_line(Ipv4Addr::UNSPECIFIED, 22, Ipv4Addr::UNSPECIFIED, 0, 0x0A));
    std::fs::write(proc_net.path().join("tcp"), &step1).unwrap();

    let agent_cfg = Config {
        state_dir: ad.path().into(),
        device: e.device.to_string(),
        epoch: e.epoch,
        policy_digest: e.policy.as_str().into(),
        sources: vec![SourceConfig {
            id: "net".into(),
            kind: Kind::NetConn,
            path: None,
            expected_uid: 0,
            boot_id: String::new(),
            root: None,
            root_id: String::new(),
            interval_ms: 1000, idle_look_ms: None, record_baseline_and_closing: false,
            hash_content: false,
            argv_mode: Default::default(),
            message_text: Vec::new(),
            line_text: false,
            detect: true,
            extra_roots: Vec::new(),
            from_start: false,
            coalesce_seconds: 0,
            box_exec: false,
            secret_watch: None,
            product_logins: Vec::new(),
            journal_reader: Default::default(),
            delivery: DeliveryMode::Blackbox,
            watch_ports: Vec::new(),
            fanout_hosts: 0,
            fanout_ports: 0,
        }],
        uplink: None,
        tick_ms: 1000,
        max_records: 16,
        max_bytes: 256 * 1024,
        turn: Default::default(),
        spool: Default::default(),
        blackbox: Some(spud_agent::blackbox::BlackboxConfig {
            allow_pull: true,
            min_free_bytes: spud_agent::blackbox::MIN_MIN_FREE_BYTES,
            ..Default::default()
        }),
        keep_local: Vec::new(),
        config_sha256: "03".repeat(32),
    };
    let mut sup = Supervisor::open(agent_cfg, 1_000, Default::default()).unwrap();
    sup.set_net_conn_proc_dir("net", proc_net.path().to_path_buf()).unwrap();
    // Recorder pacing uses elapsed time independently of the tick timestamp.
    let recording_ms = Arc::new(AtomicU64::new(0));
    let clock_ms = Arc::clone(&recording_ms);
    sup.set_recording_clock(Box::new(move || Duration::from_millis(clock_ms.load(Relaxed))));
    sup.tick(1_000, &Cancellation::default()).unwrap();

    let mut step2 = step1;
    step2.push_str(&tcp_line(Ipv4Addr::new(192, 0, 2, 10), 42000, Ipv4Addr::new(198, 51, 100, 30), 443, 0x01));
    std::fs::write(proc_net.path().join("tcp"), &step2).unwrap();
    recording_ms.store(2_000, Relaxed);
    sup.tick(3_000, &Cancellation::default()).unwrap();
    // D3: records are buffered before they are written; count both.
    let b = sup.blackbox_mut().unwrap().summary();
    assert!(b.records + b.buffered_records >= 2);

    let u = uplink(&p);
    let adb = spud_agent::state::open_state(ad.path(), 1).unwrap();
    let spool = SpoolSink::new(&adb, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();

    // Session 1: v3 HELLO receives HELLO_ACK with pull descriptor -> stages inbox-pull.json.
    let hello1 = spool.hello_with_versions("boot-1", 1, Default::default(), true).unwrap();
    let (a, b) = tokio::io::duplex(65536);
    let (srv1, cli1) = tokio::join!(g.serve(b), u.deliver_with_pull(a, &spool, hello1, 8, Some(ad.path())));
    srv1.unwrap();
    cli1.unwrap();
    assert!(ad.path().join("blackbox").join(spud_agent::blackbox::INBOX_PULL_FILE).exists());

    // Agent tick consumes inbox-pull.json and stages copies (source `pull`) and the result
    // (source `blackbox`).
    recording_ms.store(4_000, Relaxed);
    sup.tick(5_000, &Cancellation::default()).unwrap();

    // Session 2: uploads the pulled copy and the completion record to the gateway.
    let hello2 = spool.hello_with_versions("boot-1", 1, Default::default(), true).unwrap();
    let (a2, b2) = tokio::io::duplex(65536);
    let (srv2, cli2) = tokio::join!(g.serve(b2), u.deliver_with_pull(a2, &spool, hello2, 8, Some(ad.path())));
    srv2.unwrap();
    assert!(cli2.unwrap() >= 1);

    let qdb = db(&path);
    let mut stmt = qdb.prepare("SELECT source, body FROM manager_wire_records ORDER BY seq").unwrap();
    let rows: Vec<(String, String)> = stmt
        .query_map([], |r| {
            let src: String = r.get(0)?;
            let body: Vec<u8> = r.get(1)?;
            Ok((src, String::from_utf8_lossy(&body).into_owned()))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    // B1: a pulled record arrives as a new record of source `pull` holding the original, never
    // again under its own source.
    assert!(
        rows.iter().any(|(s, b)| s == "pull" && b.contains("blackbox_pull_copy") && b.contains("net_conn_new")),
        "{rows:?}"
    );
    assert!(!rows.iter().any(|(s, _)| s == "net"), "{rows:?}");
    assert!(
        rows.iter().any(|(s, b)| s == "blackbox" && b.contains("blackbox_pull_result") && b.contains("\"status\":\"completed\"")),
        "{rows:?}"
    );
}
