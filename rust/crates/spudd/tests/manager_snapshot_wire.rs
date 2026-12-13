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
    ids::AssetId,
    limits::ALPN_WIRE,
    msg::{Data, Message},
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
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
struct Pki {
    ca: CertificateDer<'static>,
    server: CertificateDer<'static>,
    sk: Vec<u8>,
    client: CertificateDer<'static>,
    ck: Vec<u8>,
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
    Pki {
        ca: cert.der().clone(),
        server: server.der().clone(),
        sk: sk.serialize_der(),
        client: client.der().clone(),
        ck: ck.serialize_der(),
    }
}
fn key(b: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(b.to_vec()))
}
struct RetainedDir(PathBuf);
impl RetainedDir {
    fn path(&self) -> &Path {
        &self.0
    }
}
fn dir() -> RetainedDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/fixtures").canonicalize().unwrap();
    RetainedDir(
        tempfile::Builder::new()
            .prefix("mtls-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(root)
            .unwrap()
            .keep(),
    )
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
async fn snapshot_mtls_lost_ack_roundtrip_preserves_wire_evidence_cursor_and_exact_duplicate() {
    use spud_backup::{Budget, manager_snapshot as snapshot};
    use spudd::backup_state::{OfflineManagerVerifier, validate_snapshot_queue};
    // Ensure retained fixture parent exists, including when run independently.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/fixtures");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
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
    spud_agent::health::runtime_report(&adb, &mut s, 2, false, "fixture-policy").unwrap();
    let offered = s.offer(Default::default()).unwrap().unwrap();
    let (_, ack) = batch(&g, &p, &s, offered.clone()).await;
    assert!(matches!(ack, Some(Message::CommitAck(_))));
    // Deliberately do not consume ACK in the agent spool.
    drop(g);
    drop(m);
    let mut database = db(&path);
    assert_eq!(count(&database, "manager_wire_records"), 2);
    let before: (Vec<u8>, String) =
        database.query_row("SELECT body,digest FROM detection_checkpoint", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    validate_snapshot_queue(&mut database).unwrap();
    let after: (Vec<u8>, String) =
        database.query_row("SELECT body,digest FROM detection_checkpoint", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(before, after);
    drop(database);
    let v = OfflineManagerVerifier;
    let b = Budget::default();
    let saved = d.path().join("snapshot");
    let receipt = snapshot::capture(&path, &saved, &v, &b).unwrap();
    let mut bytes = Vec::new();
    snapshot::export(&saved, &mut bytes, &v, &b).unwrap();
    let received = d.path().join("received");
    snapshot::receive(&mut bytes.as_slice(), &received, &v, &b).unwrap();
    let restored = d.path().join("offline-manager-restored");
    snapshot::restore(&received, &restored, &v, &b).unwrap();
    spud_store::fs::write_private_file_atomic(
        &d.path().join("producer-manifest-receipt.json"),
        &spud_proto::canonical::to_vec_serialize(&receipt).unwrap(),
    )
    .unwrap();
    let database = db(&restored);
    let restored_checkpoint: (Vec<u8>, String) =
        database.query_row("SELECT body,digest FROM detection_checkpoint", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(before, restored_checkpoint);
    drop(database);
    let m = Arc::new(Mutex::new(Manager::open(&restored).unwrap()));
    let (g, _) = gateway(&p, &e, m.clone(), Default::default());
    let (_, ack) = batch(&g, &p, &s, offered).await;
    let Some(Message::CommitAck(ack)) = ack else { panic!("no ACK") };
    assert_eq!((ack.accepted, ack.duplicates), (0, 2));
    let (_, client) = deliver(&g, &p, &s).await;
    assert_eq!(client.unwrap(), 0);
    assert!(s.offer(Default::default()).unwrap().is_none());
    let mut database = db(&restored);
    assert_eq!(count(&database, "manager_wire_records"), 2);
    assert_eq!(count(&database, "detection_evidence"), 2);
    assert_eq!(m.lock().unwrap().verified_health().unwrap().get("health_records").unwrap().as_i64(), Some(1));
    // Index/body and health mismatches continue to refuse through shared checks.
    database.execute("UPDATE manager_wire_records SET source='health' WHERE source='tail'", []).unwrap();
    assert!(validate_snapshot_queue(&mut database).is_err());
}
