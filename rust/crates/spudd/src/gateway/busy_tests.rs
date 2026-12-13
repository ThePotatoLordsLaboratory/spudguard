#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use spud_agent::{AgentEvent, EventSink, Route, Source, spool::SpoolSink};
use spud_store::rusqlite::Connection;
use spud_wire::{
    limits::PROTOCOL_VERSION,
    msg::StreamCursor,
    tls::{ManagerPins, SpkiPin},
};
use std::os::unix::fs::PermissionsExt;
use tokio::{
    io::DuplexStream,
    sync::oneshot,
    time::{Instant, timeout},
};

pub(crate) struct Identity {
    pub(crate) cert: rcgen::Certificate,
    pub(crate) key: KeyPair,
}

impl Identity {
    pub(crate) fn device(&self) -> DeviceId {
        SpkiPin::from_cert(self.cert.der()).unwrap().device_id()
    }

    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.serialize_der()))
    }
}

pub(crate) struct Pki {
    pub(crate) ca: rcgen::Certificate,
    pub(crate) server: Identity,
    pub(crate) first: Identity,
    pub(crate) second: Identity,
}

impl Pki {
    pub(crate) fn new() -> Self {
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
        let ca_key = KeyPair::generate().unwrap();
        let cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let leaf = |usage| {
            let mut params = CertificateParams::new(vec!["manager.test".into()]).unwrap();
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![usage];
            let key = KeyPair::generate().unwrap();
            Identity { cert: params.signed_by(&key, &issuer).unwrap(), key }
        };
        Self {
            ca: cert,
            server: leaf(ExtendedKeyUsagePurpose::ServerAuth),
            first: leaf(ExtendedKeyUsagePurpose::ClientAuth),
            second: leaf(ExtendedKeyUsagePurpose::ClientAuth),
        }
    }

    pub(crate) async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client: &Identity,
        io: S,
    ) -> tokio_rustls::client::TlsStream<S> {
        let cfg = tls::client_config(
            std::slice::from_ref(self.ca.der()),
            ManagerPins::single(SpkiPin::from_cert(self.server.cert.der()).unwrap()),
            vec![client.cert.der().clone()],
            client.private_key(),
            ALPN_WIRE,
        )
        .unwrap();
        tokio_rustls::TlsConnector::from(cfg).connect(ServerName::try_from("manager.test").unwrap(), io).await.unwrap()
    }
}

pub(crate) fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

pub(crate) fn hello(e: &Enrollment, highest_seq: i64) -> Message {
    Message::Hello(Hello {
        versions: vec![PROTOCOL_VERSION, SESSION_VERSION],
        device: e.device,
        epoch: e.epoch,
        pin_generation: e.generation,
        policy_digest: e.policy.clone(),
        agent_version: "fixture".into(),
        boot_id: "fixture".into(),
        streams: vec![StreamCursor {
            stream: spud_wire::ids::StreamName::new("telemetry").unwrap(),
            acked_through: 0,
            highest_seq,
        }],
        limits: SessionLimits::default(),
    })
}

pub(crate) fn data(db: &Connection, e: &Enrollment) -> Message {
    let mut spool = SpoolSink::new(db, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
    let event =
        AgentEvent::build(Source::Health, Route::RetainOnly, 1, spud_proto::map_of([("sequence", 1_i64)])).unwrap();
    spool.admit(&[event]).unwrap();
    Message::Data(spool.offer(Default::default()).unwrap().unwrap())
}

pub(crate) async fn send<S: AsyncWrite + Unpin>(io: &mut S, msg: Message) {
    io.write_all(&msg.to_frame().unwrap()).await.unwrap();
    io.flush().await.unwrap();
}

pub(crate) async fn receive<S: AsyncRead + Unpin>(io: &mut S) -> Message {
    let mut remaining = 512 * 1024;
    read(io, &mut remaining, Duration::from_secs(3)).await.unwrap()
}

pub(crate) async fn expect_silent_close<S: AsyncRead + Unpin>(io: &mut S) {
    match timeout(Duration::from_secs(3), io.read(&mut [0])).await.unwrap() {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        other => panic!("expected a silent close, got {other:?}"),
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    pki: Pki,
    enrollment: Enrollment,
    gateway: Gateway,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("offline-manager-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let pki = Pki::new();
        let enrollment = Enrollment {
            device: pki.first.device(),
            asset: AssetId::new("fixture").unwrap(),
            detector_device: Id([1; 16]),
            enrollment: Id([2; 16]),
            boot: Id([3; 16]),
            target: Id([4; 16]),
            vantage: Id([5; 16]),
            epoch: 1,
            policy: spud_proto::digest::sha256_hex(b"fixture"),
            generation: 1,
            sources: BTreeMap::from([("health".into(), Level::High)]),
        };
        let gateway = Gateway::new(
            std::slice::from_ref(pki.ca.der()),
            vec![pki.server.cert.der().clone()],
            pki.server.private_key(),
            Arc::new(Registry::from_trusted_enrollments(vec![enrollment.clone()]).unwrap()),
            Arc::new(Mutex::new(Manager::open(dir.path()).unwrap())),
            Budgets { io: Duration::from_millis(500), ..Default::default() },
        )
        .unwrap();
        Self { _dir: dir, pki, enrollment, gateway }
    }

    async fn connect(&self, io: DuplexStream) -> tokio_rustls::client::TlsStream<DuplexStream> {
        self.pki.connect(&self.pki.first, io).await
    }
}

#[tokio::test]
async fn busy_worker_permit_stays_with_the_cancelled_job() {
    let f = Fixture::new();
    let (started, running) = oneshot::channel();
    let (finish, stalled) = oneshot::channel();
    let mut job = Box::pin(f.gateway.work(f.enrollment.clone(), move |_, _| {
        started.send(()).unwrap();
        assert!(stalled.blocking_recv().is_ok());
        Ok(())
    }));
    tokio::select! {
        result = &mut job => panic!("job finished before cancellation, successful={}", result.is_ok()),
        result = timeout(Duration::from_secs(2), running) => result.unwrap().unwrap(),
    }
    drop(job);
    assert_eq!(f.gateway.workers.available_permits(), 0, "the stalled job still owns the permit");
    finish.send(()).unwrap();
    let _permit = timeout(Duration::from_secs(2), f.gateway.workers.acquire()).await.unwrap().unwrap();
}

#[tokio::test]
#[allow(clippy::await_holding_lock, reason = "fixture holds the manager mutex throughout the refusal")]
async fn busy_manager_keeps_a_malformed_hello_silent() {
    let f = Fixture::new();
    let _contended = f.gateway.manager.lock().unwrap();
    let mut body = hello(&f.enrollment, 0).encode().unwrap();
    assert_eq!(body.pop(), Some(b'}'));
    body.extend_from_slice(b",\"extra\":true}");
    let expected = Message::decode(&body).unwrap_err().code();
    let (a, b) = tokio::io::duplex(65536);
    let (outcome, ()) = tokio::join!(f.gateway.serve(b), async {
        let mut io = f.connect(a).await;
        io.write_all(&u32::try_from(body.len()).unwrap().to_be_bytes()).await.unwrap();
        io.write_all(&body).await.unwrap();
        io.flush().await.unwrap();
        expect_silent_close(&mut io).await;
    });
    assert_eq!(outcome.unwrap_err().code(), expected);
}

#[tokio::test]
async fn busy_worker_closure_stays_silent_at_hello_and_data() {
    for at_data in [false, true] {
        let f = Fixture::new();
        let dir = private_dir();
        let db = spud_agent::state::open_state(dir.path(), 1).unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let (outcome, ()) = tokio::join!(f.gateway.serve(b), async {
            let mut io = f.connect(a).await;
            if at_data {
                send(&mut io, hello(&f.enrollment, 1)).await;
                assert!(matches!(receive(&mut io).await, Message::HelloAck(ack) if ack.version == SESSION_VERSION));
                f.gateway.workers.close();
                send(&mut io, data(&db, &f.enrollment)).await;
            } else {
                f.gateway.workers.close();
                send(&mut io, hello(&f.enrollment, 0)).await;
            }
            expect_silent_close(&mut io).await;
        });
        assert_eq!(outcome.unwrap_err().code(), MANAGER_BUSY);
        assert_eq!(f.gateway.commits(), 0);
    }
}

#[tokio::test]
async fn busy_worker_timeout_at_data_replies_before_any_commit() {
    let f = Fixture::new();
    let dir = private_dir();
    let db = spud_agent::state::open_state(dir.path(), 1).unwrap();
    let (a, b) = tokio::io::duplex(65536);
    let (outcome, ()) = tokio::join!(f.gateway.serve(b), async {
        let mut io = f.connect(a).await;
        send(&mut io, hello(&f.enrollment, 1)).await;
        assert!(matches!(receive(&mut io).await, Message::HelloAck(ack) if ack.version == SESSION_VERSION));
        let _worker = f.gateway.workers.try_acquire().unwrap();
        send(&mut io, data(&db, &f.enrollment)).await;
        let mut frame = [0; 63];
        timeout(Duration::from_secs(3), io.read_exact(&mut frame)).await.unwrap().unwrap();
        assert_eq!(&frame, b"\x00\x00\x00\x3b{\"code\":\"manager_busy\",\"schema\":\"spudguard.wire.goaway.v1\"}");
        assert_eq!(io.read(&mut [0]).await.unwrap(), 0);
    });
    assert_eq!(outcome.unwrap_err().code(), MANAGER_BUSY);
    assert_eq!(f.gateway.commits(), 0);
}

#[tokio::test]
async fn busy_reply_stays_silent_when_revoked_after_the_acquisition_timeout() {
    let f = Fixture::new();
    let g = &f.gateway;
    let _worker = g.workers.try_acquire().unwrap();
    assert!(matches!(g.work(f.enrollment.clone(), |_, _| Ok(())).await, Err(WorkError::AcquireTimeout)));
    g.registry.revoke(f.enrollment.device).unwrap();

    let (mut receiver, mut transport) = tokio::io::duplex(256);
    let outcome = g.reply_busy(&mut transport, &f.enrollment, Instant::now() + Duration::from_secs(1));
    assert_eq!(outcome.unwrap_err().code(), MANAGER_BUSY);
    drop(transport);
    assert_eq!(receiver.read(&mut [0]).await.unwrap(), 0);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    Write,
    Flush,
    Shutdown,
}

struct Probe<'a> {
    registry: &'a Registry,
    stalls_at: Operation,
    polls: Vec<Operation>,
}

impl Probe<'_> {
    fn poll<T>(&mut self, op: Operation, value: T) -> Poll<std::io::Result<T>> {
        assert!(matches!(self.registry.entries.try_write(), Err(std::sync::TryLockError::WouldBlock)));
        self.polls.push(op);
        if op == self.stalls_at { Poll::Pending } else { Poll::Ready(Ok(value)) }
    }
}

impl AsyncWrite for Probe<'_> {
    fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        self.poll(Operation::Write, buf.len())
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll(Operation::Flush, ())
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll(Operation::Shutdown, ())
    }
}

#[test]
fn busy_reply_stops_on_each_pending_poll_and_releases_the_enrollment_guard() {
    use Operation::{Flush, Shutdown, Write};
    let f = Fixture::new();
    let g = &f.gateway;
    let end = Instant::now() + Duration::from_secs(1);
    let mut transport = Probe { registry: &g.registry, stalls_at: Write, polls: vec![] };
    {
        let _reload = g.registry.entries.write().unwrap();
        assert_eq!(g.reply_busy(&mut transport, &f.enrollment, end).unwrap_err().code(), MANAGER_BUSY);
        assert!(transport.polls.is_empty());
    }
    for (stalls_at, expected) in [(Write, &[][..]), (Flush, &[Write][..]), (Shutdown, &[Write, Flush][..])] {
        transport.stalls_at = stalls_at;
        transport.polls.clear();
        assert_eq!(g.reply_busy(&mut transport, &f.enrollment, end).unwrap_err().code(), MANAGER_BUSY);
        assert_eq!(transport.polls.split_last().unwrap(), (&stalls_at, expected));
        assert!(g.registry.entries.try_write().is_ok());
    }
}
