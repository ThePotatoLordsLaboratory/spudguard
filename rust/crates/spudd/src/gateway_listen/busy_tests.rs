#![allow(clippy::unwrap_used)]

use super::*;
use crate::gateway::busy_tests::{Identity, Pki, data, expect_silent_close, hello, private_dir, receive, send};
use spud_wire::{
    limits::SESSION_VERSION,
    msg::{Message, goaway},
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::timeout,
};

/// Force one accepted socket to act like a nonreading peer with a full send buffer.
#[derive(Default)]
pub(super) struct Backpressure {
    peer: Mutex<Option<SocketAddr>>,
    attempted: Notify,
}

pub(super) struct Transport {
    pub(super) sock: TcpStream,
    pub(super) backpressure: Option<Arc<Backpressure>>,
}

impl AsyncRead for Transport {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sock).poll_read(cx, buf)
    }
}

impl AsyncWrite for Transport {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if let Some(blocked) = &self.backpressure
            && blocked.peer.lock().unwrap().is_some_and(|peer| self.sock.peer_addr().ok() == Some(peer))
        {
            blocked.attempted.notify_one();
            return Poll::Pending;
        }
        Pin::new(&mut self.sock).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sock).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sock).poll_shutdown(cx)
    }
}

fn stored(client: &Identity, asset: &str, n: u8) -> StoredDevice {
    let id = |offset: u8| format!("{:02x}", n + offset).repeat(16);
    StoredDevice {
        status: "active".into(),
        device: client.device().to_string(),
        asset: asset.into(),
        detector_device: id(0),
        enrollment: id(1),
        boot: id(2),
        target: id(3),
        vantage: id(4),
        epoch: 1,
        policy: spud_proto::digest::sha256_hex(b"fixture").to_string(),
        generation: 1,
        sources: BTreeMap::from([("health".into(), "high".into())]),
        fingerprint: spud_proto::digest::sha256_hex(client.cert.der()).to_string(),
    }
}

fn listener_config(p: &Pki, state: &Path, certs: &Path) -> Config {
    let ca = certs.join("ca.pem");
    let cert = certs.join("server.pem");
    let key = certs.join("server.key");
    write_private_file_atomic(&ca, p.ca.pem().as_bytes()).unwrap();
    write_private_file_atomic(&cert, p.server.cert.pem().as_bytes()).unwrap();
    write_private_file_atomic(&key, p.server.key.serialize_pem().as_bytes()).unwrap();
    Config::parse(&format!(
        "state_dir = {:?}\nlisten = \"127.0.0.1:0\"\nca_file = {ca:?}\ncertificate_file = {cert:?}\nprivate_key_file = {key:?}\nmax_connections = 1\nhealth_ms = 60000\nreload_ms = 30000\n",
        state,
    ))
    .unwrap()
}

#[tokio::test]
#[allow(clippy::await_holding_lock, reason = "fixture induces a real manager mutex timeout")]
async fn busy_nonreading_peer_releases_one_slot_listener_and_counts_the_refusal() {
    let p = Pki::new();
    let state = private_dir();
    let certs = private_dir();
    let config = listener_config(&p, state.path(), certs.path());
    let first = stored(&p.first, "fixture-one", 1);
    let second = stored(&p.second, "fixture-two", 10);
    let e1 = first.to_enrollment().unwrap();
    let e2 = second.to_enrollment().unwrap();
    RegistryHome::of(&config)
        .write(&RegistryFile { schema: REGISTRY_SCHEMA.into(), devices: vec![first, second] })
        .unwrap();
    let blocked = Arc::new(Backpressure::default());
    let running =
        start_with(config, Hooks { busy_transport: Some(blocked.clone()), ..Default::default() }).await.unwrap();
    let app = &running.app;
    let sensor = private_dir();
    let db = spud_agent::state::open_state(sensor.path(), 1).unwrap();

    let sock = TcpStream::connect(running.local_addr).await.unwrap();
    let first_peer = sock.local_addr().unwrap();
    let mut first = p.connect(&p.first, sock).await;
    send(&mut first, hello(&e1, 1)).await;
    assert!(matches!(receive(&mut first).await, Message::HelloAck(ack) if ack.version == SESSION_VERSION));
    *blocked.peer.lock().unwrap() = Some(first_peer);

    let sock = TcpStream::connect(running.local_addr).await.unwrap();
    let mut second = p.connect(&p.second, sock).await;
    send(&mut second, hello(&e2, 0)).await;
    let waited = timeout(SLOT_WAIT, async {
        while app.slot_waiters.load(Ordering::Relaxed) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(waited.is_ok(), "second peer did not wait for the single listener slot");

    let manager = app.manager.lock().unwrap();
    send(&mut first, data(&db, &e1)).await;
    timeout(SLOT_WAIT, blocked.attempted.notified()).await.unwrap();
    // On this current-thread runtime, if the write yielded, the refusal could not
    // have been recorded by the time the blocked transport notified us.
    assert_eq!(app.counts.enrolled().get("manager_busy"), Some(&1));
    assert_eq!(app.counts.reasons().get("protocol"), Some(&1));
    assert_eq!(app.counts.reasons().get("session_capacity"), Some(&0));
    assert_eq!(app.failing.lock().unwrap().get(&e1.device).unwrap().code, "manager_busy");
    drop(manager);

    assert!(matches!(receive(&mut second).await, Message::HelloAck(ack) if ack.version == SESSION_VERSION));
    send(&mut second, Message::goaway(goaway::DONE)).await;
    let health = running.wait_health(|h| h.enrolled_refused.get("manager_busy") == Some(&1)).await.unwrap();
    assert_eq!((health.devices_failing, health.failing_code.as_str()), (1, "manager_busy"));
    assert!(health.failing_since_age.is_some());
    assert_eq!(health.refused.get("protocol"), Some(&1));
    expect_silent_close(&mut first).await;
    running.finished().await.unwrap();
}

/// Wait until the pass owns its state lock and is blocked acquiring the export lock held by the test.
async fn await_pass(app: &App) {
    timeout(Duration::from_secs(3), async {
        while app.pass.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

fn request_full(running: &Running) -> oneshot::Receiver<Result<()>> {
    let (tx, rx) = oneshot::channel();
    running.maintain.try_send(tx).unwrap();
    rx
}

#[tokio::test]
#[allow(clippy::await_holding_lock, reason = "only the fixture holds the export lock to stall the real writer")]
async fn stalled_upkeep_accepts_and_revokes_then_coalesces_full_passes_and_stops() {
    let p = Pki::new();
    let state = private_dir();
    let certs = private_dir();
    let sensor = private_dir();
    let db = spud_agent::state::open_state(sensor.path(), 1).unwrap();
    let config = listener_config(&p, state.path(), certs.path());
    let device = stored(&p.first, "fixture-one", 1);
    let enrollment = device.to_enrollment().unwrap();
    let home = RegistryHome::of(&config);
    home.write(&RegistryFile { schema: REGISTRY_SCHEMA.into(), devices: vec![device] }).unwrap();
    let mut running = start(config).await.unwrap();
    let app = Arc::clone(&running.app);
    let before = app.counts.passes.load(Ordering::Relaxed);

    let export = app.export.lock().unwrap();
    // The real consumer checkpoint changes, making the next light pass due.
    *app.last_pass.lock().unwrap() = None;
    let ack = ConsumerAck { schema: CONSUMER_ACK_SCHEMA.into(), devices: Vec::new() };
    write_private_file_atomic(&state.path().join(CONSUMER_ACK_NAME), &consumer_ack_bytes(&ack).unwrap()).unwrap();
    await_pass(&app).await;
    let pending = [request_full(&running), request_full(&running)];
    let unstalled = timeout(Duration::from_secs(4), async {
        let socket = TcpStream::connect(running.local_addr).await.unwrap();
        let mut peer = p.connect(&p.first, socket).await;
        send(&mut peer, hello(&enrollment, 1)).await;
        assert!(matches!(receive(&mut peer).await, Message::HelloAck(_)));
        send(&mut peer, data(&db, &enrollment)).await;
        assert!(matches!(receive(&mut peer).await, Message::CommitAck(_)));
        home.write(&RegistryFile::blank()).unwrap();
        running.reload().await.unwrap();
        // Revocation may already have sent GOAWAY on its periodic check before the DATA write.
        use tokio::io::AsyncWriteExt;
        let _ = peer.write_all(&data(&db, &enrollment).to_frame().unwrap()).await;
        assert!(matches!(receive(&mut peer).await, Message::GoAway(g) if g.code == goaway::REVOKED));
        assert_eq!(app.manager.lock().unwrap().wire_usage().unwrap().commits, 1);
    })
    .await;
    assert!(unstalled.is_ok(), "an export stall blocked an accept or a revocation");
    assert_eq!(app.counts.passes.load(Ordering::Relaxed), before);
    drop(export);
    for reply in pending {
        reply.await.unwrap().unwrap();
    }
    assert_eq!(app.counts.passes.load(Ordering::Relaxed), before + 2);

    let export = app.export.lock().unwrap();
    let active = request_full(&running);
    await_pass(&app).await;
    let pending = request_full(&running);
    // The process entry races ended() against signals. Cancelling that wait must preserve the join.
    tokio::select! {
        biased;
        _ = running.ended() => panic!("listener ended while active"),
        _ = std::future::ready(()) => {}
    }
    running.stop();
    // The listener dropped its reload inbox. The active pass still owns the store writer.
    assert_eq!(timeout(Duration::from_secs(3), running.reload()).await.unwrap().unwrap_err().code(), "gateway_stopped");
    let finished = running.finished();
    tokio::pin!(finished);
    tokio::select! {
        biased;
        _ = &mut finished => panic!("stop returned before the blocked writer and final pass"),
        _ = std::future::ready(()) => {}
    }
    drop(export);
    finished.await.unwrap();
    active.await.unwrap().unwrap();
    pending.await.unwrap().unwrap();
    let final_health = load_health(state.path()).unwrap();
    assert_eq!(final_health.stopping, 1);
    assert_eq!(final_health.maintenance_passes, before + 4);
    assert_eq!(final_health.records_stored, 1);
    assert_eq!(final_health.export_lag, 0);
    assert_eq!(load_contacts(state.path()).unwrap().devices.first().unwrap().records, 1);
}
