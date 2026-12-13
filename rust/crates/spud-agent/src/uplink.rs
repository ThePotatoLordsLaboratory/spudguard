//! Bounded sequential uplink over a pinned TLS stream. One batch in flight;
//! failed, timed-out and mismatched ACKs leave the spool intact.
//!
//! The agent offers protocol versions 1 and 2 ([`spud_wire::limits::SESSION_VERSION`]):
//! - a manager that answers 2 keeps the session: the agent sends batch after batch while its
//!   spool has records (each acknowledged only after it is stored), then GOAWAY `done`; a
//!   clean GOAWAY from the manager (`idle`, `session_budget`, `session_lifetime`) ends the
//!   session without a failure, and any batch it left unacknowledged is sent again next time;
//! - a manager that answers 1 (an older gateway) gets what it always got: at most four batches,
//!   then the connection closes.
use crate::spool::SpoolSink;
use futures::{FutureExt, SinkExt, StreamExt};
use spud_wire::{
    codec::WireCodec,
    error::WireError,
    limits::SESSION_VERSION,
    msg::{CommitAck, Hello, Message, goaway},
};
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};
use tokio_util::codec::Framed;

/// The only refusal carried through the runtime as a distinct worker outcome.
pub(crate) const MANAGER_BUSY: &str = "manager_busy";

/// Wire implementation shared by the pinned TLS entrypoint and hermetic duplex tests.
/// Callers must not pass an unauthenticated network stream.
#[cfg(test)]
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    spool: &SpoolSink<'_>,
    hello: Hello,
    max_batches: usize,
) -> Result<usize, WireError> {
    exchange_with_pull(io, spool, hello, max_batches, None).await
}
pub(crate) async fn exchange_with_pull<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    spool: &SpoolSink<'_>,
    hello: Hello,
    max_batches: usize,
    pull_state_dir: Option<&std::path::Path>,
) -> Result<usize, WireError> {
    if !(1..=1024).contains(&max_batches) {
        return Err(WireError::Rejected("uplink_work_limit"));
    }
    Message::Hello(hello.clone()).validate_shape()?;
    let mut framed = Framed::new(io, WireCodec::default());
    let answer = async {
        timeout(Duration::from_secs(10), framed.send(Message::Hello(hello.clone()))).await??;
        timeout(Duration::from_secs(10), framed.next()).await?.ok_or(WireError::Closed)?
    };
    let ack = answer.await.map_err(hello_error)?;
    if matches!(&ack, Message::GoAway(g) if g.code == MANAGER_BUSY)
        && hello.versions.iter().any(|&v| v == SESSION_VERSION || v == spud_wire::limits::PULL_VERSION)
    {
        return Err(WireError::Rejected(MANAGER_BUSY));
    }
    let Message::HelloAck(ack) = ack else {
        return Err(WireError::Rejected("expected_hello_ack"));
    };
    if !hello.versions.contains(&ack.version)
        || ack.device != hello.device
        || ack.epoch != hello.epoch
        || ack.limits != ack.limits.intersect(&hello.limits)
        || ack.streams.len() != hello.streams.len()
    {
        return Err(WireError::Rejected("hello_ack_mismatch"));
    }
    // Marked stores must be able to return custody evidence before a HELLO
    // cursor can retire any previously offered record.
    let box_supported = ack.version >= spud_wire::limits::PULL_VERSION && ack.blackbox;
    spool.check_box_transport(box_supported, ack.limits).map_err(|e| WireError::Store(e.code()))?;
    for cursor in &hello.streams {
        let commit =
            ack.streams.iter().find(|s| s.stream == cursor.stream).ok_or(WireError::Rejected("hello_ack_mismatch"))?;
        if commit.committed_through < cursor.acked_through || commit.committed_through > cursor.highest_seq {
            return Err(WireError::Rejected("hello_ack_cursor"));
        }
        spool
            .acknowledge(&CommitAck {
                stream: commit.stream.clone(),
                epoch: ack.epoch,
                committed_through: commit.committed_through,
                accepted: 0,
                duplicates: 0,
            })
            .map_err(|e| WireError::Store(e.code()))?;
    }
    // B-4: box records go only to a manager that says, in this session, that it stores them.
    // An enabled box records the answer; any box records still queued for a manager that does
    // not say so (an older one, or a rollback) are withdrawn before anything is offered.
    if pull_state_dir.is_some() {
        crate::blackbox::set_peer_supported(spool.db(), box_supported).map_err(|e| WireError::Store(e.code()))?;
    }
    if !box_supported {
        spool.withdraw_box_rows().map_err(|e| WireError::Store(e.code()))?;
    }
    if ack.version >= spud_wire::limits::PULL_VERSION
        && let (Some(req), Some(dir)) = (&ack.pull, pull_state_dir)
    {
        crate::blackbox::stage_inbox_request(dir, req).map_err(|e| WireError::Store(e.code()))?;
    }
    // D6: a clear ticket is only carried here; the box checks its signature against its own key.
    if ack.version >= spud_wire::limits::PULL_VERSION
        && let (Some(ticket), Some(dir)) = (&ack.clear, pull_state_dir)
    {
        crate::blackbox::stage_clear_ticket(dir, ticket).map_err(|e| WireError::Store(e.code()))?;
    }
    spud_wire::meter::bump(spud_wire::meter::Meter::Sessions);
    spool.establish_proof_transport(ack.limits);
    let kept = ack.version >= SESSION_VERSION;
    // Version 1 keeps its old shape: a few batches per connection.
    let batches = if kept { max_batches } else { max_batches.min(4) };
    let mut sent = 0;
    let mut limits = ack.limits;
    for _ in 0..batches {
        if limits.max_inflight_batches == 0 || limits.max_inflight_bytes == 0 {
            break;
        }
        // A manager ending the session (its budget, idle or lifetime) says so right after the
        // last acknowledgement; stop before sending a batch it will not read.
        if kept && let Some(early) = framed.next().now_or_never() {
            return match early {
                Some(Ok(Message::GoAway(g))) if goaway::is_clean(&g.code) => Ok(sent),
                Some(Ok(Message::GoAway(g))) if g.code == MANAGER_BUSY => Err(WireError::Rejected(MANAGER_BUSY)),
                Some(Ok(Message::GoAway(g))) => Err(WireError::PeerGoAway(g.code)),
                Some(Ok(_)) => Err(WireError::Rejected("unexpected_message")),
                Some(Err(e)) => Err(session_error(Phase::Between, e)),
                None => Err(session_error(Phase::Between, WireError::Closed)),
            };
        }
        let Some(batch) = spool.offer(limits).map_err(|e| WireError::Store(e.code()))? else {
            break;
        };
        let last = batch.last_seq();
        let msg = Message::Data(batch);
        if msg.encode()?.len() > limits.inflight_bytes() {
            return Err(WireError::Rejected("credit_exhausted"));
        }
        timeout(Duration::from_secs(10), framed.send(msg))
            .await
            .map_err(WireError::from)
            .and_then(|sent| sent)
            .map_err(|e| session_error(Phase::Send, e))?;
        // One absolute ACK deadline; heartbeat/credit traffic cannot prolong it.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(ack.limits.ack_timeout_ms as u64);
        loop {
            let reply = tokio::time::timeout_at(deadline, framed.next())
                .await
                .map_err(WireError::from)
                .and_then(|r| r.ok_or(WireError::Closed))
                .and_then(|r| r)
                .map_err(|e| session_error(Phase::Ack, e))?;
            match reply {
                Message::CommitAck(commit) => {
                    if commit.committed_through != last {
                        return Err(WireError::Rejected("ack_batch_mismatch"));
                    }
                    spool.acknowledge(&commit).map_err(|e| WireError::Store(e.code()))?;
                    spud_wire::meter::bump(spud_wire::meter::Meter::Batches);
                    break;
                }
                Message::Heartbeat(_) => {}
                Message::Credit(credit) => {
                    limits.max_inflight_batches = credit.max_inflight_batches.min(ack.limits.max_inflight_batches);
                    limits.max_inflight_bytes = credit.max_inflight_bytes.min(ack.limits.max_inflight_bytes);
                }
                // The batch stays in the spool and is sent again in the next session.
                Message::GoAway(code) if kept && goaway::is_clean(&code.code) => return Ok(sent),
                Message::GoAway(code) if kept && code.code == MANAGER_BUSY => {
                    return Err(WireError::Rejected(MANAGER_BUSY));
                }
                Message::GoAway(code) => return Err(WireError::PeerGoAway(code.code)),
                _ => return Err(WireError::Rejected("unexpected_message")),
            }
        }
        sent += 1;
    }
    if kept {
        // Nothing more to send (or this attempt's cap): say so and close. The manager may
        // already have gone; that is not a failure, every sent batch is acknowledged.
        let _ = timeout(Duration::from_secs(2), framed.send(Message::goaway(goaway::DONE))).await;
        let _ = timeout(Duration::from_secs(2), SinkExt::<Message>::close(&mut framed)).await;
    }
    Ok(sent)
}
/// A connection the gateway closed (or reset) with no message: the kinds of an end.
fn closed_kind(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind::*;
    matches!(kind, UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe)
}
/// Where in a session a transport failure happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Sending the hello or waiting for its answer.
    Hello,
    /// Between batches: after an acknowledgement, before the next batch is sent.
    Between,
    /// Sending a batch.
    Send,
    /// Waiting for a batch's acknowledgement.
    Ack,
}
/// A transport failure named by where it happened and what it was: the connection closed or
/// reset by the gateway (`*_closed`), another socket error (`*_failed`), or the deadline of
/// that step (`*_timeout`). Anything else (a malformed frame, a rejected message) keeps its
/// own code. A silent refusal (its store full, a restart) is one of the `*_closed` codes;
/// the gateway's own `health.json` counts the reason. Before these codes every socket error
/// was `io_error` and every orderly close `connection_closed`.
///
/// `hello_closed`: with TLS 1.3 the client's handshake is over before the gateway has looked
/// at the client certificate, so a silent refusal the gateway makes at the hello (an unknown or
/// revoked device, a second session of the same device, its session capacity, a hello it
/// does not accept, a store it cannot reach) arrives as exactly this.
fn session_error(phase: Phase, e: WireError) -> WireError {
    let (closed, failed, timed_out) = match phase {
        Phase::Hello => ("hello_closed", "hello_failed", "hello_timeout"),
        Phase::Between => ("session_closed", "session_failed", "session_timeout"),
        Phase::Send => ("batch_send_closed", "batch_send_failed", "batch_send_timeout"),
        Phase::Ack => ("ack_closed", "ack_failed", "ack_timeout"),
    };
    match e {
        WireError::Closed => WireError::Rejected(closed),
        WireError::Io(kind) if closed_kind(kind) => WireError::Rejected(closed),
        WireError::Io(_) => WireError::Rejected(failed),
        WireError::Timeout(_) => WireError::Rejected(timed_out),
        other => other,
    }
}
/// [`session_error`] at the hello.
fn hello_error(e: WireError) -> WireError {
    session_error(Phase::Hello, e)
}
/// The TLS handshake ended by the gateway (`tls_handshake_closed`: closed or reset, as the
/// gateway does when it is at capacity or the address is over its limit) or refused by it or
/// by the pin (`tls_handshake_failed`).
fn handshake_error(e: std::io::Error) -> WireError {
    if closed_kind(e.kind()) {
        WireError::Rejected("tls_handshake_closed")
    } else {
        WireError::Rejected("tls_handshake_failed")
    }
}
/// A connector that can only be constructed through the pinned TLS 1.3 builder.
pub struct PinnedUplink {
    config: std::sync::Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
    device: spud_wire::ids::DeviceId,
}
impl PinnedUplink {
    pub fn new(
        roots: &[rustls::pki_types::CertificateDer<'static>],
        pins: spud_wire::tls::ManagerPins,
        chain: Vec<rustls::pki_types::CertificateDer<'static>>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
        name: rustls::pki_types::ServerName<'static>,
    ) -> Result<Self, WireError> {
        let cert = chain.first().ok_or(WireError::Tls("client_chain"))?;
        let device = spud_wire::tls::SpkiPin::from_cert(cert)?.device_id();
        let config = spud_wire::tls::client_config(roots, pins, chain, key, spud_wire::limits::ALPN_WIRE)?;
        Ok(Self { config, name, device })
    }
    /// Integration supplies the already connected socket; no host is selected implicitly.
    pub async fn deliver<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
        spool: &SpoolSink<'_>,
        hello: Hello,
        max_batches: usize,
    ) -> Result<usize, WireError> {
        self.deliver_with_pull(io, spool, hello, max_batches, None).await
    }
    pub async fn deliver_with_pull<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
        spool: &SpoolSink<'_>,
        hello: Hello,
        max_batches: usize,
        pull_state_dir: Option<&std::path::Path>,
    ) -> Result<usize, WireError> {
        if hello.device != self.device {
            return Err(WireError::Rejected("device_identity_mismatch"));
        }
        spud_wire::meter::bump(spud_wire::meter::Meter::Connections);
        let connector = tokio_rustls::TlsConnector::from(self.config.clone());
        let tls = timeout(Duration::from_secs(10), connector.connect(self.name.clone(), io))
            .await
            .map_err(|_| WireError::Rejected("tls_handshake_timeout"))?
            .map_err(handshake_error)?;
        spud_wire::tls::check_session(tls.get_ref().1, spud_wire::limits::ALPN_WIRE)?;
        spud_wire::meter::bump(spud_wire::meter::Meter::Handshakes);
        exchange_with_pull(tls, spool, hello, max_batches, pull_state_dir).await
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{AgentEvent, EventSink, Route, Source};
    use spud_wire::{
        ids::{AssetId, DeviceId, StreamName},
        msg::{HelloAck, StreamCommit},
    };
    #[tokio::test]
    async fn actual_framed_agent_delivery_only_removes_committed_records() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let device = DeviceId::from_bytes([1; 32]);
        let policy = spud_proto::digest::sha256_hex(b"p");
        let mut spool = SpoolSink::new(&db, device, 1, policy.clone(), Default::default()).unwrap();
        spool.admit(&[AgentEvent::build(Source::Tail, Route::RetainOnly, 1, Default::default()).unwrap()]).unwrap();
        let hello = spool.hello("fixture", 1, Default::default()).unwrap();
        let (agent, manager) = tokio::io::duplex(64 * 1024);
        let serve = async move {
            let mut framed = Framed::new(manager, WireCodec::default());
            assert!(matches!(framed.next().await.unwrap().unwrap(), Message::Hello(_)));
            framed
                .send(Message::HelloAck(HelloAck {
                    version: 1,
                    device,
                    asset_id: AssetId::new("fixture").unwrap(),
                    epoch: 1,
                    limits: Default::default(),
                    streams: vec![StreamCommit { stream: StreamName::new("telemetry").unwrap(), committed_through: 0 }],
                    pull: None,
                    clear: None,
                    blackbox: false,
                }))
                .await
                .unwrap();
            let Message::Data(data) = framed.next().await.unwrap().unwrap() else { panic!("expected data") };
            framed
                .send(Message::CommitAck(CommitAck {
                    stream: data.stream.clone(),
                    epoch: 1,
                    committed_through: data.last_seq(),
                    accepted: 1,
                    duplicates: 0,
                }))
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(exchange(agent, &spool, hello, 2), serve);
        assert_eq!(result.unwrap(), 1);
        assert!(spool.offer(Default::default()).unwrap().is_none());
    }

    #[tokio::test]
    async fn legacy_handshake_with_a_full_ordinary_spool_skips_the_withdrawal_scan() {
        let dir = crate::state::testutil::tmpdir();
        use spud_store::rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

        let mut db = crate::state::open_state(dir.path(), 1).unwrap();
        db.set_prepared_statement_cache_capacity(0);
        let sql = Arc::new(AtomicUsize::new(0));
        let trace = sql.clone();
        db.conn_mut().authorizer(Some(move |ctx: AuthContext<'_>| {
            // These paths use simple queries, one-column updates, inserts and transactions.
            if matches!(ctx.action, AuthAction::Select | AuthAction::Insert { .. } |
                AuthAction::Update { .. } | AuthAction::Delete { .. } | AuthAction::Transaction { .. }) {
                trace.fetch_add(1, Ordering::Relaxed);
            }
            Authorization::Allow
        })).unwrap();
        let device = DeviceId::from_bytes([1; 32]);
        let limits = crate::spool::Limits::default();
        let mut spool = SpoolSink::new(&db, device, 1, spud_proto::digest::sha256_hex(b"p"), limits).unwrap();
        // Health is ordinary telemetry but uses the control lane, so the fixture
        // fills every slot including the spool's control reserve.
        for start in (0..limits.records).step_by(64) {
            let events: Vec<_> = (start..(start + 64).min(limits.records))
                .map(|n| AgentEvent::build(Source::Health, Route::RetainOnly, 1, spud_proto::map_of([("n", n)])).unwrap())
                .collect();
            sql.store(0, Ordering::Relaxed);
            spool.batch_passes.set(0);
            assert_eq!(spool.admit(&events).unwrap().accepted, events.len());
            if start == 0 {
                let batch_sql = sql.load(Ordering::Relaxed);
                eprintln!("ordinary admission SQL callbacks {batch_sql}");
                assert_eq!(batch_sql, 323);
                assert_eq!(spool.batch_passes.get(), 1);
            }
        }
        let count: i64 = db.query_row("SELECT count(*) FROM spool", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 16_384);
        assert_eq!(crate::state::sequence(&db, "blackbox_spool_dirty").unwrap(), 0);
        let hello = spool.hello("fixture", 1, Default::default()).unwrap();
        let (agent, manager) = tokio::io::duplex(64 * 1024);
        let serve = async move {
            let mut framed = Framed::new(manager, WireCodec::default());
            assert!(matches!(framed.next().await.unwrap().unwrap(), Message::Hello(_)));
            framed.send(Message::HelloAck(HelloAck {
                version: 1,
                device,
                asset_id: AssetId::new("fixture").unwrap(),
                epoch: 1,
                limits: Default::default(),
                streams: vec![StreamCommit { stream: StreamName::new("telemetry").unwrap(), committed_through: 0 }],
                pull: None,
                clear: None,
                blackbox: false,
            })).await.unwrap();
            let Message::Data(data) = framed.next().await.unwrap().unwrap() else { panic!("expected data") };
            assert_eq!(data.first_seq, 1);
            assert!(data.events.iter().all(|event| event.record.source == "health"));
            framed.send(Message::CommitAck(CommitAck {
                stream: data.stream.clone(), epoch: 1, committed_through: data.last_seq(),
                accepted: data.events.len() as _, duplicates: 0,
            })).await.unwrap();
        };
        sql.store(0, Ordering::Relaxed);
        let (result, ()) = tokio::join!(exchange(agent, &spool, hello, 1), serve);
        let session_sql = sql.load(Ordering::Relaxed);
        eprintln!("legacy session SQL callbacks {session_sql}");
        assert_eq!(session_sql, 14);
        assert!(result.unwrap() > 0);
        assert_eq!(spool.withdrawal_scans.get(), 0);
    }

    #[tokio::test]
    async fn bad_version_ack_and_lost_ack_leave_spool_unchanged() {
        for mode in ["version", "ack", "lost"] {
            let dir = crate::state::testutil::tmpdir();
            let db = crate::state::open_state(dir.path(), 1).unwrap();
            let device = DeviceId::from_bytes([1; 32]);
            let policy = spud_proto::digest::sha256_hex(b"p");
            let mut spool = SpoolSink::new(&db, device, 1, policy, Default::default()).unwrap();
            spool.admit(&[AgentEvent::build(Source::Tail, Route::RetainOnly, 1, Default::default()).unwrap()]).unwrap();
            let hello = spool.hello("fixture", 1, Default::default()).unwrap();
            let (agent, manager) = tokio::io::duplex(64 * 1024);
            let serve = async move {
                let mut framed = Framed::new(manager, WireCodec::default());
                let _ = framed.next().await.unwrap().unwrap();
                framed
                    .send(Message::HelloAck(HelloAck {
                        version: if mode == "version" { 99 } else { 1 },
                        device,
                        asset_id: AssetId::new("fixture").unwrap(),
                        epoch: 1,
                        limits: Default::default(),
                        streams: vec![StreamCommit {
                            stream: StreamName::new("telemetry").unwrap(),
                            committed_through: 0,
                        }],
                        pull: None,
                        clear: None,
                        blackbox: false,
                    }))
                    .await
                    .unwrap();
                if mode == "version" {
                    return;
                }
                let _ = framed.next().await.unwrap().unwrap();
                if mode == "ack" {
                    framed
                        .send(Message::CommitAck(CommitAck {
                            epoch: 1,
                            stream: StreamName::new("telemetry").unwrap(),
                            committed_through: 2,
                            accepted: 1,
                            duplicates: 0,
                        }))
                        .await
                        .unwrap();
                }
            };
            let (result, ()) = tokio::join!(exchange(agent, &spool, hello, 2), serve);
            assert!(result.is_err(), "{mode}");
            assert_eq!(spool.offer(Default::default()).unwrap().unwrap().events.len(), 1);
        }
    }
}

#[cfg(test)]
mod hello_tests {
    use super::*;
    use crate::event::{AgentEvent, EventSink, Route, Source};
    use spud_wire::ids::DeviceId;

    /// A gateway that closes the connection after reading the hello, without answering (as
    /// it does for every refusal after the TLS handshake), is `hello_closed`, not `io_error`;
    /// the spool is unchanged.
    #[tokio::test]
    async fn a_hello_the_gateway_closes_on_is_hello_closed() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let device = DeviceId::from_bytes([9; 32]);
        let mut spool = SpoolSink::new(&db, device, 1, spud_proto::digest::sha256_hex(b"p"), Default::default()).unwrap();
        spool.admit(&[AgentEvent::build(Source::Tail, Route::RetainOnly, 1, Default::default()).unwrap()]).unwrap();
        let hello = spool.hello("fixture", 1, Default::default()).unwrap();
        let (agent, manager) = tokio::io::duplex(64 * 1024);
        let serve = async move {
            let mut f = Framed::new(manager, WireCodec::default());
            assert!(matches!(f.next().await, Some(Ok(Message::Hello(_)))));
            drop(f);
        };
        let (result, ()) = tokio::join!(exchange(agent, &spool, hello, 2), serve);
        assert_eq!(result.unwrap_err().code(), "hello_closed");
        assert_eq!(spool.offer(Default::default()).unwrap().unwrap().events.len(), 1);
        assert_eq!(hello_error(WireError::Io(std::io::ErrorKind::ConnectionReset)).code(), "hello_closed");
        assert_eq!(hello_error(WireError::Io(std::io::ErrorKind::UnexpectedEof)).code(), "hello_closed");
        assert_eq!(hello_error(WireError::Timeout("io_timeout")).code(), "hello_timeout");
        assert_eq!(hello_error(WireError::Io(std::io::ErrorKind::PermissionDenied)).code(), "hello_failed");
        assert_eq!(hello_error(WireError::Rejected("expected_hello_ack")).code(), "expected_hello_ack");
        let closed = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
        assert_eq!(handshake_error(closed).code(), "tls_handshake_closed");
        assert_eq!(handshake_error(std::io::Error::other("refused")).code(), "tls_handshake_failed");
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use crate::event::{AgentEvent, EventSink, Route, Source};
    use spud_wire::{
        ids::{AssetId, DeviceId, StreamName},
        msg::{HelloAck, StreamCommit},
    };
    #[tokio::test]
    async fn cancelled_inflight_batch_retries_same_sequence_until_commit() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let device = DeviceId::from_bytes([7; 32]);
        let mut spool =
            SpoolSink::new(&db, device, 1, spud_proto::digest::sha256_hex(b"p"), Default::default()).unwrap();
        spool.admit(&[AgentEvent::build(Source::Tail, Route::RetainOnly, 1, Default::default()).unwrap()]).unwrap();
        let mut sequences = Vec::new();
        for cancel in [true, false] {
            let hello = spool.hello("fixture", 1, Default::default()).unwrap();
            let (a, m) = tokio::io::duplex(65536);
            let token = tokio_util::sync::CancellationToken::new();
            let server_token = token.clone();
            let serve = async move {
                let mut f = Framed::new(m, WireCodec::default());
                let _ = f.next().await.unwrap().unwrap();
                f.send(Message::HelloAck(HelloAck {
                    version: 1,
                    device,
                    asset_id: AssetId::new("fixture").unwrap(),
                    epoch: 1,
                    limits: Default::default(),
                    streams: vec![StreamCommit { stream: StreamName::new("telemetry").unwrap(), committed_through: 0 }],
                    pull: None,
                    clear: None,
                    blackbox: false,
                }))
                .await
                .unwrap();
                let Message::Data(data) = f.next().await.unwrap().unwrap() else { panic!("data") };
                let seq = data.first_seq;
                if cancel {
                    server_token.cancel();
                    std::future::pending::<()>().await;
                }
                f.send(Message::CommitAck(CommitAck {
                    stream: data.stream,
                    epoch: 1,
                    committed_through: seq,
                    accepted: 1,
                    duplicates: 0,
                }))
                .await
                .unwrap();
                seq
            };
            let exchange = exchange(a, &spool, hello, 1);
            let run = async {
                tokio::pin!(serve);
                tokio::pin!(exchange);
                tokio::select! {biased;
                    _=token.cancelled()=>None,
                    r=async {let (r,seq)=tokio::join!(exchange,serve);r.unwrap();seq}=>Some(r),
                }
            };
            if let Some(seq) = run.await {
                sequences.push(seq);
            } else {
                assert!(cancel);
                assert_eq!(spool.offer(Default::default()).unwrap().unwrap().first_seq, 1);
            }
        }
        assert_eq!(sequences, vec![1]);
        assert!(spool.offer(Default::default()).unwrap().is_none());
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use crate::event::{AgentEvent, EventSink, Route, Source};
    use spud_wire::{
        ids::{AssetId, DeviceId, StreamName},
        limits::SessionLimits,
        msg::{HelloAck, StreamCommit},
    };

    fn ack(device: DeviceId, version: i64) -> Message {
        Message::HelloAck(HelloAck {
            version,
            device,
            asset_id: AssetId::new("fixture").unwrap(),
            epoch: 1,
            limits: Default::default(),
            streams: vec![StreamCommit { stream: StreamName::new("telemetry").unwrap(), committed_through: 0 }],
            pull: None,
            clear: None,
            blackbox: false,
        })
    }
    fn commit(data: &spud_wire::msg::Data) -> Message {
        Message::CommitAck(CommitAck {
            stream: data.stream.clone(),
            epoch: 1,
            committed_through: data.last_seq(),
            accepted: data.count,
            duplicates: 0,
        })
    }
    fn events(n: i64) -> Vec<AgentEvent> {
        (1..=n)
            .map(|i| {
                let data = std::collections::BTreeMap::from([("n".to_owned(), spud_proto::Value::from(i))]);
                AgentEvent::build(Source::Tail, Route::RetainOnly, i, data).unwrap()
            })
            .collect()
    }
    /// One-record batches, so a few records make many batches.
    fn one_per_batch(hello: &mut Hello) {
        hello.limits = SessionLimits::default().with_window(1, 1);
    }

    /// An older manager answers version 1: the agent sends at most four batches, then closes
    /// without a GOAWAY, as it always did. A version-2 manager gets every batch, then `done`.
    #[tokio::test]
    async fn version_one_manager_gets_four_batches_and_version_two_gets_all_then_done() {
        for version in [1, 2] {
            let dir = crate::state::testutil::tmpdir();
            let db = crate::state::open_state(dir.path(), 1).unwrap();
            let device = DeviceId::from_bytes([3; 32]);
            let mut spool =
                SpoolSink::new(&db, device, 1, spud_proto::digest::sha256_hex(b"p"), Default::default()).unwrap();
            spool.admit(&events(6)).unwrap();
            let mut hello = spool.hello("fixture", 1, Default::default()).unwrap();
            assert_eq!(hello.versions, vec![1, 2]);
            one_per_batch(&mut hello);
            let (agent, manager) = tokio::io::duplex(64 * 1024);
            let serve = async move {
                let mut f = Framed::new(manager, WireCodec::default());
                let Some(Ok(Message::Hello(h))) = f.next().await else { panic!("hello") };
                let Message::HelloAck(mut a) = ack(device, version) else { unreachable!() };
                a.limits = h.limits;
                f.send(Message::HelloAck(a)).await.unwrap();
                let mut got = Vec::new();
                loop {
                    match f.next().await {
                        Some(Ok(Message::Data(d))) => {
                            f.send(commit(&d)).await.unwrap();
                            got.push("data");
                        }
                        Some(Ok(Message::GoAway(g))) => got.push(if g.code == "done" { "done" } else { "other" }),
                        _ => return got,
                    }
                }
            };
            let (sent, got) = tokio::join!(exchange(agent, &spool, hello, 256), serve);
            if version == 1 {
                assert_eq!(sent.unwrap(), 4);
                assert_eq!(got, vec!["data"; 4]);
                assert!(spool.offer(Default::default()).unwrap().is_some());
            } else {
                assert_eq!(sent.unwrap(), 6);
                assert_eq!(got, ["data", "data", "data", "data", "data", "data", "done"]);
                assert!(spool.offer(Default::default()).unwrap().is_none());
            }
        }
    }

    /// A clean GOAWAY from the manager while a batch waits for its acknowledgement ends the
    /// session without a failure and keeps the batch; `revoked` (or any other code) is a
    /// failure; a GOAWAY right after an acknowledgement stops the agent before it sends more.
    #[tokio::test]
    async fn manager_goaway_in_a_kept_session_keeps_unacknowledged_batches() {
        for (code, after_first) in [("idle", false), ("session_budget", true), ("revoked", false)] {
            let dir = crate::state::testutil::tmpdir();
            let db = crate::state::open_state(dir.path(), 1).unwrap();
            let device = DeviceId::from_bytes([4; 32]);
            let mut spool =
                SpoolSink::new(&db, device, 1, spud_proto::digest::sha256_hex(b"p"), Default::default()).unwrap();
            spool.admit(&events(3)).unwrap();
            let mut hello = spool.hello("fixture", 1, Default::default()).unwrap();
            one_per_batch(&mut hello);
            let (agent, manager) = tokio::io::duplex(64 * 1024);
            let serve = async move {
                let mut f = Framed::new(manager, WireCodec::default());
                let Some(Ok(Message::Hello(h))) = f.next().await else { panic!("hello") };
                let Message::HelloAck(mut a) = ack(device, 2) else { unreachable!() };
                a.limits = h.limits;
                f.send(Message::HelloAck(a)).await.unwrap();
                let Some(Ok(Message::Data(d))) = f.next().await else { panic!("data") };
                if after_first {
                    f.send(commit(&d)).await.unwrap();
                }
                f.send(Message::goaway(code)).await.unwrap();
                // Whatever arrives now is neither read nor acknowledged.
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            let (sent, ()) = tokio::join!(exchange(agent, &spool, hello, 256), serve);
            match code {
                "revoked" => assert!(matches!(sent, Err(WireError::PeerGoAway(c)) if c == "revoked")),
                _ => assert_eq!(sent.unwrap(), usize::from(after_first)),
            }
            let left = spool.offer(Default::default()).unwrap().unwrap();
            assert_eq!(left.first_seq, if after_first { 2 } else { 1 }, "{code}");
            assert_eq!(left.last_seq(), 3);
        }
    }

    // Literal 63-byte frame from the gateway handoff.
    const BUSY_FRAME: &[u8] = b"\x00\x00\x00\x3b{\"code\":\"manager_busy\",\"schema\":\"spudguard.wire.goaway.v1\"}";

    async fn send_busy_frame<S: AsyncWrite + Unpin>(f: &mut Framed<S, WireCodec>, bytes: &[u8]) {
        use tokio::io::AsyncWriteExt;
        f.write_buffer_mut().extend_from_slice(bytes);
        SinkExt::<Message>::flush(f).await.unwrap();
        f.get_mut().shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn manager_busy_truncated_literal_is_an_error() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let spool = SpoolSink::new(
            &db,
            DeviceId::from_bytes([5; 32]),
            1,
            spud_proto::digest::sha256_hex(b"p"),
            Default::default(),
        )
        .unwrap();
        let hello = spool.hello("fixture", 1, Default::default()).unwrap();
        let (agent, manager) = tokio::io::duplex(64 * 1024);
        let serve = async {
            let mut f = Framed::new(manager, WireCodec::default());
            assert!(matches!(f.next().await, Some(Ok(Message::Hello(_)))));
            send_busy_frame(&mut f, BUSY_FRAME.strip_suffix(b"}").unwrap()).await;
        };
        let (result, ()) = tokio::join!(exchange(agent, &spool, hello, 4), serve);
        assert_eq!(result.unwrap_err().code(), "frame_truncated");
    }

    #[tokio::test]
    async fn manager_busy_preserves_order_and_ack_reconciliation() {
        for version in [2, 3] {
            for between in [false, true] {
                let dir = crate::state::testutil::tmpdir();
                let db = crate::state::open_state(dir.path(), 1).unwrap();
                let device = DeviceId::from_bytes([5; 32]);
                let mut spool = SpoolSink::with_box_spool(
                    &db,
                    device,
                    1,
                    spud_proto::digest::sha256_hex(b"p"),
                    Default::default(),
                    crate::spool::BoxSpool::load(&db, Some(true)).unwrap(),
                )
                .unwrap();
                let mut rows = events(3);
                if version == 3 {
                    rows[1] = AgentEvent::build(Source::Blackbox, Route::RetainOnly, 2, Default::default()).unwrap();
                }
                spool.admit(&rows).unwrap();
                crate::blackbox::set_peer_supported(&db, true).unwrap();

                let mut refused_batch = None;
                // HELLO deferral, DATA or between-batch deferral, lost ACK, reconciliation.
                for (step, (acked, sent)) in
                    [(0, 0), (1, if between { 1 } else { 2 }), (1, 2), (3, 3)].into_iter().enumerate()
                {
                    let mut hello = spool.hello_with_versions("fixture", 1, Default::default(), version == 3).unwrap();
                    one_per_batch(&mut hello);
                    let (agent, manager) = tokio::io::duplex(64 * 1024);
                    let serve = async {
                        let mut f = Framed::new(manager, WireCodec::default());
                        let Some(Ok(Message::Hello(h))) = f.next().await else { panic!("hello") };
                        if step == 0 {
                            send_busy_frame(&mut f, BUSY_FRAME).await;
                            return;
                        }
                        assert_eq!(h.streams[0].acked_through, i64::from(step >= 2));
                        let Message::HelloAck(mut a) = ack(device, version) else { unreachable!() };
                        a.limits = h.limits;
                        a.blackbox = version == 3;
                        a.streams[0].committed_through = [0, 0, 1, 2][step];
                        f.send(Message::HelloAck(a)).await.unwrap();
                        let Some(Ok(Message::Data(d))) = f.next().await else { panic!("data") };
                        assert_eq!(d.first_seq, step as i64);
                        match step {
                            1 => {
                                if between {
                                    f.feed(commit(&d)).await.unwrap();
                                } else {
                                    f.send(commit(&d)).await.unwrap();
                                    let Some(Ok(Message::Data(d))) = f.next().await else { panic!("second batch") };
                                    assert_eq!(d.first_seq, 2);
                                    assert_eq!(d.events[0].record.source == "blackbox", version == 3);
                                    refused_batch = Some(Message::Data(d).encode().unwrap());
                                }
                                send_busy_frame(&mut f, BUSY_FRAME).await;
                            }
                            2 => {
                                if let Some(refused) = &refused_batch {
                                    assert_eq!(&Message::Data(d).encode().unwrap(), refused);
                                }
                                // The manager has the batch but closes without its ACK.
                            }
                            3 => {
                                f.send(commit(&d)).await.unwrap();
                                assert!(
                                    matches!(f.next().await, Some(Ok(Message::GoAway(g))) if g.code == goaway::DONE)
                                );
                            }
                            _ => unreachable!(),
                        }
                    };
                    let (result, ()) =
                        tokio::join!(exchange_with_pull(agent, &spool, hello, 4, Some(dir.path())), serve);
                    match step {
                        0 | 1 => assert!(matches!(result, Err(WireError::Rejected(MANAGER_BUSY)))),
                        2 => assert_eq!(result.unwrap_err().code(), "ack_closed"),
                        3 => assert_eq!(result.unwrap(), 1),
                        _ => unreachable!(),
                    }
                    let cursors: (i64, i64) = db
                        .query_row("SELECT acked,sent FROM uplink_identity", [], |r| Ok((r.get(0)?, r.get(1)?)))
                        .unwrap();
                    assert_eq!(cursors, (acked, sent), "v{version} step {step}");
                    let queued: i64 = db.query_row("SELECT count(*) FROM spool", [], |r| r.get(0)).unwrap();
                    assert_eq!(queued, 3 - acked);
                    assert_eq!(crate::blackbox::peer_supported(&db).unwrap(), step == 0 || version == 3);
                    assert_eq!(crate::state::counter(&db, "box_rows_withdrawn").unwrap(), 0);
                }
            }
        }
    }

    #[tokio::test]
    async fn manager_busy_requires_a_kept_version_and_the_exact_token() {
        for (version, before_ack, token, expected) in [
            (1, true, MANAGER_BUSY, "expected_hello_ack"),
            (1, false, MANAGER_BUSY, "peer_goaway"),
            (2, true, "manager_busy_other", "expected_hello_ack"),
            (2, false, "manager_busy_other", "peer_goaway"),
        ] {
            let dir = crate::state::testutil::tmpdir();
            let db = crate::state::open_state(dir.path(), 1).unwrap();
            let device = DeviceId::from_bytes([6; 32]);
            let mut spool =
                SpoolSink::new(&db, device, 1, spud_proto::digest::sha256_hex(b"p"), Default::default()).unwrap();
            spool.admit(&events(1)).unwrap();
            let mut hello = spool.hello("fixture", 1, Default::default()).unwrap();
            hello.versions.retain(|&v| v <= version);
            let (agent, manager) = tokio::io::duplex(64 * 1024);
            let serve = async {
                let mut f = Framed::new(manager, WireCodec::default());
                assert!(matches!(f.next().await, Some(Ok(Message::Hello(_)))));
                if !before_ack {
                    f.send(ack(device, version)).await.unwrap();
                    assert!(matches!(f.next().await, Some(Ok(Message::Data(_)))));
                }
                f.send(Message::goaway(token)).await.unwrap();
            };
            let (result, ()) = tokio::join!(exchange(agent, &spool, hello, 4), serve);
            assert_eq!(result.unwrap_err().code(), expected);
            assert_eq!(crate::state::acked_through(&db).unwrap(), Some(0));
        }
    }
}

#[cfg(test)]
mod failure_code_tests {
    use super::*;
    use crate::event::{AgentEvent, EventSink, Route, Source};
    use spud_wire::{
        ids::{AssetId, DeviceId, StreamName},
        limits::SessionLimits,
        msg::{HelloAck, StreamCommit},
    };

    /// What the scripted gateway does after its hello answer.
    #[derive(Clone, Copy, Debug)]
    enum Then {
        /// Close at once (before the agent sends anything more).
        Close,
        /// Read the batch, then close without acknowledging it.
        CloseAfterBatch,
        /// Read the batch and never answer.
        Silent,
    }

    /// One attempt against a gateway that answers the hello with `version` and then does
    /// `then`; returns the attempt's code and the records still in the spool.
    async fn attempt(version: i64, then: Then) -> (String, usize) {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let device = DeviceId::from_bytes([3; 32]);
        let mut spool = SpoolSink::new(&db, device, 1, spud_proto::digest::sha256_hex(b"p"), Default::default()).unwrap();
        spool.admit(&[AgentEvent::build(Source::Tail, Route::RetainOnly, 1, Default::default()).unwrap()]).unwrap();
        let hello = spool.hello("fixture", 1, Default::default()).unwrap();
        let (agent, manager) = tokio::io::duplex(64 * 1024);
        let serve = async move {
            let mut f = Framed::new(manager, WireCodec::default());
            assert!(matches!(f.next().await, Some(Ok(Message::Hello(_)))));
            let limits = SessionLimits { ack_timeout_ms: 50, ..Default::default() };
            f.send(Message::HelloAck(HelloAck {
                version,
                device,
                asset_id: AssetId::new("fixture").unwrap(),
                epoch: 1,
                limits,
                streams: vec![StreamCommit { stream: StreamName::new("telemetry").unwrap(), committed_through: 0 }],
                pull: None,
                clear: None,
                blackbox: false,
            }))
            .await
            .unwrap();
            match then {
                Then::Close => drop(f),
                Then::CloseAfterBatch => {
                    assert!(matches!(f.next().await, Some(Ok(Message::Data(_)))));
                    drop(f);
                }
                Then::Silent => {
                    assert!(matches!(f.next().await, Some(Ok(Message::Data(_)))));
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        };
        let (result, ()) = tokio::join!(exchange(agent, &spool, hello, 4), serve);
        let code = result.unwrap_err().code().to_owned();
        let left = spool.offer(Default::default()).unwrap().map_or(0, |d| d.events.len());
        (code, left)
    }

    /// Every way a session can end after the hello has a name of its own, and none of them
    /// removes the record from the spool: the gateway closing while the batch is sent
    /// (`batch_send_closed`), while its acknowledgement is awaited (`ack_closed`, as a refusal
    /// of a batch by a gateway whose store is full arrives), between batches of a kept session
    /// (`session_closed`), and an acknowledgement that does not come in time (`ack_timeout`).
    #[tokio::test]
    async fn a_session_that_ends_is_named_by_where_it_ended() {
        // Version 1 sends at once; the closed connection is found by the write.
        assert_eq!(attempt(1, Then::Close).await, ("batch_send_closed".to_owned(), 1));
        // A kept session looks first for a word from the gateway: it finds the close.
        assert_eq!(attempt(SESSION_VERSION, Then::Close).await, ("session_closed".to_owned(), 1));
        for version in [1, SESSION_VERSION] {
            assert_eq!(attempt(version, Then::CloseAfterBatch).await, ("ack_closed".to_owned(), 1), "{version}");
            assert_eq!(attempt(version, Then::Silent).await, ("ack_timeout".to_owned(), 1), "{version}");
        }
    }

    /// The names of every transport failure, by step: a reset or a close without a word is
    /// `*_closed`, another socket error `*_failed`, the step's deadline `*_timeout`; anything
    /// that is not a transport failure keeps its own code. None is `io_error`.
    #[test]
    fn each_step_names_its_transport_failures() {
        use std::io::ErrorKind::*;
        let steps = [
            (Phase::Hello, "hello"),
            (Phase::Between, "session"),
            (Phase::Send, "batch_send"),
            (Phase::Ack, "ack"),
        ];
        for (phase, name) in steps {
            for kind in [UnexpectedEof, ConnectionReset, ConnectionAborted, BrokenPipe] {
                assert_eq!(session_error(phase, WireError::Io(kind)).code(), format!("{name}_closed"));
            }
            assert_eq!(session_error(phase, WireError::Closed).code(), format!("{name}_closed"));
            for kind in [PermissionDenied, Other, TimedOut, NotConnected] {
                assert_eq!(session_error(phase, WireError::Io(kind)).code(), format!("{name}_failed"));
            }
            assert_eq!(session_error(phase, WireError::Timeout("io_timeout")).code(), format!("{name}_timeout"));
            assert_eq!(session_error(phase, WireError::Codec("v2_trailing")).code(), "v2_trailing");
            assert_eq!(session_error(phase, WireError::PeerGoAway("x".into())).code(), "peer_goaway");
            assert_ne!(session_error(phase, WireError::Io(Other)).code(), "io_error");
        }
    }
}
