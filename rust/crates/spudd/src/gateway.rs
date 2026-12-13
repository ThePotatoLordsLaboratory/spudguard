//! Dormant, explicitly supplied stream runtime. No listener or endpoint discovery.
//! Registry provisioning is a trusted local control-plane responsibility; JSON
//! telemetry, Hello, source addresses and offline fixtures cannot enroll peers.
use crate::{Error, Result, runtime::Manager};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use spud_detect::{Id, Level};
use spud_proto::Sha256Hex;
use spud_wire::{
    ids::{AssetId, DeviceId, DeviceStatus},
    limits::{ALPN_WIRE, PULL_VERSION, SESSION_VERSION, SessionLimits},
    msg::{Hello, Message, goaway},
    tls::{self, DevicePins},
};
use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(test)]
pub(crate) mod busy_tests;

fn err(code: &'static str) -> Error {
    Error::new(code)
}
fn wire(e: spud_wire::error::WireError) -> Error {
    err(e.code())
}

const MANAGER_BUSY: &str = "manager_busy";
const MANAGER_LOCK_WAIT: Duration = Duration::from_millis(250);

enum WorkError {
    AcquireTimeout,
    Other(Error),
}
impl From<Error> for WorkError {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}
impl From<WorkError> for Error {
    fn from(error: WorkError) -> Self {
        match error {
            WorkError::AcquireTimeout => err(MANAGER_BUSY),
            WorkError::Other(error) => error,
        }
    }
}

/// Already authorized enrollment mapping, supplied by the trusted owner registry.
/// This is configuration, not a peer capability, and has no Deserialize impl.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrollment {
    pub device: DeviceId,
    pub asset: AssetId,
    pub detector_device: Id,
    pub enrollment: Id,
    pub boot: Id,
    pub target: Id,
    pub vantage: Id,
    pub epoch: i64,
    pub policy: Sha256Hex,
    pub generation: i64,
    /// Only these known source kinds may be retained. Values are severity floors.
    pub sources: BTreeMap<String, Level>,
}
#[derive(Debug)]
pub struct Registry {
    entries: RwLock<BTreeMap<DeviceId, Enrollment>>,
}
impl Registry {
    pub fn from_trusted_enrollments(entries: Vec<Enrollment>) -> Result<Self> {
        if entries.is_empty() || entries.len() > 64 {
            return Err(err("registry_capacity"));
        }
        let mut map = BTreeMap::new();
        for e in entries {
            if e.epoch < 1
                || e.generation < 1
                || e.sources.is_empty()
                || e.sources.len() > 13
                || e.sources.keys().any(|s| !known_source(s))
                || map.values().any(|old: &Enrollment| old.detector_device == e.detector_device || old.asset == e.asset)
                || map.insert(e.device, e).is_some()
            {
                return Err(err("registry_conflict"));
            }
        }
        Ok(Self { entries: RwLock::new(map) })
    }
    /// An empty registry. A peer is enrolled only by a later local [`Registry::enroll`].
    pub fn empty() -> Self {
        Self { entries: RwLock::new(BTreeMap::new()) }
    }
    /// Local control plane only. The same checks as [`Registry::from_trusted_enrollments`].
    pub fn enroll(&self, e: Enrollment) -> Result<()> {
        if e.epoch < 1
            || e.generation < 1
            || e.sources.is_empty()
            || e.sources.len() > 13
            || e.sources.keys().any(|s| !known_source(s))
        {
            return Err(err("registry_conflict"));
        }
        let mut map = self.entries.write().map_err(|_| err("registry_unavailable"))?;
        if map.len() >= 64
            || map.contains_key(&e.device)
            || map.values().any(|old| old.detector_device == e.detector_device || old.asset == e.asset)
        {
            return Err(err("registry_conflict"));
        }
        map.insert(e.device, e);
        Ok(())
    }
    /// Revocation is local control plane only; no wire message reaches it.
    pub fn revoke(&self, device: DeviceId) -> Result<()> {
        self.entries.write().map_err(|_| err("registry_unavailable"))?.remove(&device);
        Ok(())
    }
    pub(crate) fn list(&self) -> Result<Vec<Enrollment>> {
        Ok(self.entries.read().map_err(|_| err("registry_unavailable"))?.values().cloned().collect())
    }
    fn lookup(&self, device: DeviceId) -> Result<Enrollment> {
        self.entries
            .read()
            .map_err(|_| err("registry_unavailable"))?
            .get(&device)
            .cloned()
            .ok_or(err("peer_not_enrolled"))
    }
    fn current(&self, e: &Enrollment) -> Result<()> {
        if self.lookup(e.device)? != *e {
            return Err(err("stale_enrollment"));
        }
        Ok(())
    }
}
impl DevicePins for Registry {
    fn device_status(&self, device: &DeviceId) -> DeviceStatus {
        if self.lookup(*device).is_ok() { DeviceStatus::Active } else { DeviceStatus::Fenced }
    }
}
pub(crate) fn known_source(s: &str) -> bool {
    spud_agent::enroll_request::SOURCES.contains(&s)
}
/// Private, nonserializable capability. Minted only inside our mandatory pinned
/// mTLS acceptor after a completed full TLS1.3 handshake and registry recheck.
struct VerifiedPeer {
    enrollment: Enrollment,
}

#[derive(Clone, Copy)]
pub struct Budgets {
    pub frames: u32,
    pub bytes: usize,
    pub records: usize,
    pub lifetime: Duration,
    pub io: Duration,
}
impl Default for Budgets {
    fn default() -> Self {
        Self {
            frames: 8,
            bytes: 512 * 1024,
            records: 256,
            lifetime: Duration::from_secs(30),
            io: Duration::from_secs(10),
        }
    }
}
impl Budgets {
    fn validate(self) -> Result<()> {
        if !(2..=64).contains(&self.frames)
            || !(1024..=1024 * 1024).contains(&self.bytes)
            || !(1..=256).contains(&self.records)
            || self.lifetime.is_zero()
            || self.lifetime > Duration::from_secs(30)
            || self.io.is_zero()
            || self.io > Duration::from_secs(10)
        {
            return Err(err("session_budget"));
        }
        Ok(())
    }
}
/// Has no raw-config constructor: callers cannot substitute a verifier that
/// asserts authentication. At most four sessions and one per device. Store work is done by one
/// worker at a time; a session waits for it at most one I/O deadline.
///
/// A connection is served in two stages: [`Gateway::handshake`] (the pinned TLS handshake and
/// the registry lookup), then [`Gateway::session`]. Only the second takes one of the four
/// session slots, so a peer that never authenticates never holds one.
pub struct Gateway {
    tls: tokio_rustls::TlsAcceptor,
    registry: Arc<Registry>,
    manager: Arc<Mutex<Manager>>,
    slots: tokio::sync::Semaphore,
    workers: Arc<tokio::sync::Semaphore>,
    active: Mutex<Vec<DeviceId>>,
    budgets: Budgets,
    commits: AtomicU64,
    pulls: Option<Arc<crate::blackbox_pull::PullInbox>>,
}
/// A connection whose pinned handshake and registry lookup have succeeded, from
/// [`Gateway::handshake`]. It holds no session slot yet. It has no public constructor, so
/// holding one proves the peer authenticated as the enrolled device it names.
pub struct Authenticated<S> {
    io: tokio_rustls::server::TlsStream<S>,
    peer: VerifiedPeer,
    /// When the handshake began: the session lifetime is counted from here.
    began: tokio::time::Instant,
}
impl<S> Authenticated<S> {
    /// The enrolled device that authenticated.
    pub fn device(&self) -> DeviceId {
        self.peer.enrollment.device
    }
}
struct Active<'a> {
    gateway: &'a Gateway,
    device: DeviceId,
}
impl Drop for Active<'_> {
    fn drop(&mut self) {
        if let Ok(mut v) = self.gateway.active.lock() {
            v.retain(|d| *d != self.device);
        }
    }
}
impl Gateway {
    pub fn new(
        roots: &[CertificateDer<'static>],
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        registry: Arc<Registry>,
        manager: Arc<Mutex<Manager>>,
        budgets: Budgets,
    ) -> Result<Self> {
        budgets.validate()?;
        let config =
            tls::server_config(roots, chain, key, registry.clone(), tls::ClientAuthMode::Telemetry).map_err(wire)?;
        Ok(Self {
            tls: tokio_rustls::TlsAcceptor::from(config),
            registry,
            manager,
            slots: tokio::sync::Semaphore::new(4),
            workers: Arc::new(tokio::sync::Semaphore::new(1)),
            active: Mutex::new(Vec::with_capacity(4)),
            budgets,
            commits: AtomicU64::new(0),
            pulls: None,
        })
    }
    /// Attach a read-only local pull-ticket inbox for embedding scoped pull requests in v3 `HELLO_ACK`.
    pub fn with_pulls(mut self, pulls: Arc<crate::blackbox_pull::PullInbox>) -> Self {
        self.pulls = Some(pulls);
        self
    }
    /// Batches committed and acknowledged by this gateway since it was built.
    pub fn commits(&self) -> u64 {
        self.commits.load(Ordering::Relaxed)
    }
    /// Dropping/cancelling this future closes the stream. A started blocking
    /// transaction may finish durably, but cannot emit an ACK after cancellation.
    /// A retransmission repairs this through exact durable dedup.
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(&self, io: S) -> Result<()> {
        self.serve_preauth(io, self.budgets.io, |_| {}).await
    }
    /// [`Gateway::serve`] with a tighter handshake deadline for an unauthenticated peer.
    /// `authenticated` runs once, after the pinned handshake and the registry lookup succeed,
    /// with the enrolled device that was found. A session slot is taken only after that.
    pub async fn serve_preauth<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
        handshake: Duration,
        authenticated: impl FnOnce(DeviceId),
    ) -> Result<()> {
        let peer = self.handshake(io, handshake).await?;
        authenticated(peer.device());
        self.session(peer).await
    }
    /// The first stage: the pinned TLS handshake within `handshake` (at most the I/O deadline)
    /// and the registry lookup of the device it names. Takes no session slot and does no store
    /// work. The session lifetime starts here and also bounds this stage.
    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
        handshake: Duration,
    ) -> Result<Authenticated<S>> {
        let began = tokio::time::Instant::now();
        let handshake = handshake.min(self.budgets.io);
        tokio::time::timeout(self.budgets.lifetime, async {
            let accepted =
                tokio::time::timeout(handshake, self.tls.accept(io)).await.map_err(|_| err("handshake_deadline"))?;
            // Unrecognized handshake IO stays `manager_io_failure`, as before. The
            // listener counts the specific codes; a refused handshake never reads a frame.
            let io = accepted.map_err(accept_error)?;
            tls::check_session(io.get_ref().1, ALPN_WIRE).map_err(wire)?;
            spud_wire::meter::bump(spud_wire::meter::Meter::Handshakes);
            let device = tls::peer_pin(io.get_ref().1).map_err(wire)?.device_id();
            let peer = VerifiedPeer { enrollment: self.registry.lookup(device)? };
            Ok(Authenticated { io, peer, began })
        })
        .await
        .map_err(|_| err("session_deadline"))?
    }
    /// The second stage: takes one of the four session slots (`global_session_capacity` when
    /// none is free) and runs the session until the lifetime counted from the start of the
    /// handshake ends.
    pub async fn session<S: AsyncRead + AsyncWrite + Unpin>(&self, peer: Authenticated<S>) -> Result<()> {
        self.session_with_batch_limit(peer, SessionLimits::PROTOCOL_MAX.max_batch_events).await
    }
    /// Negotiate a smaller frame when an authenticated device retries after an admission refusal.
    pub(crate) async fn session_with_batch_limit<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        peer: Authenticated<S>,
        batch_limit: i64,
    ) -> Result<()> {
        let _slot = self.slots.try_acquire().map_err(|_| err("global_session_capacity"))?;
        let until = peer.began + self.budgets.lifetime;
        tokio::time::timeout_at(until, self.run(peer, batch_limit)).await.map_err(|_| err("session_deadline"))?
    }
    async fn run<S: AsyncRead + AsyncWrite + Unpin>(&self, authenticated: Authenticated<S>, batch_limit: i64) -> Result<()> {
        let Authenticated { mut io, peer, began } = authenticated;
        let device = peer.enrollment.device;
        {
            let mut active = self.active.lock().map_err(|_| err("session_unavailable"))?;
            if active.contains(&device) {
                return Err(err("device_session_conflict"));
            }
            active.push(device);
        }
        let _active = Active { gateway: self, device };
        let mut remaining = self.budgets.bytes;
        let hello = read(&mut io, &mut remaining, self.budgets.io).await?;
        let Message::Hello(hello) = hello else {
            return Err(err("expected_hello"));
        };
        validate_hello(&peer.enrollment, &hello)?;
        let supports_pull = hello.versions.contains(&PULL_VERSION);
        let kept = supports_pull || hello.versions.contains(&SESSION_VERSION);
        let e = peer.enrollment.clone();
        let h = hello.clone();
        let mut ack = match self.work(e, move |m, e| m.verified_hello(e, &h)).await {
            Err(WorkError::AcquireTimeout) if kept => {
                return self.reply_busy(&mut io, &peer.enrollment, began + self.budgets.lifetime);
            }
            result => result?,
        };
        ack.limits.max_batch_events = ack.limits.max_batch_events.min(batch_limit);
        if supports_pull {
            ack.version = PULL_VERSION;
            ack.limits = kept_limits(ack.limits, self.budgets.io);
        } else if kept {
            ack.version = SESSION_VERSION;
            ack.limits = kept_limits(ack.limits, self.budgets.io);
        }
        ack.limits.validate().map_err(wire)?;
        let limits = ack.limits;
        self.registry.current(&peer.enrollment)?;
        if supports_pull
            && let Some(inbox) = &self.pulls
        {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            let enrolled = |s: &str| peer.enrollment.sources.contains_key(s);
            // B-4: a positive statement that this manager stores the box's records. Without it
            // the sensor keeps every box record to itself.
            ack.blackbox = crate::blackbox_pull::PULL_CHANNEL_SOURCES.iter().all(|s| enrolled(s));
            ack.pull = inbox.take_due(&peer.enrollment.device, &enrolled, now_ms);
            ack.clear = inbox.take_clear_due(&peer.enrollment.device, &enrolled, now_ms).map(Box::new);
        }
        write(&mut io, &Message::HelloAck(ack), self.budgets.io).await?;
        spud_wire::meter::bump(spud_wire::meter::Meter::Sessions);
        if kept {
            // A retry session: the listener reduced the frame because of an earlier admission
            // refusal (decided by what the listener asked for, never by what was negotiated: a
            // sensor may ask for small frames itself).
            let retry = batch_limit < SessionLimits::PROTOCOL_MAX.max_batch_events;
            return self.kept(io, &peer, retry, &limits, remaining, began).await;
        }
        let mut records = 0usize;
        for _ in 1..self.budgets.frames {
            let msg = match read(&mut io, &mut remaining, self.budgets.io).await {
                // A peer that closes between frames ends the session cleanly. A reset or a
                // corrupt stream is returned as `peer_reset` or `stream_corrupt`. A truncated
                // frame is not stored: the commit happens only after a whole message.
                Err(e) if e.code() == "connection_closed" => return Ok(()),
                other => other?,
            };
            self.registry.current(&peer.enrollment)?;
            let Message::Data(data) = msg else {
                return Err(err("unexpected_message"));
            };
            data.validate(&limits).map_err(wire)?;
            if data.device != device
                || data.epoch != peer.enrollment.epoch
                || data.policy_digest != peer.enrollment.policy
                || data.stream.as_str() != "telemetry"
            {
                return Err(err("data_identity_policy"));
            }
            if Message::Data(data.clone()).encode().map_err(wire)?.len() > limits.batch_bytes() {
                return Err(err("batch_bytes"));
            }
            records = records.saturating_add(data.events.len());
            if records > self.budgets.records {
                return Err(err("session_record_budget"));
            }
            let ack = self.work(peer.enrollment.clone(), move |m, e| m.verified_commit(e, &data)).await?;
            self.commits.fetch_add(1, Ordering::Relaxed);
            self.registry.current(&peer.enrollment)?;
            write(&mut io, &Message::CommitAck(ack), self.budgets.io).await?;
            spud_wire::meter::bump(spud_wire::meter::Meter::Batches);
        }
        Err(err("session_frame_budget"))
    }
    /// A version-2 session after HELLO_ACK: batches for as long as the agent sends them. Every
    /// budget of version 1 still holds for the whole session (frames, bytes, records, lifetime,
    /// the I/O deadline for each frame); the difference is that the session ends with a GOAWAY
    /// before the next batch could exceed one, instead of failing when one is exceeded. While
    /// it waits for a frame the enrollment is re-checked every [`REGISTRY_CHECK`], so a device
    /// revoked or changed by a registry reload is cut off within that time.
    async fn kept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: S,
        peer: &VerifiedPeer,
        retry: bool,
        limits: &SessionLimits,
        mut remaining: usize,
        began: tokio::time::Instant,
    ) -> Result<()> {
        let device = peer.enrollment.device;
        let lifetime = self.budgets.lifetime;
        // Late enough to be useful, early enough that a frame read and stored before it ends
        // within the hard lifetime that still applies to the whole session.
        let soft_end = began + lifetime.saturating_sub(self.budgets.io).max(lifetime / 2);
        let mut frames = 1u32;
        let mut records = 0usize;
        loop {
            if frames >= self.budgets.frames
                || remaining < limits.batch_bytes().saturating_add(4)
                || self.budgets.records.saturating_sub(records) < limits.batch_events()
            {
                return end(&mut io, goaway::BUDGET, self.budgets.io).await;
            }
            let idle_until = tokio::time::Instant::now() + self.budgets.io;
            let first = loop {
                let now = tokio::time::Instant::now();
                if now >= soft_end {
                    return end(&mut io, goaway::LIFETIME, self.budgets.io).await;
                }
                if now >= idle_until {
                    return end(&mut io, goaway::IDLE, self.budgets.io).await;
                }
                let wake = idle_until.min(soft_end).min(now + REGISTRY_CHECK);
                let mut byte = [0u8; 1];
                // A single read is cancellation-safe: either it returned a byte or none was taken.
                match tokio::time::timeout_at(wake, io.read(&mut byte)).await {
                    Err(_) => {
                        if let Err(e) = self.registry.current(&peer.enrollment) {
                            let _ = end(&mut io, goaway::REVOKED, self.budgets.io).await;
                            return Err(e);
                        }
                    }
                    Ok(Ok(0)) => return Ok(()),
                    Ok(Ok(_)) => break byte[0],
                    // A missing TLS close_notify between frames is still a close, as in version 1.
                    Ok(Err(e)) => {
                        let e = stream_error(&e, true);
                        return if e.code() == "connection_closed" { Ok(()) } else { Err(e) };
                    }
                }
            };
            frames = frames.saturating_add(1);
            let msg = read_rest(&mut io, first, &mut remaining, self.budgets.io).await?;
            if let Err(e) = self.registry.current(&peer.enrollment) {
                let _ = end(&mut io, goaway::REVOKED, self.budgets.io).await;
                return Err(e);
            }
            let data = match msg {
                Message::Data(data) => data,
                // The agent is done (any code); nothing is half-done between frames.
                Message::GoAway(_) => return Ok(()),
                _ => return Err(err("unexpected_message")),
            };
            data.validate(limits).map_err(wire)?;
            if data.device != device
                || data.epoch != peer.enrollment.epoch
                || data.policy_digest != peer.enrollment.policy
                || data.stream.as_str() != "telemetry"
            {
                return Err(err("data_identity_policy"));
            }
            if Message::Data(data.clone()).encode().map_err(wire)?.len() > limits.batch_bytes() {
                return Err(err("batch_bytes"));
            }
            records = records.saturating_add(data.events.len());
            if records > self.budgets.records {
                return Err(err("session_record_budget"));
            }
            let ack = match self.work(peer.enrollment.clone(), move |m, e| m.verified_commit(e, &data)).await {
                Err(WorkError::AcquireTimeout) => {
                    return self.reply_busy(&mut io, &peer.enrollment, began + lifetime);
                }
                Err(WorkError::Other(e)) if frames > 2 && retry && e.code() == "manager_admission_full" => {
                    // A retry session (the listener reduced the frame after an earlier refusal)
                    // whose prior data frames were acknowledged. Let the sensor retry the
                    // unacknowledged suffix at its normal interval. The listener retains the
                    // refusal so the next session still advertises the reduced allowance. A
                    // first session that reaches the limit fails as before: the sensor backs off
                    // once and the listener then offers the smaller frame.
                    end(&mut io, goaway::BUDGET, self.budgets.io).await?;
                    return Err(e);
                }
                other => other?,
            };
            self.commits.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = self.registry.current(&peer.enrollment) {
                let _ = end(&mut io, goaway::REVOKED, self.budgets.io).await;
                return Err(e);
            }
            write(&mut io, &Message::CommitAck(ack), self.budgets.io).await?;
            spud_wire::meter::bump(spud_wire::meter::Meter::Batches);
        }
    }
    fn reply_busy<S: AsyncWrite + Unpin>(
        &self,
        io: &mut S,
        enrollment: &Enrollment,
        session_end: tokio::time::Instant,
    ) -> Result<()> {
        // The store worker has returned, or this session never acquired the permit.
        // The caller drops the stream on return. Never wait with a session slot held.
        if tokio::time::Instant::now() < session_end
            && let Ok(frame) = Message::goaway(MANAGER_BUSY).to_frame()
        {
            let mut cx = Context::from_waker(Waker::noop());
            if self.poll_busy_io(enrollment, || Pin::new(&mut *io).poll_write(&mut cx, &frame)) == Some(frame.len())
                && self.poll_busy_io(enrollment, || Pin::new(&mut *io).poll_flush(&mut cx)).is_some()
            {
                let _ = self.poll_busy_io(enrollment, || Pin::new(io).poll_shutdown(&mut cx));
            }
        }
        Err(err(MANAGER_BUSY))
    }

    fn poll_busy_io<T>(&self, enrollment: &Enrollment, poll: impl FnOnce() -> Poll<std::io::Result<T>>) -> Option<T> {
        let entries = self.registry.entries.try_read().ok()?;
        if entries.get(&enrollment.device) != Some(enrollment) {
            return None;
        }
        // TLS may hand bytes to the transport during any of the three polls.
        match poll() {
            Poll::Ready(Ok(value)) => Some(value),
            _ => None,
        }
    }

    async fn work<T: Send + 'static>(
        &self,
        e: Enrollment,
        f: impl FnOnce(&mut Manager, &Enrollment) -> Result<T> + Send + 'static,
    ) -> std::result::Result<T, WorkError> {
        // The permit moves into the blocking closure: cancellation cannot queue
        // an unbounded tail of SQLite jobs after releasing a session slot. A session waits its
        // turn for at most one I/O deadline; at most four sessions exist, so at most four wait.
        // Refusing at once (as before) refused a batch whenever two agents' turns overlapped.
        let worker = tokio::time::timeout(self.budgets.io, self.workers.clone().acquire_owned())
            .await
            .map_err(|_| WorkError::AcquireTimeout)?
            .map_err(|_| err(MANAGER_BUSY))?;
        let manager = self.manager.clone();
        let registry = self.registry.clone();
        tokio::task::spawn_blocking(move || {
            let _worker = worker;
            // Hold enrollment stable through the complete durable transition.
            let entries = registry.entries.read().map_err(|_| err("registry_unavailable"))?;
            if entries.get(&e.device) != Some(&e) {
                return Err(err("stale_enrollment").into());
            }
            // Gateway upkeep holds the store for a few milliseconds at a time; wait that out,
            // boundedly, instead of failing the batch. Still one worker and no queue.
            let mut m = lock_briefly(&manager)?;
            f(&mut m, &e).map_err(WorkError::from)
        })
        .await
        .map_err(|_| err("manager_worker_failed"))?
    }
}
/// How often a waiting version-2 session re-checks its device's enrollment.
const REGISTRY_CHECK: Duration = Duration::from_millis(200);

/// HELLO_ACK limits of a version-2 session: the idle deadline the manager really applies (its
/// I/O deadline), heartbeats well inside it. Never above what the agent offered.
fn kept_limits(limits: SessionLimits, io: Duration) -> SessionLimits {
    let idle = i64::try_from(io.as_millis()).unwrap_or(i64::MAX).clamp(100, limits.idle_timeout_ms);
    let mut out = limits;
    out.idle_timeout_ms = idle;
    out.heartbeat_ms = limits.heartbeat_ms.min(idle / 2);
    if out.validate().is_ok() { out } else { limits }
}

/// End a version-2 session: GOAWAY with `code`, then a TLS close. The peer may already be gone.
async fn end<S: AsyncWrite + Unpin>(io: &mut S, code: &'static str, deadline: Duration) -> Result<()> {
    let _ = write(io, &Message::goaway(code), deadline).await;
    let _ = tokio::time::timeout(deadline, io.shutdown()).await;
    Ok(())
}

fn lock_briefly(manager: &Mutex<Manager>) -> std::result::Result<std::sync::MutexGuard<'_, Manager>, WorkError> {
    let deadline = std::time::Instant::now() + MANAGER_LOCK_WAIT;
    loop {
        match manager.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(std::sync::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(std::sync::TryLockError::WouldBlock) => return Err(WorkError::AcquireTimeout),
            Err(std::sync::TryLockError::Poisoned(_)) => return Err(err(MANAGER_BUSY).into()),
        }
    }
}
/// A read that failed below the frame layer. Only an end of stream between frames is a close.
fn stream_error(e: &std::io::Error, between_frames: bool) -> Error {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::UnexpectedEof if between_frames => err("connection_closed"),
        ErrorKind::UnexpectedEof
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe => err("peer_reset"),
        ErrorKind::InvalidData => err("stream_corrupt"),
        _ => err("manager_io_failure"),
    }
}
fn accept_error(e: std::io::Error) -> Error {
    err(tls_refusal_code(&e).unwrap_or("manager_io_failure"))
}
/// Stable refusal code for a failed handshake, when the rustls error says which one it was.
pub(crate) fn tls_refusal_code(e: &std::io::Error) -> Option<&'static str> {
    fn classify(err: &rustls::Error) -> Option<&'static str> {
        match err {
            rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure) => {
                Some("unknown_device")
            }
            rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => Some("wrong_certificate"),
            rustls::Error::NoApplicationProtocol => Some("alpn_mismatch"),
            rustls::Error::PeerIncompatible(_) => Some("tls_version"),
            rustls::Error::InvalidMessage(_)
            | rustls::Error::InappropriateMessage { .. }
            | rustls::Error::InappropriateHandshakeMessage { .. } => Some("plaintext"),
            _ => None,
        }
    }
    let mut current: &(dyn std::error::Error + 'static) = e.get_ref()?;
    loop {
        if let Some(found) = current.downcast_ref::<rustls::Error>() {
            return classify(found);
        }
        current = std::error::Error::source(current)?;
    }
}
fn validate_hello(e: &Enrollment, h: &Hello) -> Result<()> {
    if h.device != e.device
        || h.epoch != e.epoch
        || h.policy_digest != e.policy
        || h.pin_generation != e.generation
        || !h.versions.contains(&1)
        || h.streams.len() != 1
        || !h.streams.iter().all(|s| s.stream.as_str() == "telemetry")
    {
        return Err(err("hello_identity_policy"));
    }
    Ok(())
}
async fn read<S: AsyncRead + Unpin>(io: &mut S, remaining: &mut usize, deadline: Duration) -> Result<Message> {
    tokio::time::timeout(deadline, async {
        let mut header = [0u8; 4];
        // Distinguish clean EOF from a partial header; neither can advance state.
        // A missing TLS close_notify between frames is still a close, not a reset.
        if io.read(&mut header[..1]).await.map_err(|e| stream_error(&e, true))? == 0 {
            return Err(err("connection_closed"));
        }
        read_frame_after(io, header, remaining).await
    })
    .await
    .map_err(|_| err("read_deadline"))?
}
/// The rest of a frame whose first header byte has been read.
async fn read_rest<S: AsyncRead + Unpin>(io: &mut S, first: u8, remaining: &mut usize, deadline: Duration) -> Result<Message> {
    tokio::time::timeout(deadline, read_frame_after(io, [first, 0, 0, 0], remaining))
        .await
        .map_err(|_| err("read_deadline"))?
}
async fn read_frame_after<S: AsyncRead + Unpin>(io: &mut S, mut header: [u8; 4], remaining: &mut usize) -> Result<Message> {
    io.read_exact(header.get_mut(1..).unwrap_or(&mut [])).await.map_err(|e| stream_error(&e, false))?;
    let cap = spud_wire::limits::MAX_BATCH_BYTES.min(remaining.saturating_sub(4));
    let n = spud_proto::frame::decode_header(header, cap).map_err(|e| err(e.code()))?;
    *remaining = remaining.checked_sub(n + 4).ok_or(err("session_byte_budget"))?;
    let mut body = vec![0; n];
    io.read_exact(&mut body).await.map_err(|e| stream_error(&e, false))?;
    Message::decode(&body).map_err(wire)
}
async fn write<S: AsyncWrite + Unpin>(io: &mut S, msg: &Message, deadline: Duration) -> Result<()> {
    let bytes = msg.encode().map_err(wire)?;
    tokio::time::timeout(deadline, async {
        io.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
        io.write_all(&bytes).await?;
        io.flush().await?;
        Ok(())
    })
    .await
    .map_err(|_| err("write_deadline"))?
}
