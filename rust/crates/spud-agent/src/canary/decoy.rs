//! Connect-only decoy ports. A connection is accepted, its two addresses are noted, and it is
//! closed at once. Nothing is ever read from it or written to it: no banner, no protocol, no
//! shell, and it is never held open.
//!
//! Where one may listen is fixed in code ([`bind_address`]): an explicit loopback, RFC 1918,
//! RFC 6598 (shared address space, Tailscale) or IPv6 unique local address. A wildcard, a
//! public address or an IPv4-mapped IPv6 address is refused, and so is a port under
//! [`MIN_PORT`], in the configuration and again when it is bound. A connection from an address that is not internal means the port is
//! reachable from outside: it is reported and that port closes until the next start.
//!
//! One thread serves every port (none without a configured one); it sleeps in `poll`. Accepts
//! are limited by a token bucket; what waits past it is the kernel's own short queue. At most
//! [`MAX_QUEUE`] connections wait for the supervisor's turn, the rest are counted.

use super::DecoyConfig;
use crate::error::{AgentError, reject};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Lowest decoy port. Those below are privileged: the sensor has no capability to bind one, and
/// they belong to real services.
pub const MIN_PORT: u16 = 1024;
/// Connections waiting for the supervisor.
pub const MAX_QUEUE: usize = 256;
/// Accepts a second, over all ports, and the most at once.
pub const ACCEPTS_PER_SECOND: u32 = 64;
/// Accepts from one port before the others are looked at.
const ACCEPTS_PER_WAKE: usize = 16;
/// How long the thread rests when the bucket is empty or an accept fails.
const REST: Duration = Duration::from_millis(100);
/// How often a port that could not be bound is tried again.
const RETRY_MS: u16 = 60_000;
/// The thread's name (at most 15 bytes) and stack.
pub const THREAD: &str = "spud-canary";
const STACK_BYTES: usize = 128 * 1024;

/// Loopback, RFC 1918, RFC 6598 or IPv6 unique local. Nothing else: not unspecified, not
/// link-local, not IPv4-mapped IPv6.
pub fn internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [first, second, ..] = a.octets();
            a.is_loopback() || a.is_private() || (first == 100 && second & 0xc0 == 64)
        }
        IpAddr::V6(a) => {
            let [first, ..] = a.octets();
            a.is_loopback() || first & 0xfe == 0xfc
        }
    }
}

/// A peer that can only be on an internal network: [`internal`], or link-local.
fn internal_peer(ip: IpAddr) -> bool {
    let link_local = match ip {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.is_unicast_link_local(),
    };
    internal(ip) || link_local
}

/// The address a decoy may listen on: `address:port`, an [`internal`] address and a port
/// of [`MIN_PORT`] or above.
pub fn bind_address(text: &str) -> Result<SocketAddr, AgentError> {
    let addr: SocketAddr = text.parse().map_err(|_| reject("canary_decoy_bind"))?;
    let plain = match addr {
        SocketAddr::V4(_) => true,
        SocketAddr::V6(a) => a.scope_id() == 0 && a.flowinfo() == 0,
    };
    if addr.port() < MIN_PORT || !plain || !internal(addr.ip()) {
        return Err(reject("canary_decoy_bind"));
    }
    Ok(addr)
}

/// One accepted (and already closed) connection.
#[derive(Debug, Clone, Copy)]
pub struct Conn {
    /// Which configured port.
    pub index: usize,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    /// Wall time it was accepted.
    pub at_ms: i64,
}

#[derive(Default)]
struct Inner {
    conns: Vec<Conn>,
    /// Connections past [`MAX_QUEUE`].
    lost: u64,
    /// Per configured port: why it is not listening, if it is not.
    faults: Vec<Option<&'static str>>,
    listening: Vec<Option<SocketAddr>>,
}
#[derive(Default)]
struct Shared {
    stop: AtomicBool,
    inner: Mutex<Inner>,
}
impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Note a connection for the supervisor; past [`MAX_QUEUE`], only count it.
    fn note(&self, c: Conn) {
        let mut inner = self.lock();
        if inner.conns.len() < MAX_QUEUE {
            inner.conns.push(c);
        } else {
            inner.lost = inner.lost.saturating_add(1);
        }
    }
}

/// A configured port.
struct Port {
    bind: SocketAddr,
    listener: Option<TcpListener>,
    /// Reached from outside: not opened again.
    shut: bool,
}
impl Port {
    fn open(&mut self, index: usize, shared: &Shared) {
        if self.listener.is_some() || self.shut {
            return;
        }
        let made = (|| {
            // Checked again here: nothing binds an address that did not pass.
            bind_address(&self.bind.to_string()).map_err(|_| "canary_decoy_bind")?;
            let l = TcpListener::bind(self.bind).map_err(|_| "canary_decoy_unbound")?;
            l.set_nonblocking(true).map_err(|_| "canary_decoy_unbound")?;
            match l.local_addr() {
                Ok(a) if a == self.bind => Ok(l),
                _ => Err("canary_decoy_unbound"),
            }
        })();
        let fault = made.as_ref().err().copied();
        self.listener = made.ok();
        self.tell(index, shared, fault);
    }
    fn tell(&self, index: usize, shared: &Shared, fault: Option<&'static str>) {
        let mut inner = shared.lock();
        if let Some(f) = inner.faults.get_mut(index) {
            *f = fault;
        }
        if let Some(l) = inner.listening.get_mut(index) {
            *l = self.listener.is_some().then_some(self.bind);
        }
    }
}

/// Accepts allowed now (a token bucket).
pub struct Bucket {
    tokens: u32,
    filled: Instant,
}
impl Bucket {
    pub fn new(now: Instant) -> Self {
        Self { tokens: ACCEPTS_PER_SECOND, filled: now }
    }
    pub fn take(&mut self, now: Instant) -> bool {
        let per_token = Duration::from_secs(1) / ACCEPTS_PER_SECOND;
        let earned = now.saturating_duration_since(self.filled).as_nanos() / per_token.as_nanos();
        if earned > 0 {
            self.tokens = u32::try_from(earned).unwrap_or(u32::MAX).saturating_add(self.tokens).min(ACCEPTS_PER_SECOND);
            self.filled = now;
        }
        let ok = self.tokens > 0;
        self.tokens = self.tokens.saturating_sub(1);
        ok
    }
}

/// The running decoy ports.
pub struct Decoys {
    shared: Arc<Shared>,
    /// Stops the thread. Neither is there when the thread could not be started.
    wake: Option<UnixStream>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Decoys {
    /// Open the ports and start the one thread that serves them. `None` without any port.
    /// A port that cannot be opened is a fault ([`Self::faults`]), tried again each minute.
    pub fn start(cfg: &[DecoyConfig]) -> Option<Self> {
        if cfg.is_empty() {
            return None;
        }
        let shared = Arc::new(Shared::default());
        {
            let mut inner = shared.lock();
            inner.faults = vec![Some("canary_decoy_bind"); cfg.len()];
            inner.listening = vec![None; cfg.len()];
        }
        let mut ports = Vec::new();
        for (i, d) in cfg.iter().enumerate() {
            // The configuration was validated; an address that does not pass stays a fault.
            let Ok(bind) = bind_address(&d.bind) else { continue };
            let mut p = Port { bind, listener: None, shut: false };
            p.open(i, &shared);
            ports.push((i, p));
        }
        let started = UnixStream::pair().and_then(|(wake, woken)| {
            let theirs = Arc::clone(&shared);
            let thread = std::thread::Builder::new()
                .name(THREAD.to_owned())
                .stack_size(STACK_BYTES)
                .spawn(move || serve(ports, &theirs, woken))?;
            Ok((wake, thread))
        });
        let (wake, thread) = match started {
            Ok((wake, thread)) => (Some(wake), Some(thread)),
            Err(_) => {
                // The ports closed with the closure that never ran.
                let mut inner = shared.lock();
                inner.faults = vec![Some("canary_decoy_thread"); cfg.len()];
                inner.listening = vec![None; cfg.len()];
                (None, None)
            }
        };
        Some(Self { shared, wake, thread })
    }
    /// What was accepted since the last call, and how many more were not kept.
    pub fn take(&self) -> (Vec<Conn>, u64) {
        let mut inner = self.shared.lock();
        (std::mem::take(&mut inner.conns), std::mem::take(&mut inner.lost))
    }
    /// The configured ports (by index) that are not listening, and why.
    pub fn faults(&self) -> Vec<(usize, &'static str)> {
        let inner = self.shared.lock();
        inner.faults.iter().enumerate().filter_map(|(i, f)| f.map(|f| (i, f))).collect()
    }
    /// The addresses listened on now.
    pub fn listening(&self) -> Vec<SocketAddr> {
        self.shared.lock().listening.iter().flatten().copied().collect()
    }
}
impl Drop for Decoys {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(w) = &mut self.wake {
            let _ = w.write_all(b"x");
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn serve(mut ports: Vec<(usize, Port)>, shared: &Shared, mut woken: UnixStream) {
    let mut bucket = Bucket::new(Instant::now());
    while !shared.stop.load(Ordering::Acquire) {
        let waiting = ports.iter().any(|(_, p)| p.listener.is_none() && !p.shut);
        let timeout = if waiting { PollTimeout::from(RETRY_MS) } else { PollTimeout::NONE };
        let ready: Vec<usize> = {
            let mut fds = vec![PollFd::new(woken.as_fd(), PollFlags::POLLIN)];
            let mut slots = Vec::new();
            for (slot, (_, p)) in ports.iter().enumerate() {
                if let Some(l) = &p.listener {
                    fds.push(PollFd::new(l.as_fd(), PollFlags::POLLIN));
                    slots.push(slot);
                }
            }
            match poll(&mut fds, timeout) {
                Ok(_) => {}
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => {
                    std::thread::sleep(REST);
                    continue;
                }
            }
            let hit = |f: &PollFd<'_>| f.revents().is_some_and(|r| !r.is_empty());
            if fds.first().is_some_and(hit) {
                // The stop: checked at the top. Our own end, never a network byte.
                let _ = woken.read(&mut [0u8; 8]);
                continue;
            }
            fds.iter().skip(1).zip(slots).filter(|(f, _)| hit(f)).map(|(_, s)| s).collect()
        };
        if ready.is_empty() {
            for (i, p) in &mut ports {
                p.open(*i, shared);
            }
            continue;
        }
        let mut rest = false;
        for slot in ready {
            if let Some((i, p)) = ports.get_mut(slot) {
                rest |= accept(*i, p, shared, &mut bucket);
            }
        }
        if rest {
            std::thread::sleep(REST);
        }
    }
}

/// Accept and close what waits at one port. True when the thread should rest first.
fn accept(index: usize, port: &mut Port, shared: &Shared, bucket: &mut Bucket) -> bool {
    for _ in 0..ACCEPTS_PER_WAKE {
        let Some(l) = &port.listener else { return false };
        if !bucket.take(Instant::now()) {
            return true;
        }
        let (stream, peer) = match l.accept() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        };
        // Closed before anything else is done with it.
        drop(stream);
        let outside = !internal_peer(peer.ip());
        shared.note(Conn { index, peer, local: port.bind, at_ms: wall_ms() });
        if outside {
            port.listener = None;
            port.shut = true;
            port.tell(index, shared, Some("canary_decoy_public_peer"));
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(port: u16) -> Conn {
        Conn {
            index: 0,
            peer: SocketAddr::from(([127, 0, 0, 1], port)),
            local: SocketAddr::from(([127, 0, 0, 1], 1)),
            at_ms: 0,
        }
    }

    #[test]
    fn the_queue_is_bounded_and_the_rest_counted() {
        let shared = Shared::default();
        for port in 0..1000 {
            shared.note(conn(port));
        }
        let inner = shared.lock();
        assert_eq!((inner.conns.len(), inner.lost), (MAX_QUEUE, 1000 - MAX_QUEUE as u64));
    }

    #[test]
    fn the_bucket_bounds_accepts() {
        let t = Instant::now();
        let mut b = Bucket::new(t);
        assert_eq!((0..1000).filter(|_| b.take(t)).count(), ACCEPTS_PER_SECOND as usize);
        assert!(!b.take(t + Duration::from_millis(1)));
        let half = t + Duration::from_millis(500);
        assert_eq!((0..1000).filter(|_| b.take(half)).count(), ACCEPTS_PER_SECOND as usize / 2);
        // Never more than one second's worth saved up.
        let late = t + Duration::from_secs(3600);
        assert_eq!((0..1000).filter(|_| b.take(late)).count(), ACCEPTS_PER_SECOND as usize);
    }

    #[test]
    fn only_an_internal_address_is_an_internal_peer() {
        for ok in ["127.0.0.1", "10.0.0.0", "192.168.0.0", "172.16.0.0", "100.64.0.9", "169.254.1.1", "::1", "fd00::1", "fe80::1"] {
            assert!(internal_peer(ok.parse().unwrap()), "{ok}");
        }
        for no in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:db8::1", "::ffff:10.0.0.0"] {
            assert!(!internal_peer(no.parse().unwrap()), "{no}");
        }
    }

    /// The guard holds at the socket too: an address that never passed validation is not bound.
    #[test]
    fn a_refused_address_is_never_bound() {
        for bind in ["0.0.0.0:40999", "[::]:40999", "8.8.8.8:40999", "127.0.0.1:0", "127.0.0.1:1023"] {
            let d = Decoys::start(&[DecoyConfig { id: "d".into(), label: "d".into(), bind: bind.into() }]).unwrap();
            assert!(d.listening().is_empty(), "{bind}");
            assert_eq!(d.faults(), [(0, "canary_decoy_bind")], "{bind}");
        }
        for bind in ["0.0.0.0:40999", "127.0.0.1:1023"] {
            let shared = Shared::default();
            shared.lock().faults = vec![None];
            let mut p = Port { bind: bind.parse().unwrap(), listener: None, shut: false };
            p.open(0, &shared);
            assert!(p.listener.is_none(), "{bind}");
            // Refused by the guard; an account that may not bind a port fails with another fault.
            assert_eq!(shared.lock().faults, [Some("canary_decoy_bind")], "{bind}");
        }
    }
}
