//! The gateway's datagrams by UDP: one more way to fill the same path as a recorded file.
//!
//! The socket is bound only to the configured address and port (there is no default). A datagram
//! is accepted only from a configured source address, at most `rate_per_second` per source with a
//! burst of `burst` (a token bucket per configured source, so the table never grows), and only up
//! to 65,536 bytes. Everything else is counted by name and dropped. The source address recorded
//! with each message is the address the datagram came from, never anything inside it.
//!
//! **What the address is worth.** UDP gives only the source address, and any host on the same
//! segment can forge it. A forger with the gateway's address can inject gateway events (they are
//! marked unverified) and drain the gateway's own bucket, so real datagrams are dropped as
//! `rate_limited`. That cannot be prevented here; it is bounded (a datagram costs time in
//! proportion to its length, the bucket bounds what is parsed) and shown: `limit_state` is
//! `limiting` while datagrams of an allowed source were dropped by the limit in the last minute,
//! with the last minute's counts beside the totals. Only a separate segment (or a dedicated link)
//! for the gateway's messages, or an authenticated transport, removes the forging.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

/// Receive buffer: one byte more than the largest accepted datagram, to see an oversized one.
pub const BUFFER_BYTES: usize = crate::unifi::MAX_RAW_BYTES + 1;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct UdpCounts {
    pub datagrams: u64,
    pub accepted: u64,
    pub source_not_allowed: u64,
    pub rate_limited: u64,
    pub datagram_too_large: u64,
    pub empty_datagram: u64,
    pub receive_errors: u64,
}

/// The last minute's drops, per second (a ring of 60 seconds; bounded, never grows).
#[derive(Clone, Debug)]
struct LastMinute {
    last_sec: u64,
    rate_limited: [u64; 60],
    source_not_allowed: [u64; 60],
}

impl Default for LastMinute {
    fn default() -> Self {
        LastMinute { last_sec: 0, rate_limited: [0; 60], source_not_allowed: [0; 60] }
    }
}

impl LastMinute {
    fn advance(&mut self, sec: u64) {
        if sec <= self.last_sec {
            return;
        }
        let clear = (sec - self.last_sec).min(60);
        for k in 1..=clear {
            let slot = usize::try_from((self.last_sec + k) % 60).unwrap_or(0);
            if let (Some(a), Some(b)) = (self.rate_limited.get_mut(slot), self.source_not_allowed.get_mut(slot)) {
                *a = 0;
                *b = 0;
            }
        }
        self.last_sec = sec;
    }

    fn sum(ring: &[u64; 60], last_sec: u64, now_sec: u64) -> u64 {
        if now_sec.saturating_sub(last_sec) >= 60 {
            return 0;
        }
        let from = now_sec.saturating_sub(59).max(last_sec.saturating_sub(59));
        (from..=last_sec).map(|t| ring.get(usize::try_from(t % 60).unwrap_or(0)).copied().unwrap_or(0)).sum()
    }
}

/// The last minute of the limit, for health.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Recent {
    /// `limiting` while a datagram of an allowed source was dropped by the rate limit in the last
    /// minute, else `ok`.
    pub limit_state: &'static str,
    pub rate_limited_last_minute: u64,
    pub source_not_allowed_last_minute: u64,
}

struct Bucket {
    tokens: f64,
    last_ms: u64,
}

pub struct Limits {
    pub rate_per_second: u32,
    pub burst: u32,
}

/// The rate limit and allowlist, kept apart from the socket so they can be tested alone.
pub struct Admission {
    buckets: BTreeMap<IpAddr, Bucket>,
    rate: f64,
    burst: f64,
    pub counts: UdpCounts,
    minute: LastMinute,
    /// Seconds since 1970 when [`Admission::admit_at`] last accepted a datagram (the moment
    /// `accepted` last went up), whatever became of it after: written, retained only or a repeat.
    /// `None` until the first one since the process started; it is not saved.
    pub last_accepted_at: Option<u64>,
}

/// What [`Admission::admit`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
}

impl Admission {
    pub fn new(allowed: &[IpAddr], limits: &Limits) -> Self {
        let burst = f64::from(limits.burst.max(1));
        let buckets = allowed.iter().map(|ip| (*ip, Bucket { tokens: burst, last_ms: 0 })).collect();
        Admission {
            buckets,
            rate: f64::from(limits.rate_per_second),
            burst,
            counts: UdpCounts::default(),
            minute: LastMinute::default(),
            last_accepted_at: None,
        }
    }

    pub(crate) fn allowed(&self, peer: IpAddr) -> bool {
        self.buckets.contains_key(&peer)
    }

    /// The last minute of drops at `now_ms` (the same clock as [`Admission::admit`]).
    pub fn recent(&self, now_ms: u64) -> Recent {
        let now = now_ms / 1000;
        let m = &self.minute;
        let limited = LastMinute::sum(&m.rate_limited, m.last_sec, now);
        Recent {
            limit_state: if limited > 0 { "limiting" } else { "ok" },
            rate_limited_last_minute: limited,
            source_not_allowed_last_minute: LastMinute::sum(&m.source_not_allowed, m.last_sec, now),
        }
    }

    /// [`Admission::admit`], and on `Accept` remember `unix_secs` (the wall clock) as the time of
    /// the last accepted datagram. A datagram dropped for its source, the rate limit, being empty
    /// or being too large leaves the time as it was: the time follows the `accepted` counter.
    pub fn admit_at(&mut self, peer: IpAddr, len: usize, now_ms: u64, unix_secs: u64) -> Verdict {
        let verdict = self.admit(peer, len, now_ms);
        if verdict == Verdict::Accept {
            self.last_accepted_at = Some(unix_secs);
        }
        verdict
    }

    /// Decide on one datagram of `len` bytes (the receive length, which may be `BUFFER_BYTES`).
    pub fn admit(&mut self, peer: IpAddr, len: usize, now_ms: u64) -> Verdict {
        self.counts.datagrams += 1;
        let peer = canonical_ip(peer);
        self.minute.advance(now_ms / 1000);
        // A regressed sample still belongs to the newest open second of the ring.
        let slot = usize::try_from(self.minute.last_sec % 60).unwrap_or(0);
        let Some(bucket) = self.buckets.get_mut(&peer) else {
            self.counts.source_not_allowed += 1;
            if let Some(n) = self.minute.source_not_allowed.get_mut(slot) {
                *n += 1;
            }
            return Verdict::Drop;
        };
        let elapsed = now_ms.saturating_sub(bucket.last_ms) as f64 / 1000.0;
        bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst);
        // Only credit elapsed time once, including when the clock catches up.
        bucket.last_ms = bucket.last_ms.max(now_ms);
        if bucket.tokens < 1.0 {
            self.counts.rate_limited += 1;
            if let Some(n) = self.minute.rate_limited.get_mut(slot) {
                *n += 1;
            }
            return Verdict::Drop;
        }
        bucket.tokens -= 1.0;
        if len == 0 {
            self.counts.empty_datagram += 1;
            return Verdict::Drop;
        }
        if len > crate::unifi::MAX_RAW_BYTES {
            self.counts.datagram_too_large += 1;
            return Verdict::Drop;
        }
        self.counts.accepted += 1;
        Verdict::Accept
    }
}

/// An IPv4 address received on an IPv6 socket is the IPv4 address.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

pub struct Receiver {
    socket: UdpSocket,
    buf: Vec<u8>,
}

impl Receiver {
    /// Bind the configured address. The read timeout bounds how long one receive waits.
    pub fn bind(addr: SocketAddr, wait: Duration) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        socket.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        Ok(Receiver { socket, buf: vec![0u8; BUFFER_BYTES] })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Receive one datagram: `None` when nothing arrived within the wait.
    pub fn recv(&mut self) -> std::io::Result<Option<(IpAddr, &[u8])>> {
        match self.socket.recv_from(&mut self.buf) {
            Ok((len, peer)) => Ok(Some((peer.ip(), self.buf.get(..len).unwrap_or(&[])))),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Wait at most this long for the first datagram of the next receive.
    pub fn set_wait(&self, wait: Duration) -> std::io::Result<()> {
        self.socket.set_read_timeout(Some(wait.max(Duration::from_millis(1))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovered_clock_does_not_refill_twice_or_age_drops_early() {
        let peer = IpAddr::from([192, 0, 2, 10]);
        let other = IpAddr::from([192, 0, 2, 11]);
        let mut adm = Admission::new(&[peer], &Limits { rate_per_second: 1, burst: 1 });
        assert_eq!(adm.admit(peer, 1, 100_000), Verdict::Accept);
        assert_eq!(adm.admit(peer, 1, 99_000), Verdict::Drop);
        assert_eq!(adm.admit(other, 1, 99_000), Verdict::Drop);
        assert_eq!(adm.admit(peer, 1, 100_000), Verdict::Drop);
        assert_eq!(adm.admit(peer, 1, 101_000), Verdict::Accept);
        let recent = adm.recent(159_000);
        assert_eq!(recent.rate_limited_last_minute, 2);
        assert_eq!(recent.source_not_allowed_last_minute, 1);
        assert_eq!(adm.recent(160_000).limit_state, "ok");
        assert_eq!(adm.recent(160_000).source_not_allowed_last_minute, 0);
    }

    #[test]
    fn allowlist_rate_and_size() {
        let a: IpAddr = "192.0.2.10".parse().unwrap();
        let mut adm = Admission::new(&[a], &Limits { rate_per_second: 2, burst: 3 });
        assert_eq!(adm.admit("192.0.2.11".parse().unwrap(), 10, 0), Verdict::Drop);
        for _ in 0..3 {
            assert_eq!(adm.admit(a, 10, 0), Verdict::Accept);
        }
        assert_eq!(adm.admit(a, 10, 0), Verdict::Drop);
        assert_eq!(adm.admit(a, 10, 500), Verdict::Accept);
        assert_eq!(adm.admit("::ffff:192.0.2.10".parse().unwrap(), BUFFER_BYTES, 1000), Verdict::Drop);
        let c = adm.counts;
        assert_eq!((c.datagrams, c.accepted, c.source_not_allowed, c.rate_limited, c.datagram_too_large), (7, 4, 1, 1, 1));
    }

    /// Job F (D8): the time of the last accepted datagram moves with `accepted` only: not for a
    /// source not allowed, a datagram over the rate limit, an empty one or one too large.
    #[test]
    fn last_accepted_time_follows_accepted_only() {
        let a: IpAddr = "192.0.2.10".parse().unwrap();
        let mut adm = Admission::new(&[a], &Limits { rate_per_second: 1, burst: 3 });
        assert_eq!(adm.last_accepted_at, None);
        assert_eq!(adm.admit_at("192.0.2.11".parse().unwrap(), 10, 0, 100), Verdict::Drop);
        assert_eq!(adm.admit_at(a, 0, 0, 101), Verdict::Drop);
        assert_eq!(adm.admit_at(a, BUFFER_BYTES, 0, 102), Verdict::Drop);
        assert_eq!(adm.last_accepted_at, None);
        assert_eq!(adm.admit_at(a, crate::unifi::MAX_RAW_BYTES, 0, 103), Verdict::Accept);
        assert_eq!(adm.last_accepted_at, Some(103));
        // The bucket is empty now (burst 3, three taken): rate limited, the time stays.
        assert_eq!(adm.admit_at(a, 10, 0, 104), Verdict::Drop);
        assert_eq!(adm.counts.rate_limited, 1);
        // Later drops of every kind leave it too.
        assert_eq!(adm.admit_at("192.0.2.11".parse().unwrap(), 10, 5000, 105), Verdict::Drop);
        assert_eq!(adm.admit_at(a, 0, 5000, 106), Verdict::Drop);
        assert_eq!(adm.admit_at(a, BUFFER_BYTES, 5000, 107), Verdict::Drop);
        assert_eq!(adm.last_accepted_at, Some(103));
        assert_eq!(adm.admit_at("::ffff:192.0.2.10".parse().unwrap(), 10, 5000, 108), Verdict::Accept);
        assert_eq!(adm.last_accepted_at, Some(108));
        let c = adm.counts;
        assert_eq!((c.accepted, c.source_not_allowed, c.empty_datagram, c.datagram_too_large), (2, 2, 2, 2));
    }

    /// Review F5: a flood that drains the gateway's bucket is visible while it lasts, apart from
    /// datagrams of addresses not allowed, and the state clears a minute after it stops.
    #[test]
    fn a_flood_shows_while_it_lasts() {
        let a: IpAddr = "192.0.2.10".parse().unwrap();
        let mut adm = Admission::new(&[a], &Limits { rate_per_second: 50, burst: 200 });
        assert_eq!(adm.recent(0), Recent { limit_state: "ok", rate_limited_last_minute: 0, source_not_allowed_last_minute: 0 });
        let start = 1_000_000u64;
        for i in 0..5000u64 {
            adm.admit(a, 10, start + i);
            adm.admit("192.0.2.99".parse().unwrap(), 10, start + i);
        }
        let r = adm.recent(start + 5000);
        assert_eq!(r.limit_state, "limiting");
        assert_eq!(r.rate_limited_last_minute, adm.counts.rate_limited);
        assert_eq!(r.source_not_allowed_last_minute, 5000);
        assert!(adm.counts.rate_limited > 4000);
        // Quiet for a minute: the state clears; the totals stay.
        assert_eq!(adm.recent(start + 5000 + 61_000).limit_state, "ok");
        assert_eq!(adm.recent(start + 5000 + 61_000).rate_limited_last_minute, 0);
        assert!(adm.counts.rate_limited > 4000);
    }
}
