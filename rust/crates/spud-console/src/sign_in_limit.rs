//! A budget on sign-in attempts, taken before the form is read and before the operator store is
//! opened, so a wrong ticket costs the console almost nothing.
//!
//! - **Per client**: one bucket for each route and peer address (`Via` and the peer's IP, when
//!   the listener gives one). Behind the private route every visitor arrives through the same
//!   tunnel, so there "client" means "the route": a flood through the proxy cannot use up the
//!   budget of the SSH tunnel, and the other way round.
//! - **Overall**: one more bucket, twice a client's, for everything together.
//! - **Bounded**: at most [`MAX_CLIENTS`] client buckets. A full bucket (idle a minute) is
//!   forgotten first; when none can be, new clients share one overflow bucket.
//! - **Counted**: every refused attempt is counted, and logged as a count at most once a minute
//!   (never the request, the ticket or the address).
//!
//! The clock is the console's own (`Api::clock`, seconds), so tests can move it. A clock that
//! steps back refills nothing.

use std::net::IpAddr;
use std::sync::Mutex;

use crate::phone::Via;

/// Most client buckets kept.
pub const MAX_CLIENTS: usize = 64;
/// The window a budget refills over, in seconds.
const WINDOW: f64 = 60.0;

/// Who is trying, as far as the console can tell without trusting a header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Client {
    /// How the request reached the console.
    pub via: Via,
    /// The peer address of the connection (never a forwarded header), if known.
    pub peer: Option<IpAddr>,
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    at: f64,
}

impl Bucket {
    fn full(size: f64, now: f64) -> Self {
        Bucket { tokens: size, at: now }
    }

    fn refill(&mut self, size: f64, now: f64) {
        if now > self.at {
            self.tokens = (self.tokens + (now - self.at) * size / WINDOW).min(size);
            self.at = now;
        }
    }

    fn is_full(&self, size: f64) -> bool {
        self.tokens >= size
    }
}

#[derive(Debug)]
struct Inner {
    overall: Bucket,
    overflow: Bucket,
    clients: Vec<(Client, Bucket)>,
    refused: u64,
    wrong: u64,
    logged_at: Option<f64>,
}

/// The sign-in budget of one console.
#[derive(Debug)]
pub struct SignInLimit {
    per_client: f64,
    inner: Mutex<Inner>,
}

/// What a look at the budget said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Go on: one attempt was taken from the budget.
    Go,
    /// Refused: too many attempts in the last minute.
    Refused,
}

impl SignInLimit {
    /// A budget of `per_minute` attempts a minute for each client (clamped to 1..=600) and twice
    /// that for all together.
    pub fn new(per_minute: u32, now: f64) -> Self {
        let per_client = f64::from(per_minute.clamp(1, 600));
        SignInLimit {
            per_client,
            inner: Mutex::new(Inner {
                overall: Bucket::full(per_client * 2.0, now),
                overflow: Bucket::full(per_client, now),
                clients: Vec::new(),
                refused: 0,
                wrong: 0,
                logged_at: None,
            }),
        }
    }

    /// Attempts a minute for one client.
    pub fn per_client(&self) -> f64 {
        self.per_client
    }

    /// Attempts a minute for all clients together.
    pub fn overall(&self) -> f64 {
        self.per_client * 2.0
    }

    /// Take one attempt for `client` at `now`, or refuse it. A lock that cannot be taken refuses.
    pub fn take(&self, client: Client, now: f64) -> Verdict {
        let Ok(mut inner) = self.inner.lock() else { return Verdict::Refused };
        let size = self.per_client;
        let overall_size = self.overall();
        inner.overall.refill(overall_size, now);
        inner.overflow.refill(size, now);
        for (_, b) in inner.clients.iter_mut() {
            b.refill(size, now);
        }
        let slot = match inner.clients.iter().position(|(c, _)| *c == client) {
            Some(i) => Some(i),
            None => {
                if inner.clients.len() >= MAX_CLIENTS
                    && let Some(i) = inner.clients.iter().position(|(_, b)| b.is_full(size))
                {
                    inner.clients.swap_remove(i);
                }
                if inner.clients.len() < MAX_CLIENTS {
                    inner.clients.push((client, Bucket::full(size, now)));
                    Some(inner.clients.len() - 1)
                } else {
                    None
                }
            }
        };
        let Inner { overall, overflow, clients, .. } = &mut *inner;
        let bucket = match slot.and_then(|i| clients.get_mut(i)) {
            Some((_, b)) => b,
            None => overflow,
        };
        if bucket.tokens >= 1.0 && overall.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            overall.tokens -= 1.0;
            return Verdict::Go;
        }
        inner.refused = inner.refused.saturating_add(1);
        if inner.logged_at.is_none_or(|t| now - t >= WINDOW || now < t) {
            inner.logged_at = Some(now);
            tracing::warn!(refused_total = inner.refused, wrong_total = inner.wrong, "sign_in_rate_limited");
        }
        Verdict::Refused
    }

    /// Count a ticket that was not accepted (wrong, used or old).
    pub fn note_wrong(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.wrong = inner.wrong.saturating_add(1);
        }
    }

    /// Attempts refused by the budget since the console started.
    pub fn refused(&self) -> u64 {
        self.inner.lock().map(|i| i.refused).unwrap_or(u64::MAX)
    }

    /// Tickets not accepted since the console started.
    pub fn wrong(&self) -> u64 {
        self.inner.lock().map(|i| i.wrong).unwrap_or(u64::MAX)
    }

    /// Client buckets held now (at most [`MAX_CLIENTS`]).
    pub fn clients(&self) -> usize {
        self.inner.lock().map(|i| i.clients.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(via: Via, last: u8) -> Client {
        Client { via, peer: Some(IpAddr::from([127, 0, 0, last])) }
    }

    #[test]
    fn a_client_gets_its_budget_then_waits_and_refills_with_time() {
        let limit = SignInLimit::new(10, 1000.0);
        let c = client(Via::Public, 1);
        for i in 0..10 {
            assert_eq!(limit.take(c, 1000.0), Verdict::Go, "{i}");
        }
        assert_eq!(limit.take(c, 1000.0), Verdict::Refused);
        assert_eq!(limit.take(c, 1003.0), Verdict::Refused, "three seconds refill half an attempt");
        assert_eq!(limit.take(c, 1006.0), Verdict::Go, "six seconds refill one");
        // A clock that steps back refills nothing.
        assert_eq!(limit.take(c, 900.0), Verdict::Refused);
        assert_eq!(limit.refused(), 3);
    }

    #[test]
    fn one_route_cannot_use_up_the_other_and_all_together_are_bounded() {
        let limit = SignInLimit::new(10, 0.0);
        let public = client(Via::Public, 1);
        let local = client(Via::Loopback, 1);
        for _ in 0..50 {
            limit.take(public, 0.0);
        }
        for i in 0..10 {
            assert_eq!(limit.take(local, 0.0), Verdict::Go, "{i}");
        }
        assert_eq!(limit.take(local, 0.0), Verdict::Refused);
        // Many peers together never get more than the overall budget in a minute.
        let limit = SignInLimit::new(10, 0.0);
        let went = (0..200u8).filter(|i| limit.take(client(Via::Loopback, *i), 0.0) == Verdict::Go).count();
        assert_eq!(went, 20);
        assert!(limit.clients() <= MAX_CLIENTS);
    }

    #[test]
    fn the_table_stays_bounded_and_forgets_idle_clients_first() {
        let limit = SignInLimit::new(10, 0.0);
        for i in 0..=255u8 {
            limit.take(client(Via::Loopback, i), f64::from(i) * 60.0);
        }
        assert!(limit.clients() <= MAX_CLIENTS);
    }
}
