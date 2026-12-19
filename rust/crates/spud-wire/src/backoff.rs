//! Reconnect backoff: exponential 1–60 s with full jitter (U01 capability 3).
//!
//! Pure and deterministic given a [`Jitter`] source, so the schedule is tested
//! without sleeping. Randomness comes from ring's system RNG via the rustls
//! provider (no extra RNG dependency, no custom cryptography).

use crate::error::WireError;
use crate::limits::{BACKOFF_MAX_MS, BACKOFF_MIN_MS};

/// Fill `buf` from the ring system RNG.
#[allow(deprecated)] // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
pub fn secure_fill(buf: &mut [u8]) -> Result<(), WireError> {
    rustls::crypto::ring::default_provider().secure_random.fill(buf).map_err(|_| WireError::Crypto("rng"))
}

/// Source of jitter.
pub trait Jitter: Send {
    /// A uniformly distributed u64.
    fn next_u64(&mut self) -> u64;
}

/// Jitter from the system RNG. If the RNG fails, the draw is `u64::MAX`, for which
/// [`Backoff`] waits the attempt's whole ceiling (fail slow, never hot-loop).
#[derive(Debug, Default, Clone, Copy)]
pub struct SecureJitter;

impl Jitter for SecureJitter {
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        match secure_fill(&mut b) {
            Ok(()) => u64::from_le_bytes(b),
            Err(_) => u64::MAX,
        }
    }
}

/// Deterministic jitter for tests (SplitMix64).
#[derive(Debug, Clone, Copy)]
pub struct SeededJitter(pub u64);

impl Jitter for SeededJitter {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Exponential backoff with full jitter between `min` and the current ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    min_ms: u64,
    max_ms: u64,
    attempt: u32,
}

impl Default for Backoff {
    fn default() -> Self {
        Backoff::new(BACKOFF_MIN_MS, BACKOFF_MAX_MS)
    }
}

impl Backoff {
    /// New schedule (`1 <= min <= max`).
    pub fn new(min_ms: u64, max_ms: u64) -> Self {
        let min_ms = min_ms.max(1);
        Backoff { min_ms, max_ms: max_ms.max(min_ms), attempt: 0 }
    }

    /// Current ceiling: `min(max, min * 2^attempt)`.
    pub fn ceiling_ms(&self) -> u64 {
        let factor = 1u64.checked_shl(self.attempt.min(40)).unwrap_or(u64::MAX);
        self.min_ms.saturating_mul(factor).min(self.max_ms)
    }

    /// Next delay, uniformly in `[min, ceiling]`; advances the attempt counter. A draw of
    /// `u64::MAX` (a failed RNG) gives the ceiling itself.
    pub fn next_delay_ms(&mut self, jitter: &mut dyn Jitter) -> u64 {
        let ceil = self.ceiling_ms();
        let span = ceil.saturating_sub(self.min_ms).saturating_add(1);
        let delay = match jitter.next_u64() {
            u64::MAX => ceil,
            draw => self.min_ms.saturating_add(draw % span),
        };
        self.attempt = self.attempt.saturating_add(1).min(63);
        delay
    }

    /// Reset after a connection made progress.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Attempts since the last reset.
    pub fn attempt(&self) -> u32 {
        self.attempt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    struct Fixed(u64);
    impl Jitter for Fixed {
        fn next_u64(&mut self) -> u64 {
            self.0
        }
    }

    #[test]
    fn virtual_clock_schedule_doubles_to_cap() {
        let mut b = Backoff::default();
        let ceilings: Vec<u64> = (0..10)
            .map(|_| {
                let c = b.ceiling_ms();
                assert_eq!(b.next_delay_ms(&mut Fixed(0)), 1_000);
                c
            })
            .collect();
        assert_eq!(ceilings, vec![1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000, 60_000]);
        assert_eq!(b.attempt(), 10);
        // The top of the jitter range is the ceiling.
        let mut c = Backoff::default();
        c.next_delay_ms(&mut Fixed(0));
        assert_eq!(c.next_delay_ms(&mut Fixed(1_000)), 2_000);
        b.reset();
        assert_eq!(b.ceiling_ms(), 1_000);
    }

    #[test]
    fn secure_jitter_produces_values() {
        let mut j = SecureJitter;
        let a = j.next_u64();
        let b = j.next_u64();
        assert_ne!(a, b);
    }

    proptest! {
        #[test]
        fn delays_always_within_bounds(seed in any::<u64>(), n in 1usize..200, min in 1u64..5_000, extra in 0u64..100_000) {
            let max = min + extra;
            let mut b = Backoff::new(min, max);
            let mut j = SeededJitter(seed);
            for _ in 0..n {
                let ceil = b.ceiling_ms();
                let d = b.next_delay_ms(&mut j);
                prop_assert!(d >= min && d <= ceil && ceil <= max);
            }
        }
    }
}
