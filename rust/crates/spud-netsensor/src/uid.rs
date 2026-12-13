//! Opaque connection correlation labels.
//!
//! A UID is `C` plus 17 base-62 digits of an independent 96-bit random value. It encodes no
//! address, MAC or time, is not a hash of the five-tuple, and is not reproducible across
//! runs. A restart never reuses an old UID because nothing is seeded or persisted.

use crate::error::SensorError;
use std::fs::File;
use std::io::Read;

const ALPHABET: &[u8; 62] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// Digits needed for 96 bits in base 62 (62^17 > 2^96).
const DIGITS: usize = 17;

/// Source of fresh UIDs. The sensor core takes one by trait so tests are deterministic.
pub trait UidSource {
    /// Mint a new UID string (`C` + base-62 digits; ASCII alphanumeric, at most 40 characters).
    fn next_uid(&mut self) -> Result<String, SensorError>;
}

/// Render 96 bits (big-endian conventional base 62, fixed width) with the `C` prefix.
pub fn render_uid(bits: u128) -> String {
    let mut value = bits & ((1u128 << 96) - 1);
    let mut digits = [b'0'; DIGITS];
    for slot in digits.iter_mut().rev() {
        let index = (value % 62) as usize;
        *slot = ALPHABET.get(index).copied().unwrap_or(b'0');
        value /= 62;
    }
    let mut out = String::with_capacity(DIGITS + 1);
    out.push('C');
    out.extend(digits.iter().map(|b| char::from(*b)));
    out
}

/// OS-random UID source reading `/dev/urandom` through a small pool. Failure is an error,
/// never a panic or a weak fallback.
#[derive(Debug)]
pub struct OsUidSource {
    file: File,
    pool: [u8; 192],
    used: usize,
}

impl OsUidSource {
    /// Open the OS random device.
    pub fn new() -> Result<Self, SensorError> {
        let file = File::open("/dev/urandom").map_err(|_| SensorError::EntropyUnavailable)?;
        // `used == pool.len()` forces a refill on first use.
        Ok(OsUidSource { file, pool: [0; 192], used: 192 })
    }

    fn take12(&mut self) -> Result<[u8; 12], SensorError> {
        if self.used.saturating_add(12) > self.pool.len() {
            self.file.read_exact(&mut self.pool).map_err(|_| SensorError::EntropyUnavailable)?;
            self.used = 0;
        }
        let end = self.used + 12;
        let chunk: [u8; 12] = self
            .pool
            .get(self.used..end)
            .and_then(|s| s.try_into().ok())
            .ok_or(SensorError::EntropyUnavailable)?;
        // Overwrite what was handed out so a leaked pool does not predict used UIDs.
        if let Some(spent) = self.pool.get_mut(self.used..end) {
            spent.fill(0);
        }
        self.used = end;
        Ok(chunk)
    }
}

impl UidSource for OsUidSource {
    fn next_uid(&mut self) -> Result<String, SensorError> {
        let bytes = self.take12()?;
        let mut bits = 0u128;
        for byte in bytes {
            bits = (bits << 8) | u128::from(byte);
        }
        Ok(render_uid(bits))
    }
}

/// Deterministic counter UIDs for tests and range replays. **Not for production**: the
/// values are predictable by design.
#[derive(Debug, Default)]
pub struct SequentialUidSource {
    next: u128,
}

impl SequentialUidSource {
    /// Start at 1.
    pub fn new() -> Self {
        SequentialUidSource { next: 1 }
    }
}

impl UidSource for SequentialUidSource {
    fn next_uid(&mut self) -> Result<String, SensorError> {
        let uid = render_uid(self.next);
        self.next = self.next.wrapping_add(1);
        Ok(uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn rendering_is_fixed_width_alphanumeric() {
        for bits in [0u128, 1, 61, 62, u128::MAX, 1 << 95] {
            let uid = render_uid(bits);
            assert_eq!(uid.len(), 1 + DIGITS);
            assert!(uid.starts_with('C'));
            assert!(uid.bytes().all(|b| b.is_ascii_alphanumeric()));
        }
        assert_eq!(render_uid(0), "C00000000000000000");
        assert_eq!(render_uid(61), "C0000000000000000Z");
        assert_eq!(render_uid(62), "C00000000000000010");
    }

    #[test]
    fn os_source_yields_distinct_uids_across_pool_refills() {
        let mut source = OsUidSource::new().unwrap();
        let mut seen = HashSet::new();
        for _ in 0..200 {
            assert!(seen.insert(source.next_uid().unwrap()));
        }
    }

    #[test]
    fn sequential_source_is_deterministic() {
        let mut a = SequentialUidSource::new();
        let mut b = SequentialUidSource::new();
        assert_eq!(a.next_uid().unwrap(), b.next_uid().unwrap());
        assert_ne!(a.next_uid().unwrap(), "C00000000000000001");
    }
}
