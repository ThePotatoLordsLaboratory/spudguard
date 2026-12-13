//! Small checked helpers shared by the parsers: bounds-checked big-endian readers,
//! saturating counters and the global parser-buffer budget. No indexing, no panics.

/// Read a big-endian `u16` at `off`, or `None` when out of range.
pub(crate) fn be16(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let raw: [u8; 2] = bytes.get(off..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(raw))
}

/// Read a big-endian 24-bit value at `off`.
pub(crate) fn be24(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(3)?;
    let raw = bytes.get(off..end)?;
    let mut value = 0u32;
    for byte in raw {
        value = (value << 8) | u32::from(*byte);
    }
    Some(value)
}

/// Read a big-endian `u32` at `off`.
pub(crate) fn be32(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let raw: [u8; 4] = bytes.get(off..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(raw))
}

/// Read one byte at `off`.
pub(crate) fn byte_at(bytes: &[u8], off: usize) -> Option<u8> {
    bytes.get(off).copied()
}

/// Sub-slice `[off, off + len)` or `None`.
pub(crate) fn window(bytes: &[u8], off: usize, len: usize) -> Option<&[u8]> {
    bytes.get(off..off.checked_add(len)?)
}

/// Saturating `+= 1`.
pub(crate) fn inc(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

/// True when `n` is a "logarithmic milestone" count: 1, 10, 100, 1000, ...
pub(crate) fn is_milestone(n: u32) -> bool {
    if n == 0 {
        return false;
    }
    let mut value = n;
    while value.is_multiple_of(10) {
        value /= 10;
    }
    value == 1
}

/// Global budget for transient parser buffers, shared by every flow.
///
/// Reservation happens before a buffer grows; a refused reservation makes the
/// caller fail that parser closed and count it. Nothing here allocates.
#[derive(Debug)]
pub struct Budget {
    used: usize,
    cap: usize,
}

impl Budget {
    /// A budget of `cap` bytes.
    pub fn new(cap: usize) -> Self {
        Budget { used: 0, cap }
    }

    /// Reserve `n` bytes; false (and no change) when it would exceed the cap.
    pub fn try_reserve(&mut self, n: usize) -> bool {
        match self.used.checked_add(n) {
            Some(total) if total <= self.cap => {
                self.used = total;
                true
            }
            _ => false,
        }
    }

    /// Return `n` reserved bytes.
    pub fn release(&mut self, n: usize) {
        self.used = self.used.saturating_sub(n);
    }

    /// Bytes currently reserved.
    pub fn used(&self) -> usize {
        self.used
    }
}

/// A pair of values indexed by direction (0 = originator, 1 = responder) without indexing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Pair<T> {
    pub orig: T,
    pub resp: T,
}

impl<T> Pair<T> {
    pub(crate) fn get(&self, dir: usize) -> &T {
        if dir == 0 { &self.orig } else { &self.resp }
    }

    pub(crate) fn get_mut(&mut self, dir: usize) -> &mut T {
        if dir == 0 { &mut self.orig } else { &mut self.resp }
    }

    /// `(this direction, the other direction)`.
    pub(crate) fn both_mut(&mut self, dir: usize) -> (&mut T, &mut T) {
        if dir == 0 { (&mut self.orig, &mut self.resp) } else { (&mut self.resp, &mut self.orig) }
    }

    pub(crate) fn swap(&mut self) {
        std::mem::swap(&mut self.orig, &mut self.resp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_are_bounds_checked() {
        let data = [1u8, 2, 3, 4];
        assert_eq!(be16(&data, 0), Some(0x0102));
        assert_eq!(be16(&data, 3), None);
        assert_eq!(be16(&data, usize::MAX), None);
        assert_eq!(be24(&data, 1), Some(0x020304));
        assert_eq!(be24(&data, 2), None);
        assert_eq!(be32(&data, 0), Some(0x01020304));
        assert_eq!(be32(&data, 1), None);
        assert_eq!(window(&data, 1, 2), Some(&data[1..3]));
        assert_eq!(window(&data, 1, usize::MAX), None);
    }

    #[test]
    fn pair_directions() {
        let mut pair = Pair { orig: 1, resp: 2 };
        assert_eq!((*pair.get(0), *pair.get(1), *pair.get(7)), (1, 2, 2));
        {
            let (me, other) = pair.both_mut(1);
            std::mem::swap(me, other);
        }
        assert_eq!(pair, Pair { orig: 2, resp: 1 });
        pair.swap();
        *pair.get_mut(0) += 10;
        assert_eq!(pair.orig, 11);
    }

    #[test]
    fn milestones_are_powers_of_ten() {
        let hits: Vec<u32> = (0..=1000).filter(|n| is_milestone(*n)).collect();
        assert_eq!(hits, vec![1, 10, 100, 1000]);
    }

    #[test]
    fn budget_refuses_over_cap_and_releases() {
        let mut budget = Budget::new(10);
        assert!(budget.try_reserve(6));
        assert!(!budget.try_reserve(5));
        assert!(!budget.try_reserve(usize::MAX));
        budget.release(6);
        assert_eq!(budget.used(), 0);
        assert!(budget.try_reserve(10));
    }
}
