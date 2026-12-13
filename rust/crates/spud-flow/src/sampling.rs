//! Sampling metadata from Options Data. **Counters are never scaled.**
//!
//! Two views are kept apart:
//! * the *compatibility* scalar (first eligible record, IE 305 → 50 → 34 priority, 32-bit, zero when
//!   unknown) that mirrors how the existing pipeline renders `sampling_rate`;
//! * *scoped* descriptors, resolved against the flow's domain/interface; unresolved scopes never
//!   become a global rate, and conflicting descriptors are reported as ambiguous.

use crate::decode::{OptionsDraft, ScopeVal};
use crate::model::{ScopedRate, Version};

/// Largest `1-in-N` interval accepted as a sane systematic rate.
pub const MAX_INTERVAL: u64 = 1_000_000;

/// Which interface direction a scope refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfDir {
    /// Ingress interface (IPFIX IE 10).
    Ingress,
    /// Egress interface (IPFIX IE 14).
    Egress,
    /// v9 interface scope: either direction.
    Either,
}

/// A resolved applicability scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The whole current observation domain.
    Domain,
    /// One interface.
    Interface {
        /// Interface index.
        ifindex: u32,
        /// Direction.
        dir: IfDir,
    },
}

/// Outcome of resolving an options record's scope fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeResolution {
    /// Applies to this domain/interface.
    Resolved(Scope),
    /// Names a different observation domain.
    Foreign,
    /// Cannot be tied to flows of this stream.
    Unresolved,
}

enum One {
    Domain,
    Foreign,
    Iface(u32, IfDir),
    Unknown,
}

fn classify(version: Version, domain: u32, s: &ScopeVal) -> One {
    let Some(v) = s.value else { return One::Unknown };
    if s.enterprise.is_some() {
        return One::Unknown;
    }
    match (version, s.ie) {
        (Version::Ipfix, 149) => {
            if v == u64::from(domain) { One::Domain } else { One::Foreign }
        }
        (Version::Ipfix, 10) => u32::try_from(v).map_or(One::Unknown, |i| One::Iface(i, IfDir::Ingress)),
        (Version::Ipfix, 14) => u32::try_from(v).map_or(One::Unknown, |i| One::Iface(i, IfDir::Egress)),
        (Version::NetflowV9, 1) => One::Domain,
        (Version::NetflowV9, 2) => u32::try_from(v).map_or(One::Unknown, |i| One::Iface(i, IfDir::Either)),
        _ => One::Unknown,
    }
}

/// Resolve the scope fields of one options record.
pub fn resolve_scope(version: Version, domain: u32, scopes: &[ScopeVal]) -> ScopeResolution {
    let mut domain_seen = false;
    let mut iface: Option<(u32, IfDir)> = None;
    for s in scopes {
        match classify(version, domain, s) {
            One::Unknown => return ScopeResolution::Unresolved,
            One::Foreign => return ScopeResolution::Foreign,
            One::Domain => domain_seen = true,
            One::Iface(i, d) => {
                if iface.is_some() {
                    return ScopeResolution::Unresolved;
                }
                iface = Some((i, d));
            }
        }
    }
    match (iface, domain_seen) {
        (Some((ifindex, dir)), _) => ScopeResolution::Resolved(Scope::Interface { ifindex, dir }),
        (None, true) => ScopeResolution::Resolved(Scope::Domain),
        (None, false) => ScopeResolution::Unresolved,
    }
}

/// The legacy scalar: 305, then 50, then 34, first that fits 32 bits. A found zero stays found.
pub fn compat_rate(o: &OptionsDraft) -> Option<(u32, u16)> {
    [(305u16, o.s305), (50, o.s50), (34, o.s34)]
        .into_iter()
        .find_map(|(ie, v)| v.and_then(|n| u32::try_from(n).ok()).map(|n| (n, ie)))
}

/// A validated systematic `1-in-N` interval from IE 34 (preferred) or 50. Zero or huge is invalid.
pub fn scoped_interval(o: &OptionsDraft) -> Option<u32> {
    [o.s34, o.s50]
        .into_iter()
        .flatten()
        .find(|n| (1..=MAX_INTERVAL).contains(n))
        .and_then(|n| u32::try_from(n).ok())
}

/// One cached descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Options template that produced it (so a changed/expired template drops its joins).
    pub tpl_id: u16,
    /// Applicability.
    pub scope: Scope,
    /// Validated `1-in-N` interval, if any.
    pub interval: Option<u32>,
    /// IE 305 value, preserved as exported.
    pub selected: Option<u64>,
    /// IE 306 value, preserved as exported.
    pub space: Option<u64>,
    /// Monotonic expiry (ms).
    pub deadline_ms: u64,
}

/// Accounted size of one entry in bytes.
pub const ENTRY_COST: usize = 64;

/// Descriptors for one stream.
#[derive(Clone, Debug, Default)]
pub struct SamplingCache {
    entries: Vec<Entry>,
    compat: Option<(u32, u16, u64)>,
}

impl SamplingCache {
    /// Number of descriptors.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Accounted bytes.
    pub fn bytes(&self) -> usize {
        self.entries.len().saturating_mul(ENTRY_COST)
    }

    /// Insert or refresh; `false` when a new entry would exceed `cap`.
    pub fn upsert(&mut self, e: Entry, cap: usize) -> bool {
        if let Some(slot) = self.entries.iter_mut().find(|x| x.tpl_id == e.tpl_id && x.scope == e.scope) {
            *slot = e;
            return true;
        }
        if self.entries.len() >= cap {
            return false;
        }
        self.entries.push(e);
        true
    }

    /// Drop every join that depended on an options template.
    pub fn remove_template(&mut self, tpl_id: u16) {
        self.entries.retain(|e| e.tpl_id != tpl_id);
    }

    /// Drop expired descriptors and the expired compatibility scalar.
    pub fn expire(&mut self, now_ms: u64) {
        self.entries.retain(|e| e.deadline_ms > now_ms);
        if matches!(self.compat, Some((_, _, d)) if d <= now_ms) {
            self.compat = None;
        }
    }

    /// Record the stream-level compatibility scalar with its own TTL.
    pub fn set_compat(&mut self, rate: u32, ie: u16, deadline_ms: u64) {
        self.compat = Some((rate, ie, deadline_ms));
    }

    /// Current compatibility scalar if still live.
    pub fn compat(&self, now_ms: u64) -> Option<(u32, u16)> {
        self.compat.filter(|(_, _, d)| *d > now_ms).map(|(r, ie, _)| (r, ie))
    }

    /// Resolve the scoped rate for a flow with these interfaces. Interface descriptors beat the
    /// domain-wide one; disagreeing descriptors at the same specificity are ambiguous.
    pub fn lookup(&self, in_if: u32, out_if: u32, now_ms: u64) -> ScopedRate {
        let live = || self.entries.iter().filter(|e| e.deadline_ms > now_ms && e.interval.is_some());
        let iface: Vec<u32> = live()
            .filter_map(|e| match e.scope {
                Scope::Interface { ifindex, dir } => {
                    let hit = match dir {
                        IfDir::Ingress => in_if == ifindex,
                        IfDir::Egress => out_if == ifindex,
                        IfDir::Either => in_if == ifindex || out_if == ifindex,
                    };
                    if hit { e.interval } else { None }
                }
                Scope::Domain => None,
            })
            .collect();
        let chosen = if iface.is_empty() {
            live().filter(|e| e.scope == Scope::Domain).filter_map(|e| e.interval).collect()
        } else {
            iface
        };
        let mut it = chosen.iter().copied();
        match it.next() {
            None => ScopedRate::None,
            Some(first) => {
                if it.all(|x| x == first) { ScopedRate::OneIn(first) } else { ScopedRate::Ambiguous }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sv(ie: u16, v: Option<u64>) -> ScopeVal {
        ScopeVal { ie, enterprise: None, value: v }
    }

    #[test]
    fn scope_resolution_rules() {
        assert_eq!(resolve_scope(Version::Ipfix, 7, &[sv(149, Some(7))]), ScopeResolution::Resolved(Scope::Domain));
        assert_eq!(resolve_scope(Version::Ipfix, 7, &[sv(149, Some(8))]), ScopeResolution::Foreign);
        assert_eq!(resolve_scope(Version::Ipfix, 7, &[sv(144, Some(1))]), ScopeResolution::Unresolved);
        assert_eq!(resolve_scope(Version::Ipfix, 7, &[sv(149, None)]), ScopeResolution::Unresolved);
        assert_eq!(
            resolve_scope(Version::Ipfix, 7, &[sv(149, Some(7)), sv(10, Some(3))]),
            ScopeResolution::Resolved(Scope::Interface { ifindex: 3, dir: IfDir::Ingress })
        );
        assert_eq!(
            resolve_scope(Version::Ipfix, 7, &[sv(10, Some(3)), sv(14, Some(4))]),
            ScopeResolution::Unresolved
        );
        assert_eq!(resolve_scope(Version::NetflowV9, 7, &[sv(1, Some(0))]), ScopeResolution::Resolved(Scope::Domain));
        assert_eq!(resolve_scope(Version::NetflowV9, 7, &[sv(3, Some(0))]), ScopeResolution::Unresolved);
        assert_eq!(resolve_scope(Version::NetflowV9, 7, &[]), ScopeResolution::Unresolved);
        // a v9 scope type and an IPFIX IE with the same number are different things
        assert_eq!(resolve_scope(Version::NetflowV9, 7, &[sv(149, Some(7))]), ScopeResolution::Unresolved);
    }

    #[test]
    fn compat_priority_and_zero() {
        let o = OptionsDraft { s34: Some(100), s50: Some(10), s305: Some(5), ..Default::default() };
        assert_eq!(compat_rate(&o), Some((5, 305)));
        let o = OptionsDraft { s34: Some(100), s50: Some(10), ..Default::default() };
        assert_eq!(compat_rate(&o), Some((10, 50)));
        let o = OptionsDraft { s34: Some(0), ..Default::default() };
        assert_eq!(compat_rate(&o), Some((0, 34)), "a found zero is still found");
        let o = OptionsDraft { s34: Some(u64::MAX), ..Default::default() };
        assert_eq!(compat_rate(&o), None, "no 32-bit narrowing");
        assert_eq!(compat_rate(&OptionsDraft::default()), None);
    }

    #[test]
    fn scoped_interval_validation() {
        assert_eq!(scoped_interval(&OptionsDraft { s34: Some(0), ..Default::default() }), None);
        assert_eq!(scoped_interval(&OptionsDraft { s34: Some(MAX_INTERVAL + 1), ..Default::default() }), None);
        assert_eq!(scoped_interval(&OptionsDraft { s34: Some(0), s50: Some(64), ..Default::default() }), Some(64));
        assert_eq!(scoped_interval(&OptionsDraft { s305: Some(8), ..Default::default() }), None);
    }

    fn entry(tpl: u16, scope: Scope, interval: u32, deadline: u64) -> Entry {
        Entry { tpl_id: tpl, scope, interval: Some(interval), selected: None, space: None, deadline_ms: deadline }
    }

    #[test]
    fn lookup_prefers_interface_and_flags_conflicts() {
        let mut c = SamplingCache::default();
        assert!(c.upsert(entry(400, Scope::Domain, 100, 1000), 8));
        assert_eq!(c.lookup(1, 2, 0), ScopedRate::OneIn(100));
        assert!(c.upsert(entry(400, Scope::Interface { ifindex: 1, dir: IfDir::Ingress }, 10, 1000), 8));
        assert_eq!(c.lookup(1, 2, 0), ScopedRate::OneIn(10));
        assert_eq!(c.lookup(9, 2, 0), ScopedRate::OneIn(100));
        assert!(c.upsert(entry(401, Scope::Interface { ifindex: 1, dir: IfDir::Either }, 20, 1000), 8));
        assert_eq!(c.lookup(1, 2, 0), ScopedRate::Ambiguous);
        assert_eq!(c.lookup(1, 2, 1000), ScopedRate::None, "expired");
    }

    #[test]
    fn upsert_cap_template_removal_and_expiry() {
        let mut c = SamplingCache::default();
        assert!(c.upsert(entry(400, Scope::Domain, 100, 10), 1));
        assert!(!c.upsert(entry(401, Scope::Domain, 50, 10), 1), "cap reached, existing preserved");
        assert!(c.upsert(entry(400, Scope::Domain, 200, 20), 1), "refresh in place");
        assert_eq!(c.lookup(0, 0, 0), ScopedRate::OneIn(200));
        c.remove_template(400);
        assert!(c.is_empty());
        c.upsert(entry(400, Scope::Domain, 1, 5), 4);
        c.set_compat(7, 34, 5);
        assert_eq!(c.compat(4), Some((7, 34)));
        c.expire(5);
        assert!(c.is_empty());
        assert_eq!(c.compat(5), None);
        assert_eq!(c.bytes(), 0);
    }
}
