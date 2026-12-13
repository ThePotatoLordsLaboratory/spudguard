//! Immutable admission timing and fresh observations at every effect boundary.
//! No live producer is qualified by this library. Implementors must attest boot ID,
//! CLOCK_BOOTTIME (including suspend) and trusted wall time on each read.
use serde::{Deserialize, Serialize};
use spud_proto::{Rejected, types::LeaseMode};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimePoint {
    pub wall_ms: i64,
    pub boot_ms: i64,
    pub boot_id: String,
}
pub trait AuthorityClock {
    /// A fresh trusted observation, or refusal. Never use cached admission time.
    fn read_trusted(&self) -> Result<TimePoint, Rejected>;
}
/// One trusted observation that supplies both the whole second an admission is judged at and
/// the point its deadline is anchored to.
///
/// [`AuthorityDeadline::admit`] refuses a point outside the caller's second, so taking the two
/// from separate readings refuses an honest request whenever a second ticks over between them.
/// This takes them from one reading instead, and leaves that bound as it is. Each
/// `read_trusted` still reads the live clock, and refuses unless that reading follows the
/// original by less than a second on both clocks of the same boot. What it then returns is the
/// original, earlier point, so it can only shorten the authority granted. It is for
/// [`crate::admission::Context`]; effects keep reading the live clock.
pub struct AdmissionInstant<'a> {
    point: TimePoint,
    live: &'a dyn AuthorityClock,
}
impl<'a> AdmissionInstant<'a> {
    pub fn take(live: &'a dyn AuthorityClock) -> Result<Self, Rejected> {
        Ok(Self { point: live.read_trusted()?, live })
    }
    /// The whole second to use as `Context::now`.
    pub fn now(&self) -> i64 {
        self.point.wall_ms.div_euclid(1000)
    }
    pub fn point(&self) -> &TimePoint {
        &self.point
    }
}
impl AuthorityClock for AdmissionInstant<'_> {
    fn read_trusted(&self) -> Result<TimePoint, Rejected> {
        let live = self.live.read_trusted()?;
        let follows = |now: i64, then: i64| now.checked_sub(then).is_some_and(|ms| (0..1000).contains(&ms));
        if live.boot_id != self.point.boot_id
            || !follows(live.wall_ms, self.point.wall_ms)
            || !follows(live.boot_ms, self.point.boot_ms)
        {
            return Err(Rejected::new("effect_clock_invalid"));
        }
        Ok(self.point.clone())
    }
}
pub struct UnqualifiedClock;
impl AuthorityClock for UnqualifiedClock {
    fn read_trusted(&self) -> Result<TimePoint, Rejected> {
        Err(Rejected::new("effect_clock_unqualified"))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityDeadline {
    anchor: TimePoint,
    start_wall_ms: i64,
    start_boot_ms: i64,
    expiry_wall_ms: Option<i64>,
    expiry_boot_ms: Option<i64>,
}
impl AuthorityDeadline {
    pub(crate) fn admit(
        anchor: TimePoint,
        admitted_at: i64,
        mode: LeaseMode,
        seconds: Option<u32>,
    ) -> Result<Self, Rejected> {
        let base = admitted_at.checked_mul(1000).ok_or(Rejected::new("effect_clock_invalid"))?;
        if anchor.wall_ms < base
            || anchor.wall_ms.saturating_sub(base) >= 1000
            || anchor.boot_ms < 0
            || anchor.boot_id.is_empty()
            || anchor.boot_id.len() > 64
        {
            return Err(Rejected::new("effect_clock_invalid"));
        }
        let start_wall_ms = base.checked_add(45_000).ok_or(Rejected::new("effect_clock_invalid"))?;
        let start_boot_ms =
            anchor.boot_ms.checked_add(start_wall_ms - anchor.wall_ms).ok_or(Rejected::new("effect_clock_invalid"))?;
        let expiry_wall_ms = match (mode, seconds) {
            (LeaseMode::Lease, Some(s)) if s > 0 => {
                Some(base.checked_add(i64::from(s) * 1000).ok_or(Rejected::new("effect_clock_invalid"))?)
            }
            (LeaseMode::Hold, None) => None,
            _ => return Err(Rejected::new("manifest_seconds")),
        };
        let expiry_boot_ms = expiry_wall_ms
            .map(|e| anchor.boot_ms.checked_add(e - anchor.wall_ms).ok_or(Rejected::new("effect_clock_invalid")))
            .transpose()?;
        Ok(Self { anchor, start_wall_ms, start_boot_ms, expiry_wall_ms, expiry_boot_ms })
    }
    /// Validate persisted timing before recovery; never mint a fresh anchor on restart.
    pub fn validate(&self) -> Result<(), Rejected> {
        let invalid = Rejected::new("effect_clock_invalid");
        let base = self.start_wall_ms.checked_sub(45_000).ok_or(invalid)?;
        if base < 0 || base % 1000 != 0 {
            return Err(invalid);
        }
        let (mode, seconds) = match self.expiry_wall_ms {
            Some(expiry) => {
                let duration = expiry.checked_sub(base).ok_or(invalid)?;
                if duration % 1000 != 0 || !(1000..=3_600_000).contains(&duration) {
                    return Err(invalid);
                }
                (LeaseMode::Lease, Some(u32::try_from(duration / 1000).map_err(|_| invalid)?))
            }
            None => (LeaseMode::Hold, None),
        };
        let reconstructed = Self::admit(self.anchor.clone(), base / 1000, mode, seconds)?;
        if &reconstructed != self {
            return Err(invalid);
        }
        Ok(())
    }
    /// The persisted expiry clocks for guardian cleanup. Holds have no expiry.
    pub fn expiry(&self) -> Option<(i64, i64, &str)> {
        Some((self.expiry_wall_ms?, self.expiry_boot_ms?, &self.anchor.boot_id))
    }
    pub(crate) fn effects<'a>(&self, clock: &'a dyn AuthorityClock) -> EffectAuthority<'a> {
        EffectAuthority { deadline: self.clone(), clock, last: self.anchor.clone(), refused: false }
    }
}
/// Passed through drivers into the runner. The runner MUST call `remaining_seconds`
/// immediately at its actual atomic commit, after any blocking preparation. A future
/// kernel adapter must also bound execution latency or use an equally restrictive
/// absolute deadline. Receipt of this value does not qualify such an adapter.
pub struct EffectAuthority<'a> {
    deadline: AuthorityDeadline,
    clock: &'a dyn AuthorityClock,
    last: TimePoint,
    refused: bool,
}
impl EffectAuthority<'_> {
    pub fn check(&mut self) -> Result<TimePoint, Rejected> {
        if self.refused {
            return Err(Rejected::new("effect_authority_refused"));
        }
        let result = (|| {
            let now = self.clock.read_trusted()?;
            if now.boot_id != self.deadline.anchor.boot_id
                || now.wall_ms < self.last.wall_ms
                || now.boot_ms < self.last.boot_ms
            {
                return Err(Rejected::new("effect_clock_changed"));
            }
            self.last = now.clone();
            if self.deadline.expiry_wall_ms.is_some_and(|e| now.wall_ms >= e)
                || self.deadline.expiry_boot_ms.is_some_and(|e| now.boot_ms >= e)
            {
                return Err(Rejected::new("lease_expired"));
            }
            // Holds do not expire, but fresh creation authority still has a bounded apply window.
            if self.deadline.expiry_wall_ms.is_none()
                && (now.wall_ms > self.deadline.start_wall_ms || now.boot_ms > self.deadline.start_boot_ms)
            {
                return Err(Rejected::new("apply_deadline"));
            }
            Ok(now)
        })();
        if result.is_err() {
            self.refused = true;
        }
        result
    }
    pub(crate) fn check_start(&mut self) -> Result<TimePoint, Rejected> {
        let now = self.check()?;
        if now.wall_ms > self.deadline.start_wall_ms || now.boot_ms > self.deadline.start_boot_ms {
            self.refused = true;
            return Err(Rejected::new("apply_deadline"));
        }
        Ok(now)
    }
    /// Floor to whole seconds so a kernel relative timeout cannot outlive either clock.
    /// A subsecond/zero remainder refuses; None means a hold, never a lease without a timeout.
    pub fn remaining_seconds(&mut self) -> Result<Option<u32>, Rejected> {
        let now = self.check()?;
        match (self.deadline.expiry_wall_ms, self.deadline.expiry_boot_ms) {
            (Some(w), Some(b)) => {
                let ms = (w - now.wall_ms).min(b - now.boot_ms);
                let seconds = u32::try_from(ms / 1000).map_err(|_| Rejected::new("lease_expired"))?;
                if seconds == 0 {
                    self.refused = true;
                    return Err(Rejected::new("lease_expired"));
                }
                Ok(Some(seconds))
            }
            (None, None) => Ok(None),
            _ => Err(Rejected::new("effect_clock_invalid")),
        }
    }
}
#[cfg(test)]
pub(crate) struct FixedClock(pub i64);
#[cfg(test)]
impl AuthorityClock for FixedClock {
    fn read_trusted(&self) -> Result<TimePoint, Rejected> {
        Ok(TimePoint { wall_ms: self.0 * 1000, boot_ms: self.0 * 1000, boot_id: "fixture-boot".into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    struct Clock(RefCell<TimePoint>);
    impl AuthorityClock for Clock {
        fn read_trusted(&self) -> Result<TimePoint, Rejected> {
            Ok(self.0.borrow().clone())
        }
    }
    #[test]
    fn original_deadline_roundtrip_floor_zero_and_latched_regression() {
        crate::denylist::enable_test_site();
        let anchor = TimePoint { wall_ms: 1000000, boot_ms: 500000, boot_id: "same-boot".into() };
        let deadline = AuthorityDeadline::admit(anchor.clone(), 1000, LeaseMode::Lease, Some(120)).unwrap();
        let raw = spud_proto::canonical::to_vec_serialize(&deadline).unwrap();
        let restored: AuthorityDeadline = spud_proto::from_slice(&raw, &spud_proto::strict::Limits::MANIFEST).unwrap();
        assert_eq!(restored, deadline);
        let clock = Clock(RefCell::new(anchor));
        let mut guard = restored.effects(&clock);
        clock.0.borrow_mut().wall_ms = 1045001;
        clock.0.borrow_mut().boot_ms = 545001;
        assert_eq!(guard.remaining_seconds().unwrap(), Some(74));
        clock.0.borrow_mut().boot_ms -= 1;
        assert_eq!(guard.remaining_seconds().unwrap_err().code(), "effect_clock_changed");
        clock.0.borrow_mut().boot_ms += 1;
        assert_eq!(guard.remaining_seconds().unwrap_err().code(), "effect_authority_refused");
        let mut guard = restored.effects(&clock);
        clock.0.borrow_mut().wall_ms = 1119999;
        clock.0.borrow_mut().boot_ms = 619999;
        assert_eq!(guard.remaining_seconds().unwrap_err().code(), "lease_expired");
    }
    /// The bound [`AdmissionInstant`] works within: the anchor must lie in the caller's second.
    #[test]
    fn a_deadline_anchor_outside_the_admitted_second_is_refused() {
        for (wall_ms, accepted) in [
            (998_999, false),
            (999_999, false),
            (1_000_000, true),
            (1_000_999, true),
            (1_001_000, false),
            (2_000_000, false),
        ] {
            let anchor = TimePoint { wall_ms, boot_ms: 500_000, boot_id: "same-boot".into() };
            let code = AuthorityDeadline::admit(anchor, 1000, LeaseMode::Lease, Some(120)).map_err(|e| e.code());
            assert_eq!(code.err(), (!accepted).then_some("effect_clock_invalid"), "{wall_ms}");
        }
    }
    #[test]
    fn an_admission_instant_crosses_a_second_but_never_moves_its_anchor() {
        let anchor = TimePoint { wall_ms: 1_000_999, boot_ms: 500_000, boot_id: "same-boot".into() };
        let clock = Clock(RefCell::new(anchor.clone()));
        let instant = AdmissionInstant::take(&clock).unwrap();
        assert_eq!((instant.now(), instant.point()), (1000, &anchor));
        for elapsed in [0, 1, 999] {
            clock.0.borrow_mut().wall_ms = anchor.wall_ms + elapsed;
            clock.0.borrow_mut().boot_ms = anchor.boot_ms + elapsed;
            let point = instant.read_trusted().unwrap();
            assert_eq!(point, anchor);
            AuthorityDeadline::admit(point, instant.now(), LeaseMode::Lease, Some(120)).unwrap();
        }
    }
    #[test]
    fn an_admission_instant_refuses_a_stale_skewed_or_lost_clock() {
        struct Lost(RefCell<Option<TimePoint>>);
        impl AuthorityClock for Lost {
            fn read_trusted(&self) -> Result<TimePoint, Rejected> {
                self.0.borrow().clone().ok_or(Rejected::new("time_untrusted"))
            }
        }
        let anchor = TimePoint { wall_ms: 1_000_999, boot_ms: 500_000, boot_id: "same-boot".into() };
        let clock = Lost(RefCell::new(Some(anchor.clone())));
        let instant = AdmissionInstant::take(&clock).unwrap();
        // Wall and boot clock each a full second on, or behind, whatever the other does.
        for (wall, boot) in
            [(1000, 1000), (1000, 1), (1, 1000), (-1, 1), (1, -1), (-1000, 0), (3_600_000, 1), (i64::MIN, 0)]
        {
            *clock.0.borrow_mut() = Some(TimePoint {
                wall_ms: anchor.wall_ms.saturating_add(wall),
                boot_ms: anchor.boot_ms.saturating_add(boot),
                boot_id: anchor.boot_id.clone(),
            });
            assert_eq!(instant.read_trusted().unwrap_err().code(), "effect_clock_invalid", "{wall} {boot}");
        }
        *clock.0.borrow_mut() = Some(TimePoint { boot_id: "another-boot".into(), ..anchor.clone() });
        assert_eq!(instant.read_trusted().unwrap_err().code(), "effect_clock_invalid");
        *clock.0.borrow_mut() = None;
        assert_eq!(instant.read_trusted().unwrap_err().code(), "time_untrusted");
        assert_eq!(AdmissionInstant::take(&clock).err().map(|e| e.code()), Some("time_untrusted"));
    }
}
