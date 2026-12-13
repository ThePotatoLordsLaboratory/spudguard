//! The door's bounds (design section 3): each with a default and a ceiling compiled in.
//!
//! The manager reads its settings and builds a [`Bounds`]; [`Bounds::check`] (also run by
//! [`super::Door::new`]) refuses a value of zero and a value over its ceiling. Nothing is clamped:
//! a setting over its ceiling is a settings error, never a smaller bound in silence.

/// Largest request, bytes (one frame's payload). Fixed, not a setting.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Largest reply, bytes (the wire frame cap). Fixed, not a setting.
pub const MAX_REPLY_BYTES: usize = spud_proto::frame::MAX_FRAME_BYTES;

/// The per-session bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Calls per session (every request that names the live session and is not a replay).
    pub calls: u32,
    /// Look-ups per session.
    pub looks: u32,
    /// Proposals per session.
    pub proposals: u32,
    /// Undo requests per session.
    pub undos: u32,
    /// Wall time per session, seconds from `next_case`.
    pub wall_s: u32,
    /// Idle time between two calls, seconds.
    pub idle_s: u32,
}

impl Bounds {
    /// The defaults.
    pub const DEFAULT: Bounds = Bounds { calls: 16, looks: 4, proposals: 1, undos: 1, wall_s: 900, idle_s: 300 };
    /// The ceilings.
    pub const CEILING: Bounds = Bounds { calls: 32, looks: 8, proposals: 1, undos: 1, wall_s: 3600, idle_s: 300 };

    /// The bounds' names and values, in a fixed order.
    pub fn named(&self) -> [(&'static str, u32); 6] {
        [
            ("calls", self.calls),
            ("looks", self.looks),
            ("proposals", self.proposals),
            ("undos", self.undos),
            ("wall_s", self.wall_s),
            ("idle_s", self.idle_s),
        ]
    }

    /// Refuse zero (`bound_zero`) and a value over its ceiling (`bound_over_ceiling`).
    pub fn check(&self) -> Result<(), BoundsError> {
        for ((bound, value), (_, ceiling)) in self.named().into_iter().zip(Self::CEILING.named()) {
            if value == 0 {
                return Err(BoundsError { bound, code: "bound_zero" });
            }
            if value > ceiling {
                return Err(BoundsError { bound, code: "bound_over_ceiling" });
            }
        }
        Ok(())
    }
}

impl Default for Bounds {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A bound the settings may not have.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {bound}")]
pub struct BoundsError {
    /// Which bound (`calls`, `looks`, ...).
    pub bound: &'static str,
    /// `bound_zero` or `bound_over_ceiling`.
    pub code: &'static str,
}
