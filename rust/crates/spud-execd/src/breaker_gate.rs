//! Puts the circuit breaker ([`crate::circuit_breaker`]) in front of a containment.
//!
//! Off unless this machine's owner switched it on. Where it is on:
//! - A containment calls [`BreakerGate::reserve`] before it changes anything, and goes on only
//!   with the [`Reservation`] that returns. Tripped, over a ceiling, damaged, missing or not
//!   written: refused with the breaker's own code.
//! - The reservation is settled with how it went. If that cannot be written, or the program is
//!   killed first, every further containment is refused until a person resets the breaker.
//! - A removal never asks. It is done first, whatever the breaker says, and only then noted
//!   ([`BreakerGate::removal`]); a note that cannot be written is logged and changes nothing.
use crate::circuit_breaker::{
    ActionIntentKind, BreakerDecision, BreakerLimits, CircuitBreakerStore, ContainmentClass, ContainmentOutcome,
};
use spud_proto::Rejected;
use std::path::Path;

/// Name of the breaker's directory inside an executor's state directory.
pub const STATE_DIR: &str = "breaker";

/// What the clock says, and whether it is vouched for.
#[derive(Clone, Copy, Debug)]
pub struct Reading {
    pub now: i64,
    pub trusted: bool,
}

impl Reading {
    /// The wall clock now.
    pub fn wall(trusted: bool) -> Self {
        use crate::clock::Clock;
        Reading { now: crate::clock::SystemClock.wall_ms() / 1000, trusted }
    }
}

/// One containment, charged and not yet settled. Dropped unsettled it stays charged, and every
/// other is refused until a person resets the breaker.
#[derive(Debug)]
#[must_use]
pub struct Reservation {
    class: ContainmentClass,
    target: String,
}

/// The breaker of one executor.
#[derive(Debug)]
pub struct BreakerGate {
    /// `Err` when it is switched on in a way that cannot be read.
    store: Result<CircuitBreakerStore, &'static str>,
}

impl BreakerGate {
    /// Never fails: what is wrong refuses containment, and removals go on.
    pub fn open(dir: &Path, limits: BreakerLimits) -> Self {
        BreakerGate { store: Ok(CircuitBreakerStore::open(dir, limits)) }
    }

    /// A gate that refuses every containment with `code`.
    pub fn unusable(code: &'static str) -> Self {
        BreakerGate { store: Err(code) }
    }

    fn store(&mut self) -> Result<&mut CircuitBreakerStore, Rejected> {
        match &mut self.store {
            Ok(s) => Ok(s),
            Err(code) => Err(Rejected::new(code)),
        }
    }

    /// Whether a containment would be refused now. Charges nothing: it only saves spending an
    /// approval on one that [`BreakerGate::reserve`] would refuse.
    pub fn check(&mut self, class: ContainmentClass, target: &str, at: Reading) -> Result<(), Rejected> {
        // sg-verify may not write this: there the guardian does it, every second.
        self.settle_clock(at);
        let store = self.store()?;
        let intent = ActionIntentKind::AutonomousContainment { action_class: class, target_id: target.into() };
        allowed(store.check(&intent, at.now, at.trusted))
    }

    /// Ask for one containment and charge it. The caller has changed nothing on the host yet,
    /// and must not if this refuses.
    pub fn reserve(&mut self, class: ContainmentClass, target: &str, at: Reading) -> Result<Reservation, Rejected> {
        allowed(self.store()?.try_reserve(class, target, at.now, at.trusted))?;
        Ok(Reservation { class, target: target.into() })
    }

    /// How a reserved containment went. If it cannot be written, this gate and any opened after
    /// it refuse every containment until a person resets the breaker.
    pub fn settle(&mut self, reservation: Reservation, outcome: ContainmentOutcome, at: Reading) {
        self.note(reservation.class, &reservation.target, outcome, at);
    }

    /// A removal has been tried: release, expiry or rollback. `confirmed` when the containment
    /// was shown to be gone. Called after the removal, never before.
    pub fn removal(&mut self, class: ContainmentClass, target: &str, confirmed: bool, at: Reading) {
        let outcome =
            if confirmed { ContainmentOutcome::Released } else { ContainmentOutcome::RollbackUnconfirmed };
        if !confirmed && self.store().is_ok_and(|s| s.knows_unconfirmed(class, target)) {
            return;
        }
        self.note(class, target, outcome, at);
    }

    /// What a guardian cycle left of a guest lease: noted when it ended, or when an end was
    /// tried and could not be confirmed.
    pub fn lease_after_cycle(&mut self, c: &spud_response::containment::Containment, at: Reading) {
        use spud_response::containment::ContainmentState as S;
        match c.state {
            S::RecoveryPending => self.removal(ContainmentClass::HostIsolation, &c.target_id, false, at),
            s if s.is_terminal() => self.removal(ContainmentClass::HostIsolation, &c.target_id, true, at),
            _ => {}
        }
    }

    /// What became of a lease that was over and whose plan could not be rebuilt. One that is not
    /// over is in force as before, and no end was tried.
    pub fn lease_after_clearing(&mut self, target: &str, ended: &crate::operation::ClearedEnd, at: Reading) {
        use crate::operation::ClearedEnd as E;
        match ended {
            E::NotEnded(_) => {}
            E::Cleared => self.removal(ContainmentClass::HostIsolation, target, true, at),
            E::RemovalFailed(_) => self.removal(ContainmentClass::HostIsolation, target, false, at),
        }
    }

    /// Date the entries made under a clock that was in doubt, if this one is not, so that they
    /// age. What is wrong with the file is found by the next [`BreakerGate::check`].
    pub fn settle_clock(&mut self, at: Reading) {
        if let Ok(store) = self.store() {
            let _ = store.settle_clock(at.now, at.trusted);
        }
    }

    /// An outcome that could not be written is logged; the store remembers that it was lost.
    fn note(&mut self, class: ContainmentClass, target: &str, outcome: ContainmentOutcome, at: Reading) {
        let result =
            self.store().and_then(|s| s.record_containment_outcome(class, target, outcome, at.now, at.trusted));
        if let Err(e) = result {
            eprintln!("breaker: {} not recorded: {}", outcome.code(), e.code());
        }
    }
}

fn allowed(decision: BreakerDecision) -> Result<(), Rejected> {
    match decision {
        BreakerDecision::Allow => Ok(()),
        BreakerDecision::Deny { reason } => Err(Rejected::new(reason.code())),
    }
}

/// Owner's commands, for root at a terminal: `status`, `init` (once, into the existing private
/// directory) or `reset` (asks for a note). Returns the line to show.
pub fn console(dir: &Path, verb: &str) -> Result<String, Rejected> {
    crate::local::operator_session()?;
    console_at(dir, verb, Reading::wall(false).now, || {
        let prompt = "What did you check before closing the breaker again? One line:";
        crate::totp::terminal_line(prompt, 4 * crate::circuit_breaker::MAX_NOTE_CHARS).map(|s| s.to_string())
    })
}

fn console_at(
    dir: &Path,
    verb: &str,
    now: i64,
    note: impl FnOnce() -> Result<String, Rejected>,
) -> Result<String, Rejected> {
    let limits = BreakerLimits::default();
    let store = match verb {
        "status" => CircuitBreakerStore::open(dir, limits),
        "init" => CircuitBreakerStore::initialize(dir, limits)?,
        "reset" => {
            let note = note()?;
            let mut store = CircuitBreakerStore::open(dir, limits);
            store.operator_reset(&note, now)?;
            store
        }
        _ => return Err(Rejected::new("breaker_verb_unknown")),
    };
    spud_proto::canonical(&store.status_summary().to_value()).map_err(|_| Rejected::new("breaker_state_unreadable"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::circuit_breaker::{BreakerState, STATE_FILE, TripReason};
    use ContainmentClass::{AddressBlock, HostIsolation};
    use std::os::unix::fs::PermissionsExt;

    /// 2026-01-01, a clock that is believed.
    const AT: Reading = Reading { now: 1_767_225_600, trusted: true };

    /// A private directory with a new breaker in it.
    pub(crate) fn fresh(dir: &Path) -> BreakerGate {
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        CircuitBreakerStore::initialize(dir, BreakerLimits::default()).unwrap();
        BreakerGate::open(dir, BreakerLimits::default())
    }
    pub(crate) fn state(dir: &Path) -> BreakerState {
        CircuitBreakerStore::open(dir, BreakerLimits::default()).state()
    }
    pub(crate) fn trip(dir: &Path) {
        let mut s = CircuitBreakerStore::open(dir, BreakerLimits::default());
        let lost = ContainmentOutcome::RollbackUnconfirmed;
        s.record_containment_outcome(AddressBlock, "elsewhere", lost, AT.now, true).unwrap();
    }
    pub(crate) fn damage(dir: &Path) {
        std::fs::write(dir.join(STATE_FILE), b"damaged").unwrap();
    }
    /// The entry's outcome as it is on disk.
    pub(crate) fn written(dir: &Path, outcome: ContainmentOutcome) -> usize {
        let text = std::fs::read_to_string(dir.join(STATE_FILE)).unwrap();
        text.matches(&format!("\"outcome\":\"{}\"", outcome.code())).count()
    }
    pub(crate) fn home() -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let dir = d.path().join(STATE_DIR);
        (d, dir)
    }

    #[test]
    fn a_gate_that_cannot_be_used_refuses_containment_and_lets_removals_be() {
        let mut g = BreakerGate::unusable("breaker_config_invalid");
        assert_eq!(g.check(HostIsolation, "guest", AT).unwrap_err().code(), "breaker_config_invalid");
        assert_eq!(g.reserve(HostIsolation, "guest", AT).unwrap_err().code(), "breaker_config_invalid");
        g.removal(HostIsolation, "guest", true, AT);
        g.removal(HostIsolation, "guest", false, AT);
        // Switched on and never initialised.
        let (_d, dir) = home();
        let mut g = BreakerGate::open(&dir, BreakerLimits::default());
        assert_eq!(g.reserve(HostIsolation, "guest", AT).unwrap_err().code(), "breaker_dir_custody");
        g.removal(HostIsolation, "guest", true, AT);
    }

    #[test]
    fn a_check_charges_nothing_and_a_reservation_does() {
        let (_d, dir) = home();
        let mut g = fresh(&dir);
        g.check(HostIsolation, "guest", AT).unwrap();
        g.check(HostIsolation, "guest", AT).unwrap();
        let r = g.reserve(HostIsolation, "guest", AT).unwrap();
        // Two at once: the second waits for the first, and is then over the hour's ceiling.
        let mut other = BreakerGate::open(&dir, BreakerLimits::default());
        for e in [other.check(HostIsolation, "b", AT), other.reserve(HostIsolation, "b", AT).map(drop)] {
            assert_eq!(e.unwrap_err().code(), "breaker_unsettled_action");
        }
        g.settle(r, ContainmentOutcome::Applied, AT);
        assert_eq!(written(&dir, ContainmentOutcome::Applied), 1);
        for e in [other.check(HostIsolation, "b", AT), other.reserve(HostIsolation, "b", AT).map(drop)] {
            assert_eq!(e.unwrap_err().code(), "breaker_hourly_isolation_cap");
        }
        // An end refunds nothing.
        g.removal(HostIsolation, "guest", true, AT);
        assert_eq!((written(&dir, ContainmentOutcome::Applied), written(&dir, ContainmentOutcome::Released)), (0, 1));
        assert_eq!(g.reserve(HostIsolation, "guest", AT).unwrap_err().code(), "breaker_hourly_isolation_cap");
    }

    #[test]
    fn entries_made_under_a_doubtful_clock_age_once_a_good_one_is_back() {
        let (_d, dir) = home();
        let mut g = fresh(&dir);
        let doubtful = Reading { trusted: false, ..AT };
        let r = g.reserve(HostIsolation, "guest", doubtful).unwrap();
        g.settle(r, ContainmentOutcome::Applied, doubtful);
        let later = |h: i64| Reading { now: AT.now + h * 3600, trusted: true };
        // Dated by this check, the first with a good clock; an hour after it the place is free.
        assert!(g.check(HostIsolation, "guest", later(1)).is_err());
        g.check(HostIsolation, "guest", later(2)).unwrap();
    }

    #[test]
    fn a_removal_that_keeps_failing_is_noted_once_and_again_after_a_reset() {
        let (_d, dir) = home();
        let mut g = fresh(&dir);
        for _ in 0..5 {
            g.removal(HostIsolation, "guest", false, AT);
        }
        assert_eq!(written(&dir, ContainmentOutcome::RollbackUnconfirmed), 1);
        assert!(matches!(state(&dir), BreakerState::Tripped { reason: TripReason::RollbackUnconfirmed, .. }));
        console_at(&dir, "reset", AT.now, || Ok("looked".into())).unwrap();
        assert_eq!(state(&dir), BreakerState::Closed);
        g.removal(HostIsolation, "guest", false, AT);
        assert!(matches!(state(&dir), BreakerState::Tripped { .. }));
        assert_eq!(written(&dir, ContainmentOutcome::RollbackUnconfirmed), 2);
    }

    #[test]
    fn a_lost_outcome_stops_the_gate_and_no_removal() {
        let (_d, dir) = home();
        let mut g = fresh(&dir);
        let r = g.reserve(AddressBlock, "203.0.113.7", AT).unwrap();
        let pending = dir.join("breaker.pending");
        std::fs::create_dir(&pending).unwrap();
        g.settle(r, ContainmentOutcome::Applied, AT);
        std::fs::remove_dir(&pending).unwrap();
        let lost = "breaker_outcome_unrecorded";
        assert_eq!(g.check(AddressBlock, "203.0.113.8", AT).unwrap_err().code(), lost);
        assert_eq!(g.reserve(AddressBlock, "203.0.113.8", AT).unwrap_err().code(), lost);
        // An end is still noted, and is no settlement: the next program refuses too.
        g.removal(AddressBlock, "203.0.113.7", true, AT);
        g.removal(AddressBlock, "203.0.113.9", false, AT);
        assert_eq!(written(&dir, ContainmentOutcome::RollbackUnconfirmed), 1);
        assert_eq!(written(&dir, ContainmentOutcome::Started), 1);
    }

    /// Every run of sg-apply and spud-block-apply is a new program, so what one that was killed,
    /// or could not write, knew is only what is on disk.
    #[test]
    fn a_reservation_nobody_settled_refuses_every_later_program_until_a_reset() {
        let later = Reading { now: AT.now + 30 * 86_400, ..AT };
        // Killed, and each end that could not be written.
        let ends = [ContainmentOutcome::Applied, ContainmentOutcome::ApplyFailed, ContainmentOutcome::RollbackUnconfirmed];
        for lost in [None].into_iter().chain(ends.map(Some)) {
            let (_d, dir) = home();
            let mut g = fresh(&dir);
            let r = g.reserve(AddressBlock, "203.0.113.7", AT).unwrap();
            if let Some(lost) = lost {
                let pending = dir.join("breaker.pending");
                std::fs::create_dir(&pending).unwrap();
                g.settle(r, lost, AT);
                std::fs::remove_dir(&pending).unwrap();
            }
            drop(g);
            let refused = || {
                let mut g = BreakerGate::open(&dir, BreakerLimits::default());
                for class in [AddressBlock, HostIsolation] {
                    for at in [AT, later] {
                        assert_eq!(g.check(class, "other", at).unwrap_err().code(), "breaker_unsettled_action");
                        assert_eq!(g.reserve(class, "other", at).unwrap_err().code(), "breaker_unsettled_action");
                    }
                }
                let status = console_at(&dir, "status", AT.now, || panic!("not asked")).unwrap();
                assert!(status.contains("\"code\":\"breaker_unsettled_action\""), "{status}");
                assert!(status.contains("\"release_allowed\":true"), "{status}");
            };
            refused();
            // A removal asks nobody, and its end is not an answer to what became of the other.
            let mut g = BreakerGate::open(&dir, BreakerLimits::default());
            g.removal(AddressBlock, "203.0.113.7", true, later);
            refused();
            console_at(&dir, "reset", later.now, || Ok("looked".into())).unwrap();
            assert_eq!((state(&dir), written(&dir, ContainmentOutcome::Unsettled)), (BreakerState::Closed, 1));
            // Open again, charged as before, and a run that ends leaves nothing behind.
            let mut g = BreakerGate::open(&dir, BreakerLimits::default());
            for _ in 0..2 {
                let r = g.reserve(AddressBlock, "203.0.113.8", AT).unwrap();
                g.settle(r, ContainmentOutcome::Applied, AT);
                g = BreakerGate::open(&dir, BreakerLimits::default());
            }
            assert_eq!(written(&dir, ContainmentOutcome::Started), 0);
            // A release of it is now marked like any other.
            g.removal(AddressBlock, "203.0.113.7", true, later);
            assert_eq!(written(&dir, ContainmentOutcome::Released), 1);
        }
    }

    #[test]
    fn the_console_shows_starts_and_closes_it() {
        let (_d, dir) = home();
        let no_note = || -> Result<String, Rejected> { panic!("not asked") };
        let of = |s: String| spud_proto::strict::parse(s.as_bytes(), &spud_proto::strict::Limits::MANIFEST).unwrap();
        let state_of = |s| of(s).get("state").and_then(spud_proto::Value::as_str).map(str::to_owned).unwrap();
        assert_eq!(state_of(console_at(&dir, "status", AT.now, no_note).unwrap()), "corrupt");
        assert_eq!(console_at(&dir, "init", AT.now, no_note).unwrap_err().code(), "breaker_dir_custody");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(state_of(console_at(&dir, "init", AT.now, no_note).unwrap()), "closed");
        assert_eq!(console_at(&dir, "init", AT.now, no_note).unwrap_err().code(), "breaker_state_exists");
        trip(&dir);
        assert_eq!(state_of(console_at(&dir, "status", AT.now, no_note).unwrap()), "tripped");
        assert_eq!(console_at(&dir, "reset", AT.now, || Ok(" ".into())).unwrap_err().code(), "breaker_reset_note_invalid");
        assert_eq!(state_of(console_at(&dir, "reset", AT.now, || Ok("looked".into())).unwrap()), "closed");
        assert_eq!(console_at(&dir, "open", AT.now, no_note).unwrap_err().code(), "breaker_verb_unknown");
        // Only for root at a terminal.
        if !nix::unistd::geteuid().is_root() {
            assert_eq!(console(&dir, "status").unwrap_err().code(), "operator_session_required");
        }
    }
}
