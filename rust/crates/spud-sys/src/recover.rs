//! Which capture-socket faults end a capture, and which it survives. Decisions only: no syscalls.
//!
//! A packet socket outlives its interface going down. Linux leaves one pending `ENETDOWN` on it,
//! unhooks it, and hooks it again when the interface comes back up. `poll` shows the pending error
//! as `POLLERR`, and the next receive returns it and clears it. So a receive is what tells a flap
//! from a fault, and also what drains it: without one, `poll` would return at once, every time.
//!
//! Surviving a fault is never silent. Each one is counted as a gap, which
//! [`crate::Capture::statistics`] reports as loss. Nor is it unlimited: see [`STREAK_LIMIT`].
#![forbid(unsafe_code)]

use std::cell::Cell;
use std::io;
use std::time::Duration;

/// Most faults in a row, with no frame and no full wait between them, before the capture ends.
/// An interface that flaps gives one fault and then quiet waits, so only a socket that can no
/// longer wait at all gets here. With [`MAX_BACKOFF`] that takes about a second.
pub(crate) const STREAK_LIMIT: u32 = 16;
/// Longest pause after a fault. The caller's own wait bounds it too.
pub(crate) const MAX_BACKOFF: Duration = Duration::from_millis(100);

/// The fault code for a socket that cannot be used any longer.
pub(crate) fn socket_fault() -> io::Error {
    io::Error::other("capture_socket_fault")
}

/// What one poll and at most one receive found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// The whole wait passed and nothing arrived.
    Idle,
    /// A signal ended the wait.
    Interrupted,
    /// A frame of this whole length. `gap`: the socket also reported an error.
    Frame { len: usize, gap: bool },
    /// The socket said it was readable, and it was not.
    Spurious,
    /// The socket reported an error it survives. Frames may have been missed.
    Gap,
}

impl Step {
    pub(crate) fn is_gap(self) -> bool {
        matches!(self, Step::Gap | Step::Frame { gap: true, .. })
    }
}

/// Judge one `poll` result and, when the socket is worth reading, the one receive that follows.
/// `ready` is `poll`'s own result and `revents` its answer for the socket.
pub(crate) fn step(
    ready: io::Result<i32>,
    revents: libc::c_short,
    receive: impl FnOnce() -> io::Result<usize>,
) -> io::Result<Step> {
    match ready {
        Err(error) => return survive(error),
        Ok(0) => return Ok(Step::Idle),
        Ok(_) => {}
    }
    // A closed descriptor or a shut socket never recovers: do not read it.
    if revents & (libc::POLLNVAL | libc::POLLHUP) != 0 {
        return Err(socket_fault());
    }
    let failed = revents & libc::POLLERR != 0;
    match receive() {
        Ok(len) => Ok(Step::Frame { len, gap: failed }),
        Err(error) => match survive(error)? {
            // The error `poll` saw is gone, and what it was is not known.
            Step::Interrupted | Step::Spurious if failed => Ok(Step::Gap),
            step => Ok(step),
        },
    }
}

/// The step an errno stands for, or the error itself when it ends the capture. An errno that is
/// not listed ends it.
fn survive(error: io::Error) -> io::Result<Step> {
    match error.raw_os_error() {
        Some(libc::EINTR) => Ok(Step::Interrupted),
        // The same number as EWOULDBLOCK on Linux.
        Some(libc::EAGAIN) => Ok(Step::Spurious),
        Some(libc::ENETDOWN | libc::ENETUNREACH | libc::ENOBUFS) => Ok(Step::Gap),
        _ => Err(error),
    }
}

/// Counts gaps for the loss report, and bounds faults in a row.
#[derive(Debug, Default)]
pub(crate) struct Guard {
    streak: Cell<u32>,
    gaps: Cell<u64>,
}

impl Guard {
    /// Account for one step. Returns the pause to take before the next one, or the fault that
    /// ends the capture once [`STREAK_LIMIT`] is reached.
    pub(crate) fn settle(&self, step: Step) -> io::Result<Duration> {
        if step.is_gap() {
            self.gaps.set(self.gaps.get().saturating_add(1));
        }
        let streak = match step {
            Step::Idle | Step::Frame { .. } => 0,
            // Neither progress nor a fault: a signal must not extend a streak, nor hide one.
            Step::Interrupted => return Ok(Duration::ZERO),
            Step::Spurious | Step::Gap => self.streak.get().saturating_add(1),
        };
        self.streak.set(streak);
        if streak >= STREAK_LIMIT {
            return Err(socket_fault());
        }
        Ok(backoff(streak))
    }

    /// Faults survived so far, each of which may have lost frames.
    pub(crate) fn gaps(&self) -> u64 {
        self.gaps.get()
    }
}

/// No pause for a lone fault, then 2 ms doubling to [`MAX_BACKOFF`].
fn backoff(streak: u32) -> Duration {
    match streak {
        0 | 1 => Duration::ZERO,
        _ => Duration::from_millis(1 << (streak - 1).min(10)).min(MAX_BACKOFF),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(code: i32) -> io::Error {
        io::Error::from_raw_os_error(code)
    }
    fn polled(revents: libc::c_short, received: io::Result<usize>) -> io::Result<Step> {
        step(Ok(1), revents, || received)
    }
    /// A step that must be decided without touching the socket.
    fn unread(ready: io::Result<i32>, revents: libc::c_short) -> io::Result<Step> {
        step(ready, revents, || panic!("the socket was read"))
    }

    #[test]
    fn a_wait_that_ends_early_or_empty_reads_nothing() {
        assert_eq!(unread(Ok(0), 0).unwrap(), Step::Idle);
        assert_eq!(unread(Err(os(libc::EINTR)), 0).unwrap(), Step::Interrupted);
        // poll left revents alone when it failed: whatever is in there is not an answer.
        assert_eq!(unread(Err(os(libc::EINTR)), libc::POLLNVAL).unwrap(), Step::Interrupted);
        assert_eq!(unread(Err(os(libc::EAGAIN)), 0).unwrap(), Step::Spurious);
        for code in [libc::EBADF, libc::EFAULT, libc::EINVAL] {
            assert_eq!(unread(Err(os(code)), 0).unwrap_err().raw_os_error(), Some(code));
        }
    }

    #[test]
    fn a_dead_descriptor_is_a_fault_and_is_never_read() {
        for revents in [
            libc::POLLNVAL,
            libc::POLLHUP,
            libc::POLLHUP | libc::POLLIN,
            libc::POLLHUP | libc::POLLERR,
            libc::POLLNVAL | libc::POLLERR | libc::POLLIN,
        ] {
            let error = unread(Ok(1), revents).unwrap_err();
            assert_eq!(error.to_string(), "capture_socket_fault", "revents {revents:#x}");
        }
    }

    /// The interface-flap bug: POLLERR alone used to end the capture.
    #[test]
    fn an_interface_flap_is_a_gap_however_it_is_first_seen() {
        for code in [libc::ENETDOWN, libc::ENETUNREACH, libc::ENOBUFS] {
            for revents in [libc::POLLERR, libc::POLLERR | libc::POLLIN, libc::POLLIN] {
                let step = polled(revents, Err(os(code))).unwrap();
                assert_eq!(step, Step::Gap, "errno {code} revents {revents:#x}");
            }
        }
        // The error went between the poll and the read: still reported, never as plain idle.
        for code in [libc::EAGAIN, libc::EINTR] {
            assert_eq!(polled(libc::POLLERR, Err(os(code))).unwrap(), Step::Gap);
        }
        let queued = polled(libc::POLLERR | libc::POLLIN, Ok(60)).unwrap();
        assert_eq!(queued, Step::Frame { len: 60, gap: true });
        assert!(queued.is_gap());
    }

    #[test]
    fn readable_without_an_error_is_not_a_gap() {
        assert_eq!(polled(libc::POLLIN, Ok(60)).unwrap(), Step::Frame { len: 60, gap: false });
        assert_eq!(polled(libc::POLLIN, Err(os(libc::EAGAIN))).unwrap(), Step::Spurious);
        assert_eq!(polled(libc::POLLIN, Err(os(libc::EINTR))).unwrap(), Step::Interrupted);
        for step in [Step::Idle, Step::Interrupted, Step::Spurious, Step::Frame { len: 1, gap: false }] {
            assert!(!step.is_gap(), "{step:?}");
        }
    }

    #[test]
    fn every_other_errno_ends_the_capture_with_itself() {
        for code in 1..=133 {
            let survivable = [libc::EINTR, libc::EAGAIN, libc::ENETDOWN, libc::ENETUNREACH, libc::ENOBUFS];
            for revents in [libc::POLLIN, libc::POLLERR] {
                match polled(revents, Err(os(code))) {
                    Ok(_) => assert!(survivable.contains(&code), "errno {code} survived"),
                    Err(error) => {
                        assert!(!survivable.contains(&code), "errno {code} ended the capture");
                        assert_eq!(error.raw_os_error(), Some(code));
                    }
                }
            }
        }
        for code in [libc::EBADF, libc::ENODEV, libc::ENXIO, libc::ENOTSOCK, libc::ECONNRESET] {
            assert!(polled(libc::POLLERR, Err(os(code))).is_err());
        }
        assert!(polled(libc::POLLERR, Err(io::Error::other("no errno"))).is_err());
    }

    /// Settle `step` until the guard gives up: the steps allowed and the pauses taken.
    fn until_fault(guard: &Guard, step: Step) -> (u32, Duration) {
        let (mut allowed, mut paused) = (0, Duration::ZERO);
        while let Ok(pause) = guard.settle(step) {
            assert!(pause <= MAX_BACKOFF);
            allowed += 1;
            paused += pause;
            assert!(allowed < 1000, "{step:?} never ended");
        }
        (allowed, paused)
    }

    #[test]
    fn a_socket_that_can_no_longer_wait_ends_instead_of_spinning() {
        for step in [Step::Gap, Step::Spurious] {
            let guard = Guard::default();
            let (allowed, paused) = until_fault(&guard, step);
            assert_eq!(allowed, STREAK_LIMIT - 1);
            assert!(paused >= Duration::from_millis(500), "gave up after only {paused:?}");
            assert!(paused <= Duration::from_secs(2), "gave up only after {paused:?}");
            // And it stays ended.
            assert!(guard.settle(step).is_err());
        }
        // Mixing the two kinds, or taking signals in between, does not get round the limit.
        let guard = Guard::default();
        let mut faults = 0;
        for step in [Step::Gap, Step::Interrupted, Step::Spurious].into_iter().cycle() {
            faults += u32::from(step != Step::Interrupted);
            if guard.settle(step).is_err() {
                break;
            }
        }
        assert_eq!(faults, STREAK_LIMIT);
    }

    #[test]
    fn a_flapping_interface_is_survived_for_as_long_as_it_flaps() {
        let guard = Guard::default();
        for _ in 0..1000 {
            for _ in 0..3 {
                guard.settle(Step::Gap).unwrap();
            }
            guard.settle(Step::Idle).unwrap();
            guard.settle(Step::Gap).unwrap();
            guard.settle(Step::Frame { len: 60, gap: false }).unwrap();
        }
        assert_eq!(guard.gaps(), 4000);
    }

    #[test]
    fn only_a_possible_loss_counts_as_a_gap() {
        let guard = Guard::default();
        for step in [Step::Idle, Step::Interrupted, Step::Spurious, Step::Frame { len: 60, gap: false }] {
            guard.settle(step).unwrap();
        }
        assert_eq!(guard.gaps(), 0);
        guard.settle(Step::Gap).unwrap();
        guard.settle(Step::Frame { len: 60, gap: true }).unwrap();
        assert_eq!(guard.gaps(), 2);
        // The fault that ends the capture is counted too.
        let (allowed, _) = until_fault(&guard, Step::Gap);
        assert_eq!(guard.gaps(), 2 + u64::from(allowed) + 1);
        guard.gaps.set(u64::MAX);
        let _ = guard.settle(Step::Gap);
        assert_eq!(guard.gaps(), u64::MAX);
    }

    #[test]
    fn a_lone_fault_costs_no_wait_and_repeats_cost_more() {
        assert_eq!(backoff(0), Duration::ZERO);
        assert_eq!(backoff(1), Duration::ZERO);
        assert_eq!(backoff(2), Duration::from_millis(2));
        assert_eq!(backoff(7), Duration::from_millis(64));
        for streak in 8..100 {
            assert_eq!(backoff(streak), MAX_BACKOFF);
        }
        assert_eq!(backoff(u32::MAX), MAX_BACKOFF);
    }
}
