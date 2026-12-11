//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Clocks for deadline-bearing credits.
//!
//! Every in-tree deadline samples a clock through a shared reference
//! (`JointWorkBudget::available(&self)`), so the trait takes `&self` and
//! scripted clocks carry interior mutability.

use std::cell::Cell;
use std::time::{Duration, Instant};

/// A clock a deadline-bearing [`Credit`](crate::Credit) samples.
///
/// Production credits use [`Monotonic`]; tests and injected-clock call
/// sites (the scrub budget's `F: FnMut() -> Instant`, the retry budget's
/// `&mut dyn FnMut() -> Instant`, the retained loop clock, the cadence
/// `io.now()`) use [`ManualClock`].
pub trait Clock {
    /// The current instant.
    fn now(&self) -> Instant;
}

/// The real monotonic clock: [`Instant::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Monotonic;

impl Clock for Monotonic {
    #[inline]
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A scripted clock for tests and injected-clock call sites.
///
/// The instant only moves when the holder says so (`set`, `advance`),
/// so deadline twins never race the wall clock.
#[derive(Debug)]
pub struct ManualClock {
    now: Cell<Instant>,
}

impl ManualClock {
    /// A clock reading `at`.
    pub fn new(at: Instant) -> Self {
        Self { now: Cell::new(at) }
    }

    /// Move the clock to `at`.
    pub fn set(&self, at: Instant) {
        self.now.set(at);
    }

    /// Move the clock forward by `delta`. Panics on overflow, like all
    /// `Instant` arithmetic (some 292 years out — unreachable in tests).
    pub fn advance(&self, delta: Duration) {
        self.now.set(self.now.get() + delta);
    }
}

impl Clone for ManualClock {
    fn clone(&self) -> Self {
        Self::new(self.now.get())
    }
}

impl Clock for ManualClock {
    #[inline]
    fn now(&self) -> Instant {
        self.now.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_only_moves_when_set() {
        let start = Instant::now();
        let clock = ManualClock::new(start);
        assert_eq!(clock.now(), start);
        assert_eq!(clock.now(), start, "a read never advances the clock");
        clock.advance(Duration::from_millis(10));
        assert_eq!(clock.now(), start + Duration::from_millis(10));
        clock.set(start);
        assert_eq!(clock.now(), start);
    }

    #[test]
    fn manual_advance_accumulates() {
        let start = Instant::now();
        let clock = ManualClock::new(start);
        clock.advance(Duration::from_secs(1));
        clock.advance(Duration::from_secs(2));
        assert_eq!(clock.now(), start + Duration::from_secs(3));
    }

    #[test]
    fn manual_clone_copies_the_reading_not_the_cell() {
        let clock = ManualClock::new(Instant::now());
        let twin = clock.clone();
        assert_eq!(twin.now(), clock.now());
        twin.advance(Duration::from_secs(1));
        assert_ne!(
            twin.now(),
            clock.now(),
            "the clone reads independently afterwards"
        );
    }

    #[test]
    fn monotonic_reads_do_not_go_backwards() {
        let clock = Monotonic;
        let first = clock.now();
        assert!(clock.now() >= first);
    }
}
