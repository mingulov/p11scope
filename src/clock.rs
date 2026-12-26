//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one place that reads the kernel clocks and sleeps.

#![allow(clippy::disallowed_methods)] // The owner.
use std::time::{Duration, Instant, SystemTime, SystemTimeError};

/// The monotonic clock, as a point to measure from.
#[inline]
pub(crate) fn now() -> Instant {
    #[cfg(test)]
    if let Some(now) = posed::now() {
        return now;
    }
    Instant::now()
}

/// The time on the monotonic clock since `since`.
#[inline]
pub(crate) fn elapsed(since: &Instant) -> Duration {
    now().saturating_duration_since(*since)
}

/// The wall clock.
#[inline]
pub(crate) fn system_now() -> SystemTime {
    SystemTime::now()
}

/// The wall-clock time since `since`; an error when `since` is later.
#[inline]
pub(crate) fn system_elapsed(since: &SystemTime) -> Result<Duration, SystemTimeError> {
    since.elapsed()
}

pub(crate) use scopekit_process::clock::{boot_ns, monotonic_ns};

/// Blocks the calling thread.
#[inline]
pub(crate) fn sleep(duration: Duration) {
    #[cfg(test)]
    if posed::pass(duration) {
        return;
    }
    std::thread::sleep(duration);
}

/// A clock for tests of time limits: it stands still, and a sleep moves it at
/// once. A busy machine then changes nothing.
#[cfg(test)]
pub(crate) mod posed {
    use super::*;
    use std::cell::{Cell, RefCell};

    thread_local! {
        static NOW: Cell<Option<Instant>> = const { Cell::new(None) };
        static MEANWHILE: RefCell<Option<Box<dyn Fn()>>> = const { RefCell::new(None) };
    }

    /// This thread's clock is posed while it lives.
    pub(crate) struct Posed(());

    pub(crate) fn pose() -> Posed {
        NOW.set(Some(Instant::now()));
        Posed(())
    }

    /// Runs `action` in each sleep of this thread while its clock is posed.
    pub(crate) fn meanwhile(action: impl Fn() + 'static) {
        MEANWHILE.set(Some(Box::new(action)));
    }

    impl Drop for Posed {
        fn drop(&mut self) {
            MEANWHILE.set(None);
            NOW.set(None);
        }
    }

    pub(super) fn now() -> Option<Instant> {
        NOW.get()
    }

    /// False when the clock is not posed.
    pub(super) fn pass(duration: Duration) -> bool {
        let posed = NOW.get();
        NOW.set(posed.map(|now| now + duration));
        if posed.is_some() {
            MEANWHILE.with_borrow(|action| action.iter().for_each(|act| act()));
        }
        posed.is_some()
    }
}
