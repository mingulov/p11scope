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

/// `CLOCK_MONOTONIC` in nanoseconds; `None` exactly when the read fails.
#[inline]
pub(crate) fn monotonic_ns() -> Option<u64> {
    #[cfg(test)]
    if let Some(ns) = posed::nanoseconds() {
        return Some(ns);
    }
    scopekit_process::clock::monotonic_ns()
}

/// `CLOCK_BOOTTIME`, as [`monotonic_ns`].
#[inline]
pub(crate) fn boot_ns() -> Option<u64> {
    #[cfg(test)]
    if let Some(ns) = posed::nanoseconds() {
        return Some(ns);
    }
    scopekit_process::clock::boot_ns()
}

/// The clocks that set a record's stamp against a start time.
pub(crate) fn record_clocks() -> Option<crate::process::RecordClocks> {
    #[cfg(test)]
    if posed::nanoseconds().is_some() {
        return crate::process::RecordClocks::from_readings(monotonic_ns, boot_ns);
    }
    crate::process::RecordClocks::read()
}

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
        /// Where the nanoseconds of a posed clock begin.
        static ZERO: Cell<Option<Instant>> = const { Cell::new(None) };
    }

    /// The first instant [`pose_all`] shows, and how far each reading moves it:
    /// two readings of the real clock are never the same instant.
    const FIRST_NS: u64 = 1_000_000_000_000;
    const READING: Duration = Duration::from_nanos(100);

    /// This thread's clock is posed while it lives.
    pub(crate) struct Posed(());

    pub(crate) fn pose() -> Posed {
        NOW.set(Some(Instant::now()));
        Posed(())
    }

    /// As [`pose`], for the nanoseconds of both clocks too: nothing that this
    /// thread does depends on the real time then.
    pub(crate) fn pose_all() -> Posed {
        let posed = pose();
        ZERO.set(NOW.get());
        posed
    }

    /// The clock of a scene that has all its times from [`pose_all`].
    pub(crate) fn scene_clock() -> Option<fn() -> Option<u64>> {
        ZERO.get().map(|_| monotonic_ns as fn() -> Option<u64>)
    }

    /// So much time goes by.
    pub(crate) fn advance(by: Duration) {
        NOW.set(NOW.get().map(|now| now + by));
    }

    pub(super) fn nanoseconds() -> Option<u64> {
        let zero = ZERO.get()?;
        advance(READING);
        let since = NOW.get()?.duration_since(zero);
        u64::try_from(since.as_nanos()).ok()?.checked_add(FIRST_NS)
    }

    /// Runs `action` in each sleep of this thread while its clock is posed.
    pub(crate) fn meanwhile(action: impl Fn() + 'static) {
        MEANWHILE.set(Some(Box::new(action)));
    }

    impl Drop for Posed {
        fn drop(&mut self) {
            MEANWHILE.set(None);
            NOW.set(None);
            ZERO.set(None);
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
