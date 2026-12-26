//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
pub(crate) fn monotonic_ns() -> Option<u64> {
    read_ns(libc::CLOCK_MONOTONIC)
}

/// `CLOCK_BOOTTIME` in nanoseconds: the clock domain of `/proc` starttime
/// ticks (field 22 counts boot-relative ticks), so thread births date against
/// hook attach completions without a suspend-sensitive conversion. Returns
/// `None` exactly when the clock read fails.
pub(crate) fn boot_ns() -> Option<u64> {
    read_ns(libc::CLOCK_BOOTTIME)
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

fn read_ns(clock: libc::clockid_t) -> Option<u64> {
    let mut timestamp = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: `clock_gettime` initializes `timestamp` on success.
    if unsafe { libc::clock_gettime(clock, timestamp.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the successful call above initialized `timestamp`.
    let timestamp = unsafe { timestamp.assume_init() };
    let seconds = u64::try_from(timestamp.tv_sec).ok()?;
    let nanos = u64::try_from(timestamp.tv_nsec).ok()?;
    seconds.checked_mul(1_000_000_000)?.checked_add(nanos)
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
