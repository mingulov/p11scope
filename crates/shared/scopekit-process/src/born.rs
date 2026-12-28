//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Was a process already there when something happened?
//!
//! A start time in `/proc` counts whole clock ticks (10 ms on x86-64) on the
//! boot clock. A kernel record is stamped in nanoseconds on the monotonic
//! clock, which stands still while the machine sleeps. So the answer has a
//! third value.

use super::*;
use scopekit_procfs::host::timens_skewed;
use std::sync::OnceLock;

/// The instant that is asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// The stamp of a kernel record (`bpf_ktime_get_ns`).
    Record(u64),
    /// A reading of our own boot clock, the clock that start times count in.
    Own(u64),
}

/// Whether a process had started by an instant.
///
/// A start tick is cut down from the real start: the process started at or
/// after `tick * T` and before `(tick + 1) * T`, where T is one tick.
/// `BornLater` is said only when even the start of that tick lies after the
/// latest moment the instant can mean, so nothing a process did itself is ever
/// older than it. What this cannot see errs towards "there": a number taken
/// again within the same tick is `CannotTell(Close)`, and so is one taken
/// within as long after a record as the machine has slept since, because a
/// record's stamp does not say whether a sleep came before or after it.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum There {
    /// It had started by then.
    Yes,
    /// It started afterwards: what happened then was another's.
    BornLater,
    CannotTell(Unsure),
}

/// Why there is no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsure {
    /// The two are closer than the clocks can tell.
    Close,
    /// There is nothing to compare: no stamp, no clocks, or clocks or process
    /// numbers that are not those of the kernel's records.
    Incomparable,
}

/// The kernel clock tick in nanoseconds (`USER_HZ`), in which `/proc` counts
/// start times. 100 to the second where it cannot be asked.
pub fn clock_tick_ns() -> u64 {
    static TICK_NS: OnceLock<u64> = OnceLock::new();
    *TICK_NS.get_or_init(|| {
        // SAFETY: `sysconf` takes only the name constant and returns the
        // configured value or -1; it writes through no pointer.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let hz = if hz > 0 { hz as u64 } else { 100 };
        1_000_000_000 / hz
    })
}

/// Our monotonic and boot clocks, read to set a record's stamp against a start
/// time: their difference is how long the machine has slept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordClocks {
    monotonic_ns: u64,
    boot_ns: u64,
}

impl RecordClocks {
    /// `None` also where records cannot be set against `/proc`: a time
    /// namespace that shifts a clock, or process numbers of another PID
    /// namespace.
    pub fn read() -> Option<Self> {
        if clocks_are_shifted() || !numbering().agrees() {
            return None;
        }
        Self::from_readings(clock::monotonic_ns, clock::boot_ns)
    }

    /// The monotonic clock is read first: a pause between the two readings
    /// then makes the machine look longer asleep, which errs towards "there".
    pub fn from_readings(
        monotonic: impl FnOnce() -> Option<u64>,
        boot: impl FnOnce() -> Option<u64>,
    ) -> Option<Self> {
        let monotonic_ns = monotonic()?;
        let boot_ns = boot()?;
        Some(Self {
            monotonic_ns,
            boot_ns,
        })
    }
}

/// A process that started at `start_tick` did not start before this, on the
/// clock of the records.
pub fn not_started_before(start_tick: u64, clocks: RecordClocks) -> u64 {
    let slept = clocks.boot_ns.saturating_sub(clocks.monotonic_ns);
    (start_tick.saturating_mul(clock_tick_ns())).saturating_sub(slept)
}

/// Whether a time namespace shifts one of the clocks that we read; a BPF stamp
/// is never shifted. No such file means no time namespaces.
fn clocks_are_shifted() -> bool {
    static SHIFTED: OnceLock<bool> = OnceLock::new();
    *SHIFTED.get_or_init(
        || match std::fs::read_to_string("/proc/self/timens_offsets") {
            Ok(offsets) => ["monotonic", "boottime"]
                .iter()
                .any(|clock| timens_skewed(&offsets, clock).unwrap_or(true)),
            Err(error) => error.kind() != io::ErrorKind::NotFound,
        },
    )
}

/// Whether the process that started at `start_tick` (`/proc` `starttime`) had
/// started by `at`.
pub fn there_at(start_tick: u64, at: At) -> There {
    match at {
        At::Own(instant) => there_between(start_tick, instant, instant),
        At::Record(stamp) => record_there_at(start_tick, stamp, RecordClocks::read()),
    }
}

/// [`there_at`] for a record, against clocks that the caller has read.
pub fn record_there_at(start_tick: u64, stamp: u64, clocks: Option<RecordClocks>) -> There {
    let Some(clocks) = clocks.filter(|_| stamp != 0) else {
        return There::CannotTell(Unsure::Incomparable);
    };
    let slept = clocks.boot_ns.saturating_sub(clocks.monotonic_ns);
    there_between(start_tick, stamp, stamp.saturating_add(slept))
}

/// The instant lies between `earliest` and `latest` on the boot clock.
fn there_between(start_tick: u64, earliest: u64, latest: u64) -> There {
    let tick_ns = clock_tick_ns();
    if start_tick.saturating_mul(tick_ns) > latest {
        There::BornLater
    } else if start_tick.saturating_add(1).saturating_mul(tick_ns) <= earliest {
        There::Yes
    } else {
        There::CannotTell(Unsure::Close)
    }
}
