//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use std::cell::Cell;

thread_local! {
    static PROBES: Cell<u64> = const { Cell::new(0) };
    static WORK: Cell<Work> = const { Cell::new(Work { stat_reads: 0, polls: 0 }) };
}

/// What asking about processes cost on this thread.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Work {
    /// Readings of a `/proc/<pid>/stat`.
    pub stat_reads: u64,
    /// Looks at a pidfd.
    pub polls: u64,
}

pub(crate) fn note_stat_read() {
    WORK.with(|work| {
        let mut now = work.get();
        now.stat_reads += 1;
        work.set(now);
    });
}

pub(crate) fn note_poll() {
    WORK.with(|work| {
        let mut now = work.get();
        now.polls += 1;
        work.set(now);
    });
}

/// The unmetered readings and polls that `body` did on this thread.
pub fn work_of<T>(body: impl FnOnce() -> T) -> (T, Work) {
    let before = WORK.with(Cell::get);
    let value = body();
    let after = WORK.with(Cell::get);
    (
        value,
        Work {
            stat_reads: after.stat_reads - before.stat_reads,
            polls: after.polls - before.polls,
        },
    )
}

pub fn probe() {
    PROBES.with(|probes| probes.set(probes.get() + 1));
}

/// Probes issued on this thread so far.
pub fn count() -> u64 {
    PROBES.with(Cell::get)
}
