//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which run of a library a call belongs to.
//!
//! A program may end its library (`C_Finalize`) and start it again
//! (`C_Initialize`) while another thread is still inside a call. Handle
//! numbers mean something else afterwards, so such a call must not touch the
//! sessions, keys and operations of the new run. This is the one place that
//! decides it, for the model of the keys as for the reducers of the operations.

/// What is known of the starts and ends of one library in one program.
///
/// Points in time are plain numbers of any one clock: the model counts in
/// places of the record, the reducers in nanoseconds.
///
/// Two threads may end and start the library together, and then the calls can
/// return in the wrong order. But a library that stands still cannot be ended,
/// so a start still open came before such an end; and one that runs is not
/// started, so an end still open came before such a start.
///
/// Whether the library runs is not known at the start of a capture and after a
/// loss. It then counts as standing still. If that is wrong, one start is
/// overlooked, and `from` is right all the same: the end before it was seen.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LibraryRun {
    /// A call that began before this belongs to an earlier run.
    from: u64,
    /// Where the last successful start returned.
    started: u64,
    /// The last thing seen is a successful start.
    runs: bool,
    /// A successful start that began before this preceded an end already seen.
    late_starts: u64,
    /// A successful end that began before this preceded a start already seen.
    late_ends: u64,
}

impl LibraryRun {
    /// A successful `C_Finalize` returned at `end`.
    pub(crate) fn ended(&mut self, end: u64) {
        if !self.runs {
            self.late_starts = end;
        }
        self.from = self.from.max(end);
        self.runs = false;
    }

    /// A successful `C_Initialize` lasted from `begin` to `end`. The library
    /// may already run before `end`, so other threads may use it from `begin`.
    /// A start on a running library ends nothing by itself: some libraries
    /// count their users.
    pub(crate) fn started(&mut self, begin: u64, end: u64) {
        if self.runs {
            self.late_ends = end;
        } else {
            self.from = self.from.max(begin);
        }
        self.started = self.started.max(end);
        self.runs = true;
    }

    /// Like [`Self::started`], at `end`, when it is known that a `C_Finalize`
    /// still open then has ended the run before.
    pub(crate) fn restarted(&mut self, end: u64) {
        self.started(end, end);
        self.from = self.from.max(end);
    }

    /// Something was lost: whether the library runs is not known any more.
    pub(crate) fn lose_track(&mut self) {
        self.runs = false;
    }

    /// The last thing seen is a successful start.
    pub(crate) fn runs(&self) -> bool {
        self.runs
    }

    /// Whether a call that began at `begin` belongs to an earlier run. One that
    /// was told "not initialized" does so too when it began during the start.
    pub(crate) fn is_over_for(&self, begin: u64, told_not_initialized: bool) -> bool {
        begin < self.from || (told_not_initialized && begin < self.started)
    }

    /// Whether a successful `C_Finalize` that began at `begin` ended the run
    /// before this one, although it returns only now.
    pub(crate) fn end_is_late(&self, begin: u64) -> bool {
        begin < self.late_ends
    }

    /// Whether a successful `C_Initialize` that began at `begin` started a run
    /// that has ended already, although it returns only now.
    pub(crate) fn start_is_late(&self, begin: u64) -> bool {
        begin < self.late_starts
    }
}
