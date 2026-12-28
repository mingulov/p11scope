//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which run of a library a call belongs to.
//!
//! A program may end its library (`C_Finalize`) and start it again
//! (`C_Initialize`) while another thread is still inside a call. Handle
//! numbers mean something else afterwards, so such a call must not touch the
//! sessions, keys and operations of the new run. This is the one place that
//! decides it, for the model of the keys as for the reducers of the operations.

use pkcs11_types::CkRv;

/// The times of the `C_OpenSession` of a session.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Opened {
    pub(crate) began: u64,
    pub(crate) returned: u64,
}

/// What an answer says is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// "Not initialized".
    Library,
    /// The session is closed or its number invalid.
    Session,
}

impl Refusal {
    pub(crate) fn of(rv: u64) -> Option<Self> {
        match CkRv(rv) {
            CkRv::CRYPTOKI_NOT_INITIALIZED => Some(Self::Library),
            CkRv::SESSION_CLOSED | CkRv::SESSION_HANDLE_INVALID => Some(Self::Session),
            _ => None,
        }
    }
}

/// What is known of the starts and ends of one library in one program.
///
/// Points in time are plain numbers of any one clock: the model counts in
/// places of the record, the reducers in nanoseconds.
///
/// Two threads may end and start the library together, and then the calls can
/// return in the wrong order. But a library that stands still cannot be ended,
/// so a start still open came before such an end; and one that runs is not
/// started, so an end still open came before such a start. One start proves one
/// end and the other way round: further ones that are open belong to later runs.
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
    /// How many of these have not returned yet.
    starts_owed: u32,
    /// A successful end that began before this preceded a start already seen,
    late_ends: u64,
    /// and this is where that start began.
    restart_began: u64,
    /// How many of these have not returned yet.
    ends_owed: u32,
}

impl LibraryRun {
    /// A successful `C_Finalize` returned at `end`.
    pub(crate) fn ended(&mut self, end: u64) {
        if !self.runs {
            self.late_starts = end;
            self.starts_owed = self.starts_owed.saturating_add(1);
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
            self.ends_owed = self.ends_owed.saturating_add(1);
            self.restart_began = begin;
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
        self.starts_owed = 0;
        self.ends_owed = 0;
    }

    /// The last thing seen is a successful start.
    pub(crate) fn runs(&self) -> bool {
        self.runs
    }

    /// The end for which [`Self::end_is_late`] holds has returned, so the start
    /// after it did begin a new run: what began before that start is over.
    pub(crate) fn late_end_returned(&mut self) {
        self.from = self.reach_of_late_end();
        self.ends_owed = self.ends_owed.saturating_sub(1);
    }

    /// Where the start began that a late end preceded.
    pub(crate) fn reach_of_late_end(&self) -> u64 {
        self.from.max(self.restart_began)
    }

    /// Whether a call that began at `begin` belongs to an earlier run. One that
    /// was told "not initialized" does so too when it began during the start.
    ///
    /// `opened` is the `C_OpenSession` of its session, if that was seen. No call
    /// can know a session before that, so an older call means an earlier session
    /// of the same number. One that was told the session is gone does so too when
    /// it began while the session was being opened.
    pub(crate) fn is_over_for(
        &self,
        begin: u64,
        refusal: Option<Refusal>,
        opened: Option<Opened>,
    ) -> bool {
        begin < self.from
            || (refusal == Some(Refusal::Library) && begin < self.started)
            || opened.is_some_and(|opened| {
                begin < opened.began
                    || (refusal == Some(Refusal::Session) && begin < opened.returned)
            })
    }

    /// Up to where a session may have been opened to be meant by a call that
    /// began at `begin` and names all sessions, or by a `C_OpenSession` that got
    /// a number in use. When the library was started meanwhile, such a call may
    /// be of the run before, and later sessions are not its own.
    pub(crate) fn reach(&self, begin: u64) -> u64 {
        if begin < self.started {
            begin
        } else {
            u64::MAX
        }
    }

    /// Whether a successful `C_Finalize` that began at `begin` ended the run
    /// before this one, although it returns only now.
    pub(crate) fn end_is_late(&self, begin: u64) -> bool {
        self.ends_owed > 0 && begin < self.late_ends
    }

    /// Whether one of the successful `C_Finalize` calls that have not returned is
    /// none of those that came before the last start. `open` is where they began.
    pub(crate) fn an_end_runs(&self, open: &[u64]) -> bool {
        one_is_not_owed(open, self.late_ends, self.ends_owed)
    }

    /// The same for successful `C_Initialize` calls and the last end.
    pub(crate) fn a_start_runs(&self, open: &[u64]) -> bool {
        one_is_not_owed(open, self.late_starts, self.starts_owed)
    }

    /// Whether a successful `C_Initialize` that began at `begin` started a run
    /// that has ended already, although it returns only now.
    pub(crate) fn start_is_late(&self, begin: u64) -> bool {
        self.starts_owed > 0 && begin < self.late_starts
    }

    /// The start for which [`Self::start_is_late`] holds has returned.
    pub(crate) fn late_start_returned(&mut self) {
        self.starts_owed = self.starts_owed.saturating_sub(1);
    }
}

/// Whether one of the calls that began at these points is none of the `owed`
/// ones, which began before `bound`. An owed call may never come: the library
/// ran before the capture, or it counts its users and was started twice.
fn one_is_not_owed(open: &[u64], bound: u64, owed: u32) -> bool {
    let may_be_owed = open.iter().filter(|begin| **begin < bound).count();
    may_be_owed < open.len() || may_be_owed > owed as usize
}
