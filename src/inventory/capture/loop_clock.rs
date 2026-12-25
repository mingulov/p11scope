//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs

use super::*;

/// When the classic loop ends: stop requested, deadline passed, or — with
/// no deadline — after the single snapshot pass.
pub(crate) struct LoopClock<'a> {
    pub deadline: Option<Instant>,
    pub stop: &'a dyn Fn() -> bool,
    /// The user asked a second time to stop: a stop waits for no file now.
    pub second_stop: &'a dyn Fn() -> bool,
    /// The clock deadline reads use: `Instant::now` in production;
    /// tests inject a controlled clock so expiry-during-collection is
    /// established by the fixture, never raced on the wall clock.
    pub now: &'a dyn Fn() -> Instant,
    /// From one pass's end to the next pass's start.
    pub interval: Duration,
    pub tick: Duration,
    /// The service tick while a pass's collection runs on its worker.
    pub collection_tick: Duration,
}

impl LoopClock<'_> {
    pub(super) fn now(&self) -> Instant {
        (self.now)()
    }
    pub(super) fn ending(&self) -> bool {
        (self.stop)() || self.deadline.is_none_or(|end| self.now() >= end)
    }
    /// A stop the loop must honor before new work: an operator stop or a
    /// passed deadline. Unlike `ending`, no deadline reads as "run the
    /// single snapshot pass", not as "already ended" (F9).
    pub(super) fn stop_requested(&self) -> bool {
        self.stop_cause().is_some()
    }
    /// The honor-before-new-work stop with its cause, for the latches
    /// whose outcome the zero-pass diagnostic reports. Same query count
    /// as `stop_requested` (one stop read, then the deadline only when
    /// no stop is pending): the stop callback may be stateful.
    pub(super) fn stop_cause(&self) -> Option<ZeroPassCause> {
        if (self.stop)() {
            Some(ZeroPassCause::OperatorStop)
        } else if self.deadline.is_some_and(|end| self.now() >= end) {
            Some(ZeroPassCause::Deadline)
        } else {
            None
        }
    }
}

/// Why a zero-pass run stopped: the latched F9 cause, recorded at the
/// latch and never re-queried post-loop (the stop callback may be
/// stateful; the collection control's sticky latch is re-readable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZeroPassCause {
    OperatorStop,
    Deadline,
}

/// The subject of the scope gap a run that ends with zero completed
/// passes stages: the F9-success case reads as what it is instead of
/// staying silent (exit 0 and schemas unchanged).
pub(crate) const ZERO_PASS_GAP_SUBJECT: &str = "no complete collection pass";

/// The subject of the scope gap a run with a live lane stages when its
/// pass-0 collection completed past the stop and applied scan-only
/// (P1-2): modules and callers are shown, counts never attached.
pub(crate) const STOPPED_BEFORE_ATTACH_SUBJECT: &str = "stopped before attach";

/// A run that ended with zero completed passes by stop/deadline (not
/// error): the latched cause, how many completed collections were
/// discarded past the stop, and the loop's elapsed time. Both the
/// document gap and the stderr line render from this one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ZeroPassStop {
    pub(crate) cause: ZeroPassCause,
    pub(crate) discarded: u64,
    pub(crate) elapsed: Duration,
}

impl ZeroPassStop {
    pub(super) fn event(&self) -> &'static str {
        Self::cause_event(self.cause, self.discarded > 0)
    }
    /// The cause half of a stop-mid-pass gap reason, shared with the
    /// kept-pass scan-only gap (P1-2), whose collection always completed.
    pub(crate) fn cause_event(cause: ZeroPassCause, discarded: bool) -> &'static str {
        match (cause, discarded) {
            (ZeroPassCause::Deadline, true) => "deadline exceeded during pass-0 collection",
            (ZeroPassCause::OperatorStop, true) => "operator stop during pass-0 collection",
            (ZeroPassCause::Deadline, false) => "deadline already passed before pass 0 started",
            (ZeroPassCause::OperatorStop, false) => "operator stop requested before pass 0 started",
        }
    }
    pub(super) fn outcome(&self) -> String {
        if self.discarded == 0 {
            "no collection ran".to_string()
        } else if self.discarded == 1 {
            "1 completed collection discarded".to_string()
        } else {
            format!("{} completed collections discarded", self.discarded)
        }
    }
    /// The gap reason: cause plus numbers (elapsed, discards).
    pub(crate) fn gap_reason(&self) -> String {
        if self.discarded > 0 {
            format!(
                "{} ({} elapsed); {}",
                self.event(),
                elapsed_secs_2dp(self.elapsed),
                self.outcome()
            )
        } else {
            format!("{}; {}", self.event(), self.outcome())
        }
    }
    /// The stderr line: grep-able, informational, never a success claim
    /// and never an error word (a zero-pass stop is F9-success).
    pub(crate) fn stderr_line(&self) -> String {
        format!(
            "p11scope: stopped with 0 completed passes ({}; {})",
            self.event(),
            self.outcome()
        )
    }
}

/// Elapsed time as `7.16s`: seconds with two decimals, for the
/// zero-pass gap reason.
pub(super) fn elapsed_secs_2dp(elapsed: Duration) -> String {
    format!("{}.{:02}s", elapsed.as_secs(), elapsed.subsec_millis() / 10)
}
