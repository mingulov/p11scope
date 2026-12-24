//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard.rs

use super::*;

/// Bounded stderr lines (C5.3): the closing lines a dashboard run ends
/// with, and the mirror of its log lines. Their stderr may be the stalled
/// terminal or a pipe nobody reads, so every line waits only within one
/// shared budget and is shed past it (counted), never holding a pass, the
/// stop or the report. A stderr that cannot be opened sheds every line:
/// nothing here ever falls back to a blocking (or panicking) write.
pub(crate) struct Notices {
    pub(super) sink: Option<crate::sink::SinkWriter<crate::sink::StdoutInner>>,
    pub(super) left: Duration,
    /// The least wait a line gets once the budget is spent.
    pub(super) floor: Duration,
    /// After a shed the further lines shed at once (until a refill).
    pub(super) pause_after_shed: bool,
    pub(super) stalled: bool,
    pub(super) written: u64,
    pub(super) shed: u64,
}

/// The least wait a closing line gets once the shared budget is spent: a
/// terminal that recovered still takes it.
pub(super) const NOTICE_FLOOR: Duration = Duration::from_millis(5);

/// The least wait a mirrored line gets: a regular file or a pipe with
/// room takes it at once.
pub(super) const MIRROR_FLOOR: Duration = Duration::from_millis(1);

impl Notices {
    /// The closing lines, on the stderr `fd` names now: open them before
    /// a [`StderrCapture`] begins, so they reach the real stderr.
    pub(crate) fn on_fd(fd: std::os::fd::RawFd, budget: Duration) -> Self {
        Self::over_sink(crate::sink::sink_on_fd(fd).ok(), budget)
    }

    /// The mirror of the log lines on `fd`, with `budget` per pass
    /// ([`refill`](Self::refill)).
    pub(super) fn mirror_on_fd(fd: std::os::fd::RawFd, budget: Duration) -> Self {
        Self {
            floor: MIRROR_FLOOR,
            pause_after_shed: true,
            ..Self::over_sink(crate::sink::sink_on_fd(fd).ok(), budget)
        }
    }

    pub(super) fn over_sink(
        sink: Option<crate::sink::SinkWriter<crate::sink::StdoutInner>>,
        budget: Duration,
    ) -> Self {
        Self {
            sink,
            left: budget,
            floor: NOTICE_FLOOR,
            pause_after_shed: false,
            stalled: false,
            written: 0,
            shed: 0,
        }
    }

    pub(crate) fn line(&mut self, line: &str) {
        let Some(sink) = self
            .sink
            .as_mut()
            .filter(|_| !(self.pause_after_shed && self.stalled))
        else {
            self.shed += 1;
            return;
        };
        let started = crate::clock::now();
        sink.begin_tick(self.left.max(self.floor));
        let written = writeln!(sink, "{line}").and_then(|()| sink.flush());
        self.left = self.left.saturating_sub(crate::clock::elapsed(&started));
        if written.is_err() || sink.take_drops().dropped_bytes > 0 {
            self.shed += 1;
            self.stalled = true;
        } else {
            self.written += 1;
        }
    }

    /// A fresh budget (the mirror's, per pass).
    pub(super) fn refill(&mut self, budget: Duration) {
        self.left = budget;
        self.stalled = false;
    }

    /// Notices over an explicit sink (tests).
    #[cfg(test)]
    pub(crate) fn over(
        sink: crate::sink::SinkWriter<crate::sink::StdoutInner>,
        budget: Duration,
    ) -> Self {
        Self::over_sink(Some(sink), budget)
    }

    /// Lines written whole so far.
    pub(crate) fn written(&self) -> u64 {
        self.written
    }

    /// Lines shed so far.
    pub(crate) fn shed(&self) -> u64 {
        self.shed
    }
}
