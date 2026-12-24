//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/events.rs

use super::*;

/// Where one [`EventWriter`] delivers its lines: a rotated file set,
/// or the inherited stdout (`--event-log -`) with bounded-wait shed.
pub(super) enum EventSink {
    File(File),
    Stdout(StdoutEventSink),
}

/// The stdout event sink (`--event-log -`): every line goes to the
/// inherited stdout through the descriptor-safe transport
/// ([`crate::sink::stdout_transport_on_fd`]), never interleaved with
/// other stdout text (the runner refuses stdout rivals and moves the
/// human summary to stderr). A commit batch shares one bounded wait:
/// [`StdoutEventSink::begin_batch`] opens it, every line draws from
/// it, and a line that cannot be delivered in what remains is shed
/// and counted — never retried, never a stall. Shed lines keep their
/// consumed sequence numbers, so a slow or closed reader shows as seq
/// gaps accounted by `lost_lines`/`lost_bytes` (terminal `ended` and
/// the stderr notices), never as silent loss. A shed that leaves a
/// partial line repairs the framing with one newline before the next
/// line, so every delivered line still starts at a line boundary.
pub(super) struct StdoutEventSink {
    pub(super) inner: StdoutInner,
    pub(super) budget: Duration,
    pub(super) deadline: Option<Instant>,
    pub(super) mid_line: bool,
    pub(super) lost_lines: u64,
    pub(super) lost_bytes: u64,
    pub(super) reported_lines: u64,
    pub(super) reported_bytes: u64,
    pub(super) first_reason: Option<String>,
    pub(super) first_kind: Option<&'static str>,
}

/// Why a stdout line shed: a stable machine label (the report's
/// `event_output.reason`) plus the human text for the stderr notice.
pub(super) struct ShedReason {
    pub(super) kind: &'static str,
    pub(super) text: String,
}

impl ShedReason {
    pub(super) fn new(kind: &'static str, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }
}

/// One bounded line write: delivered whole, or shed with the count of
/// bytes that did land (a partial line needs its framing repaired).
pub(super) enum LineOutcome {
    Delivered,
    Shed {
        delivered: usize,
        reason: ShedReason,
    },
}

impl StdoutEventSink {
    pub(super) fn new(inner: StdoutInner, budget: Duration) -> Self {
        Self {
            inner,
            budget,
            deadline: None,
            mid_line: false,
            lost_lines: 0,
            lost_bytes: 0,
            reported_lines: 0,
            reported_bytes: 0,
            first_reason: None,
            first_kind: None,
        }
    }

    /// Open the bounded wait for one commit batch: every line of the
    /// batch draws from it, so a stalled reader stalls a batch by at
    /// most `budget` in total before lines start shedding with
    /// counters. Idempotent: each batch begins explicitly.
    pub(super) fn begin_batch(&mut self) {
        // Overflow is unreachable (millisecond budgets), and fails
        // safe if it ever happens: a zero budget sheds, never stalls.
        let start = crate::clock::now();
        self.deadline = Some(start.checked_add(self.budget).unwrap_or(start));
    }

    pub(super) fn remaining(&self) -> Duration {
        self.deadline
            .map(|end| end.saturating_duration_since(crate::clock::now()))
            .unwrap_or_default()
    }

    /// Deliver one complete line (trailing newline included), or shed
    /// and count it. Never fails: loss is accounting, not an error.
    pub(super) fn write_line(&mut self, line: &[u8]) {
        if self.deadline.is_none() {
            self.begin_batch();
        }
        // A previously shed partial line must end before the next
        // line starts, or the two join into one corrupt line (whose
        // bytes would then be miscounted as delivered). While the
        // repair cannot land, this line sheds whole: its bytes never
        // land, so framing stays repairable on the next line. The
        // repair byte belongs to the already-counted partial line,
        // so only the reason is kept, never a second count.
        if self.mid_line {
            match self.write_bounded(b"\n") {
                LineOutcome::Delivered => self.mid_line = false,
                LineOutcome::Shed { reason, .. } => {
                    self.shed_whole(line.len(), reason);
                    return;
                }
            }
        }
        match self.write_bounded(line) {
            LineOutcome::Delivered => {}
            LineOutcome::Shed { delivered, reason } => {
                self.lost_lines = self.lost_lines.saturating_add(1);
                self.lost_bytes = self
                    .lost_bytes
                    .saturating_add(line.len().saturating_sub(delivered) as u64);
                self.mid_line = delivered > 0;
                self.note_reason(reason);
            }
        }
    }

    /// Count one line shed whole (its repair failed, so none of its
    /// bytes may land).
    pub(super) fn shed_whole(&mut self, len: usize, reason: ShedReason) {
        self.lost_lines = self.lost_lines.saturating_add(1);
        self.lost_bytes = self.lost_bytes.saturating_add(len as u64);
        self.note_reason(reason);
    }

    /// Keep the first shed reason, text and label together.
    pub(super) fn note_reason(&mut self, reason: ShedReason) {
        if self.first_reason.is_none() {
            self.first_reason = Some(reason.text);
            self.first_kind = Some(reason.kind);
        }
    }

    /// Write `rest` within the batch budget: nonblocking writes with
    /// sliced `poll` waits for room. A spent budget sheds the
    /// remainder (slow reader); a transport error sheds immediately
    /// without waiting (a closed reader never stalls). Readiness,
    /// timeouts and hangups never count as progress: only the next
    /// write reports the truth, so a dead peer still reads as
    /// broken pipe.
    pub(super) fn write_bounded(&mut self, mut rest: &[u8]) -> LineOutcome {
        let mut delivered = 0usize;
        loop {
            if rest.is_empty() {
                return LineOutcome::Delivered;
            }
            match self.inner.write(rest) {
                Ok(0) => {
                    return LineOutcome::Shed {
                        delivered,
                        reason: ShedReason::new(
                            "zero_write",
                            "stdout accepted zero bytes from a nonempty line",
                        ),
                    };
                }
                Ok(wrote) => {
                    delivered += wrote;
                    rest = &rest[wrote..];
                    continue;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => {
                    return LineOutcome::Shed {
                        delivered,
                        reason: describe_write_error(&error),
                    };
                }
            }
            let remaining = self.remaining();
            if remaining.is_zero() {
                return LineOutcome::Shed {
                    delivered,
                    reason: ShedReason::new(
                        "slow_reader",
                        "slow reader: the batch bounded wait expired",
                    ),
                };
            }
            let slice = remaining.min(SINK_POLL_SLICE);
            // Ceiling milliseconds: a sub-millisecond remainder still
            // waits instead of spinning. The slice cap keeps the
            // conversion within poll's i32 range.
            let timeout = slice.as_nanos().div_ceil(1_000_000) as i32;
            let mut fd = libc::pollfd {
                fd: self.inner.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: poll only accesses this one initialized pollfd.
            let ready = unsafe { libc::poll(&raw mut fd, 1, timeout) };
            if ready < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return LineOutcome::Shed {
                        delivered,
                        reason: describe_write_error(&error),
                    };
                }
                // A signal cut the slice short: the next write round
                // re-checks the budget, so an interrupting stall
                // still sheds on time.
            } else if fd.revents & libc::POLLNVAL != 0 {
                return LineOutcome::Shed {
                    delivered,
                    reason: ShedReason::new(
                        "invalid_descriptor",
                        "stdout descriptor became invalid",
                    ),
                };
            }
        }
    }

    /// Loss since the last call: the per-batch stderr delta. `None`
    /// when nothing new shed.
    pub(super) fn take_loss_delta(&mut self) -> Option<(u64, u64)> {
        if self.lost_lines == self.reported_lines && self.lost_bytes == self.reported_bytes {
            return None;
        }
        let delta = (
            self.lost_lines.saturating_sub(self.reported_lines),
            self.lost_bytes.saturating_sub(self.reported_bytes),
        );
        self.reported_lines = self.lost_lines;
        self.reported_bytes = self.lost_bytes;
        Some(delta)
    }
}
