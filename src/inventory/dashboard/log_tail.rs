//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard.rs

use super::*;

/// Producer-side bounded observer-log tail. Every push sanitizes
/// (control-escaping, so target-controlled bytes can never inject
/// terminal sequences) and every dropped line/byte is counted —
/// the frame header shows the counts, never silence.
pub(crate) struct LogTail {
    pub(super) lines: VecDeque<String>,
    pub(super) bytes: usize,
    pub(super) max_lines: usize,
    pub(super) max_bytes: usize,
    pub(super) dropped_lines: u64,
    pub(super) dropped_bytes: u64,
}

impl LogTail {
    pub(crate) fn new(max_lines: usize, max_bytes: usize) -> Self {
        Self {
            lines: VecDeque::new(),
            bytes: 0,
            max_lines: max_lines.max(1),
            max_bytes: max_bytes.max(1),
            dropped_lines: 0,
            dropped_bytes: 0,
        }
    }

    pub(crate) fn bounded() -> Self {
        Self::new(LOG_TAIL_MAX_LINES, LOG_TAIL_MAX_BYTES)
    }

    /// Push one sanitized diagnostic line, evicting oldest-first past
    /// the bounds with exact accounting.
    pub(crate) fn push(&mut self, line: &str) {
        let clean = escape_controls(line).into_owned();
        let kept = truncate_cell(&clean, LOG_LINE_MAX_CHARS);
        if kept.len() < clean.len() {
            self.dropped_bytes = self
                .dropped_bytes
                .saturating_add((clean.len() - kept.len()) as u64);
        }
        self.bytes = self.bytes.saturating_add(kept.len());
        self.lines.push_back(kept);
        while self.lines.len() > self.max_lines || self.bytes > self.max_bytes {
            if let Some(evicted) = self.lines.pop_front() {
                self.bytes = self.bytes.saturating_sub(evicted.len());
                self.dropped_lines = self.dropped_lines.saturating_add(1);
                self.dropped_bytes = self.dropped_bytes.saturating_add(evicted.len() as u64);
            } else {
                break;
            }
        }
    }

    pub(crate) fn snapshot(&self) -> LogSnapshot {
        LogSnapshot {
            lines: self.lines.iter().cloned().collect(),
            dropped_lines: self.dropped_lines,
            dropped_bytes: self.dropped_bytes,
        }
    }

    /// Dropped counters (tests pin the accounting; frames read them
    /// from the immutable [`LogSnapshot`]).
    #[cfg(test)]
    pub(crate) fn dropped_lines(&self) -> u64 {
        self.dropped_lines
    }

    #[cfg(test)]
    pub(crate) fn dropped_bytes(&self) -> u64 {
        self.dropped_bytes
    }
}

/// Immutable log-tail snapshot paired with a presentation frame.
#[derive(Debug, Clone)]
pub(crate) struct LogSnapshot {
    pub lines: Vec<String>,
    pub dropped_lines: u64,
    pub dropped_bytes: u64,
}

/// One display frame: an immutable presentation plus its paired log
/// tail. Both are immutable snapshots; the renderer never touches
/// capture state.
#[derive(Clone)]
pub(crate) struct DisplayFrame {
    pub presentation: Arc<Presentation>,
    pub log: LogSnapshot,
}
