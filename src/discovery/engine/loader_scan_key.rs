//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// Named gap for a capture work interval that exhausted the renewing
/// work ceiling (controller ruling 11:38): fixed text, so the
/// published output keeps one entry however many intervals exhaust.
pub(crate) const WORK_INTERVAL_GAP_SUBJECT: &str = "live discovery work budget";
pub(crate) const WORK_INTERVAL_GAP_REASON: &str = "capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval";

#[cfg(test)]
impl Engine {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PendingLoaderScanKey {
    pub(super) view: ProcessViewId,
    pub(super) context: LoaderContextId,
}

/// Which loader hit a record-driven scan classifies for benign-hit
/// accounting: its own announcement, plus — for a completion — the
/// announcement it resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LoaderHitClass {
    /// An RT_ADD/RT_DELETE record's own scan.
    Announced(u32),
    /// An RT_CONSISTENT scan; `resolving` is the deferred announcement
    /// it completes, or `None` when no announcement is pending (a failed
    /// or refcount open, which fires no RT_ADD of its own).
    Consistent { resolving: Option<u32> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LoaderScanMode {
    Memory,
    MetadataOnly,
}

impl Ord for PendingLoaderScanKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.view, self.context.get()).cmp(&(other.view, other.context.get()))
    }
}

impl PartialOrd for PendingLoaderScanKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// glibc's `r_debug.r_state` values, as a loader record announces them.
pub(super) const RT_ADD: u32 = 1;
pub(super) const RT_DELETE: u32 = 2;
