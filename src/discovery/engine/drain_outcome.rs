//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// An incomplete terminal pull owns its exact off-ring prefix: move-only, so
/// the prefix has exactly one owner (this error or the batch it moves
/// into). A work-quantum stop, a shared-storage stop and a transport
/// failure are three distinct meanings; none is ever an empty observation.
pub(crate) struct IncompleteTerminalDrain {
    pub(crate) records: Vec<DiscoveryRecord>,
    pub(crate) malformed: u64,
    pub(crate) unvalidated_records: u64,
    /// The drain stopped at its work quantum, not on a failure: the prefix is
    /// exact and the rest is still queued on the ring for the next drain.
    pub(crate) backlog: bool,
    /// The drain stopped at the shared 4,096-item allowance with the queue
    /// not observed empty: the prefix is exact, the rest stays unread, and
    /// the operation retries only after owned items settle. Never complete.
    pub(crate) capacity_blocked: bool,
    /// Prefix records already moved into the terminal batch when this signal
    /// was rebuilt after the move. `records` is empty then; the count keeps
    /// the retry diagnostic exact without a second owned copy.
    pub(super) moved_to_batch: usize,
    pub(super) cause: String,
}

impl IncompleteTerminalDrain {
    pub(crate) fn new(
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        unvalidated_records: u64,
        cause: anyhow::Error,
    ) -> Self {
        Self {
            records,
            malformed,
            unvalidated_records,
            backlog: false,
            capacity_blocked: false,
            moved_to_batch: 0,
            cause: cause.to_string(),
        }
    }

    pub(crate) fn backlog(records: Vec<DiscoveryRecord>, malformed: u64) -> Self {
        Self {
            records,
            malformed,
            unvalidated_records: 0,
            backlog: true,
            capacity_blocked: false,
            moved_to_batch: 0,
            cause: DISCOVERY_DRAIN_BACKLOG_REASON.into(),
        }
    }

    pub(crate) fn capacity_blocked(
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        unvalidated_records: u64,
    ) -> Self {
        Self {
            records,
            malformed,
            unvalidated_records,
            backlog: false,
            capacity_blocked: true,
            moved_to_batch: 0,
            cause: DISCOVERY_CAPACITY_BLOCKED_REASON.into(),
        }
    }
}

impl std::fmt::Debug for IncompleteTerminalDrain {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IncompleteTerminalDrain")
            .field("records", &self.records.len())
            .field("malformed", &self.malformed)
            .field("unvalidated_records", &self.unvalidated_records)
            .field("backlog", &self.backlog)
            .field("capacity_blocked", &self.capacity_blocked)
            .field("moved_to_batch", &self.moved_to_batch)
            .field("cause", &self.cause)
            .finish()
    }
}

impl std::fmt::Display for IncompleteTerminalDrain {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let retained = self.records.len().saturating_add(self.moved_to_batch);
        write!(
            formatter,
            "{}; {} terminal record{} retained for retry",
            self.cause,
            retained,
            if retained == 1 { "" } else { "s" },
        )
    }
}

impl std::error::Error for IncompleteTerminalDrain {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RetirementCause {
    ExecRefresh,
    ExpectedRemoval,
    GenerationLost,
}

impl RetirementCause {
    pub(super) fn merge(self, incoming: Self) -> Self {
        use RetirementCause::{ExecRefresh, ExpectedRemoval, GenerationLost};
        match (self, incoming) {
            (GenerationLost, _) | (_, GenerationLost) => GenerationLost,
            (ExpectedRemoval, _) | (_, ExpectedRemoval) => ExpectedRemoval,
            (ExecRefresh, ExecRefresh) => ExecRefresh,
        }
    }
}

pub(crate) struct DeferredDiscoveryItem {
    pub(crate) before_ns: u64,
    pub(crate) after_ns: u64,
    pub(crate) item: crate::events::DiscoveryItem,
    pub(crate) terminal_batch: Option<TerminalBatch>,
}

impl std::fmt::Debug for DeferredDiscoveryItem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeferredDiscoveryItem")
            .field("before_ns", &self.before_ns)
            .field("after_ns", &self.after_ns)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for DeferredDiscoveryItem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("pause-owned discovery item requires coordinator classification")
    }
}

impl std::error::Error for DeferredDiscoveryItem {}

/// A nested collector pulled fresh session records while a pressure service
/// pass owned the dispatch order. The pulled prefix is stashed behind the
/// parked records by the service pass itself; this error only tells the
/// nested caller its operation cannot complete in this episode. It is never
/// empty, complete, backlog or failure evidence.
#[derive(Debug)]
pub(super) struct PressureOrderingBlocked;

impl std::fmt::Display for PressureOrderingBlocked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "a nested collection would dispatch fresh records ahead of parked discovery records",
        )
    }
}

impl std::error::Error for PressureOrderingBlocked {}

/// A dequeue refused for shared-storage capacity: the pull stopped at the
/// allowance with the queue not observed empty. Collectors map it to a
/// capacity-blocked drain that retains its exact prefix; it is never
/// empty, complete, backlog or failure evidence.
#[derive(Debug)]
pub(crate) struct DiscoveryCapacityBlocked;

impl std::fmt::Display for DiscoveryCapacityBlocked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "the live discovery pull stopped at the shared storage allowance with records still unread",
        )
    }
}

impl std::error::Error for DiscoveryCapacityBlocked {}

/// What a pressure service pass must leave untouched. `pids` names every
/// pid an undispatched owned record requires; `block_all` shields every
/// retained context when some owned record's ownership cannot be narrowed
/// to a pid at all.
#[derive(Debug, Clone, Default)]
pub(super) struct PressureProtection {
    pub(super) pids: BTreeSet<u32>,
    pub(super) block_all: bool,
}

/// The capture's `--prearm-module` pin call (packet 6.13, R2-D1-1/2/3):
/// pinned once at startup, all-or-nothing, and retained for the capture's
/// lifetime. One input (one pin call over every path, so the shared
/// accounting holds), resolved fresh against the current pin set before
/// each plan build.
pub(super) struct PrearmInput {
    pub(super) pins: PinnedObjects,
    pub(super) inputs: Vec<PrearmPinnedInput>,
}
