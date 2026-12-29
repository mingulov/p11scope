//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

impl ApplyOutcome {
    pub(super) fn accepted(&self) -> bool {
        self.disposition == ApplyDisposition::Accepted
    }

    pub(super) fn refused(&self) -> bool {
        self.disposition == ApplyDisposition::Refused
    }

    pub(super) fn retains_intent(&self) -> bool {
        self.refused() || self.disposition == ApplyDisposition::Deferred
    }

    pub(super) fn required_complete(&self) -> bool {
        self.accepted()
            && self.stale_views.is_empty()
            && self.missing_contexts.is_empty()
            && self.static_failures.is_empty()
            && !self.left_out
    }

    pub(super) fn record_completions(
        &mut self,
        slots: &[plan::Slot],
        owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
        completed: Vec<(u32, Option<u64>)>,
    ) {
        for (index, timestamp) in completed {
            if let Some(slot) = slots.iter().find(|slot| slot.index == index) {
                self.static_completions.push((
                    slot.module_ids
                        .iter()
                        .filter_map(|module| owners.get(module).cloned())
                        .collect(),
                    timestamp,
                ));
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct DynamicExportWork {
    pub(super) context: LoaderContextId,
    pub(super) module: Option<PinnedTimingKey>,
    pub(super) object: PinnedObjectId,
    pub(super) file_offset: u64,
    pub(super) cookie: u64,
    pub(super) abi: HookAbi,
    pub(super) already_attached: bool,
    pub(super) selection_binding: Option<SelectionBindingFact>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SelectionCoverageState {
    Uncovered,
    OwnedPending(NonZeroU64),
    OwnedOpen(NonZeroU64),
    OwnedClosed(NonZeroU64),
}

impl SelectionCoverageState {
    pub(super) fn invalidate(&mut self) {
        *self = Self::Uncovered;
    }

    pub(super) fn retire(&mut self) {
        if !matches!(self, Self::OwnedClosed(_)) {
            *self = Self::Uncovered;
        }
    }

    pub(super) fn open(&mut self) {
        if let Self::OwnedPending(generation) = *self {
            *self = Self::OwnedOpen(generation);
        }
    }

    pub(super) fn close_naturally(&mut self) {
        match *self {
            Self::OwnedOpen(generation) => *self = Self::OwnedClosed(generation),
            Self::OwnedPending(_) => *self = Self::Uncovered,
            Self::Uncovered | Self::OwnedClosed(_) => {}
        }
    }

    pub(super) fn silently_covered(self) -> bool {
        matches!(self, Self::OwnedOpen(_) | Self::OwnedClosed(_))
    }
}

#[derive(Clone)]
pub(super) struct CountOnlySeedWork {
    /// The standard name of the getter.
    pub(super) name: &'static str,
    pub(super) object: PinnedObjectId,
    pub(super) object_path: String,
    pub(super) file_offset: u64,
}

/// One queued record envelope: move-only, so each record crosses dispatch
/// through exactly one owned envelope. The payload (`DiscoveryRecord`, a
/// frozen `Copy` ABI type) is still read by value for field checks, but a
/// by-value read never creates a second dispatchable owner: only this
/// envelope (or the terminal batch/error prefix it moves into) carries the
/// record to dispatch or retention.
#[derive(Clone)]
pub(super) struct QueuedDiscoveryRecord {
    pub(super) record: DiscoveryRecord,
    pub(super) terminal_owner: Option<LoaderContextId>,
    pub(super) terminal_exports: Vec<DynamicExportIdentity>,
}
