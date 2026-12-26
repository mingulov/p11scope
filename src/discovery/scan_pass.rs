//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! One per-pass budget owner for every scope and mode (admission owner 2).
//!
//! Every scope charges work and I/O through [`ScanPassOwner`], and every
//! pass boundary renews through [`ScanPassOwner::end_pass`]: per-pass
//! allowances, never a constant raise. A tripped nonzero work ceiling
//! renews with a counted exhaustion and the refused tail retries first
//! from the [`ResumeCursor`]; the Detailed I/O allowance renews
//! silently (trips surface via member rows) and whole-file hashing
//! carries its charged offset across passes; collection stops and
//! zero caps never admit. [`CaptureWorkBudget`](super::scan::CaptureWorkBudget)
//! keeps the retained caches, identity stores and disclosure tallies
//! and delegates every budget interaction here.

use super::scan::{
    ActiveInventoryWindow, BudgetDomain, COLLECTION_STOP_REASON, CollectionWork,
    DEFAULT_WORK_CEILING, DiscoveryPolicy, INTERFACE_WINDOW_CEILING_REASON, IO_CEILING_REASON,
    InspectedFileKey, InventoryWindowLimits, SCAN_CLOCK_REASON, SCAN_DEADLINE_REASON,
    ScanCheckpoint, ScanLimits, ScannedEntry, ScannedInterface, ScannedTable,
    TABLE_WINDOW_CEILING_REASON, WORK_CEILING_REASON, WindowId, WindowReceipt, WindowToken,
};
use scopekit_procfs::maps::{Device, MapEntry, ObjectKey};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

mod decode_cursor;
mod decode_cursor_store;
mod looked;
mod member_outcome;
mod owner_cursors;
mod owner_io;
mod owner_resume;
mod owner_stop;
mod owner_window;
mod resume_cursor;
mod resume_history;
mod too_large;
pub(crate) use self::decode_cursor::*;
pub(crate) use self::decode_cursor_store::*;
pub(crate) use self::looked::*;
pub(crate) use self::member_outcome::*;
pub(crate) use self::owner_io::*;
use self::owner_window::*;
pub(crate) use self::resume_cursor::*;
pub(crate) use self::resume_history::*;
pub(crate) use self::too_large::*;

#[cfg(test)]
thread_local! {
    /// How many committed-progress summaries (each a fingerprint hash)
    /// this thread computed: the publication-cost seam for the resume
    /// twins.
    pub(crate) static PROGRESS_SUMMARIES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// One per-pass budget for every scope: work and I/O allowances,
/// stop latch, inventory windows, collection hook and the resume
/// cursor. Detailed allowances are per-pass (renewed at
/// [`ScanPassOwner::end_pass`]); Inventory windows renew through
/// their own begin/finish lifecycle; the lifetime I/O total is
/// retained for headroom reporting.
#[derive(Debug, Clone)]
pub(crate) struct ScanPassOwner {
    limits: ScanLimits,
    policy: DiscoveryPolicy,
    domain: Option<Arc<BudgetDomain>>,
    collection_work: Option<CollectionWork>,
    work_ceiling: u64,
    work_units: u64,
    /// `work_units` when the current pass began.
    pass_start_work: u64,
    pass_io_bytes: u64,
    attempted_io_bytes: u64,
    active_window: Option<ActiveInventoryWindow>,
    last_window: Option<WindowId>,
    active_scan: Option<ScanCheckpoint>,
    next_scan_serial: u64,
    window_exhaustions: u64,
    interval_exhaustions: u64,
    deadline_ns: Option<u64>,
    #[cfg(test)]
    last_installed_deadline: Option<u64>,
    scan_stop_reason: Option<&'static str>,
    scan_stop_reported: bool,
    cursor: ResumeCursor,
    hash_resume: BTreeMap<InspectedFileKey, (u64, u64)>,
    hash_resume_seq: u64,
    decode: DecodeResume,
}

impl ScanPassOwner {
    /// A Detailed owner from scan limits (budget construction).
    pub(crate) fn from_limits(limits: ScanLimits) -> Self {
        Self {
            limits,
            policy: DiscoveryPolicy::DetailedLegacy,
            domain: None,
            collection_work: None,
            work_ceiling: DEFAULT_WORK_CEILING,
            work_units: 0,
            pass_start_work: 0,
            pass_io_bytes: 0,
            attempted_io_bytes: 0,
            active_window: None,
            last_window: None,
            active_scan: None,
            next_scan_serial: 0,
            window_exhaustions: 0,
            interval_exhaustions: 0,
            deadline_ns: None,
            #[cfg(test)]
            last_installed_deadline: None,
            scan_stop_reason: None,
            scan_stop_reported: false,
            cursor: ResumeCursor::default(),
            hash_resume: BTreeMap::new(),
            hash_resume_seq: 0,
            decode: DecodeResume::default(),
        }
    }

    /// Leave `bytes` of the pass's I/O allowance from here on (tests of
    /// where the allowance stops).
    #[cfg(test)]
    pub(crate) fn set_io_left_for_test(&mut self, bytes: u64) {
        self.limits.total_bytes = self.pass_io_bytes.saturating_add(bytes);
    }

    /// A Detailed owner with a work ceiling and I/O allowances.
    #[cfg(test)]
    pub(crate) fn detailed(work_ceiling: u64, io_bytes: u64) -> Self {
        Self::from_limits(ScanLimits {
            per_object_bytes: io_bytes,
            total_bytes: io_bytes,
        })
        .with_work_ceiling(work_ceiling)
    }

    #[cfg(test)]
    fn with_work_ceiling(mut self, work_ceiling: u64) -> Self {
        self.work_ceiling = work_ceiling;
        self
    }

    /// An Inventory owner; windows renew through their own lifecycle.
    pub(crate) fn inventory(limits: crate::discovery::scan::InventoryDiscoveryLimits) -> Self {
        Self {
            limits: ScanLimits {
                per_object_bytes: limits.per_operation_bytes,
                total_bytes: limits.window.io_bytes,
            },
            policy: DiscoveryPolicy::Inventory(limits),
            domain: Some(Arc::new(BudgetDomain)),
            collection_work: None,
            work_ceiling: DEFAULT_WORK_CEILING,
            work_units: 0,
            pass_start_work: 0,
            pass_io_bytes: 0,
            attempted_io_bytes: 0,
            active_window: None,
            last_window: None,
            active_scan: None,
            next_scan_serial: 0,
            window_exhaustions: 0,
            interval_exhaustions: 0,
            deadline_ns: None,
            #[cfg(test)]
            last_installed_deadline: None,
            scan_stop_reason: None,
            scan_stop_reported: false,
            cursor: ResumeCursor::default(),
            hash_resume: BTreeMap::new(),
            hash_resume_seq: 0,
            decode: DecodeResume::default(),
        }
    }

    pub(crate) fn cursor(&self) -> &ResumeCursor {
        &self.cursor
    }

    pub(crate) fn cursor_mut(&mut self) -> &mut ResumeCursor {
        &mut self.cursor
    }

    pub(crate) fn policy(&self) -> DiscoveryPolicy {
        self.policy
    }

    pub(crate) fn limits(&self) -> ScanLimits {
        self.limits
    }

    /// Lifetime attempted I/O, retained for headroom reporting; the
    /// per-pass allowance is separate and renews at `end_pass`.
    pub(crate) fn attempted_io_bytes(&self) -> u64 {
        self.attempted_io_bytes
    }

    /// Work charged this pass (Detailed) or tallied this capture
    /// (Inventory windows). Tests only.
    #[cfg(test)]
    pub(crate) fn work_units(&self) -> u64 {
        self.work_units
    }

    /// Snapshot the consumed allowance (see [`super::scan::BudgetConsumption`]).
    pub(crate) fn consumption_snapshot(&self) -> super::scan::BudgetConsumption {
        super::scan::BudgetConsumption {
            work_units: self.work_units,
            attempted_io_bytes: self.attempted_io_bytes,
        }
    }

    pub(crate) fn window_exhaustions(&self) -> u64 {
        self.window_exhaustions
    }

    /// Passes that tripped the work ceiling: the count behind the
    /// per-interval exhaustion gap. Sticky and never reset.
    #[cfg(test)]
    pub(crate) fn interval_exhaustions(&self) -> u64 {
        self.interval_exhaustions
    }

    pub(crate) fn set_collection_work(&mut self, work: CollectionWork) {
        self.collection_work = Some(work);
    }

    pub(crate) fn has_collection_work(&self) -> bool {
        self.collection_work.is_some()
    }

    pub(crate) fn poll_collection(&mut self, units: u64) -> bool {
        self.collection_checkpoint(units)
    }

    fn collection_checkpoint(&mut self, units: u64) -> bool {
        let Some(work) = &self.collection_work else {
            return true;
        };
        if self.scan_stop_reason.is_some() {
            return false;
        }
        if !(work.0)(units) {
            self.set_scan_stop(COLLECTION_STOP_REASON);
            return false;
        }
        true
    }

    /// Set the work ceiling (tests of where a ceiling stops).
    #[cfg(test)]
    pub(crate) fn set_work_ceiling_for_test(&mut self, units: u64) {
        self.work_ceiling = units;
    }

    /// The DetailedLegacy work ceiling (the pin wrapper's futility
    /// check and the no-capture-credit twin read it back).
    pub(crate) fn work_ceiling(&self) -> u64 {
        self.work_ceiling
    }

    /// Set charged work directly (overflow tests). Tests only.
    #[cfg(test)]
    pub(crate) fn set_work_units_for_test(&mut self, units: u64) {
        self.work_units = units;
    }

    /// Set the scan serial directly (overflow tests). Tests only.
    #[cfg(test)]
    pub(crate) fn set_next_scan_serial_for_test(&mut self, serial: u64) {
        self.next_scan_serial = serial;
    }

    pub(crate) fn has_active_scan(&self) -> bool {
        self.active_scan.is_some()
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod departed_history_tests;

#[cfg(test)]
mod departed_prune_tests;
