//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan.rs
//!
//! Scan limits, discovery policy and window receipts.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    pub per_object_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryWindowLimits {
    pub(crate) io_bytes: u64,
    pub(crate) work_units: u64,
    pub(crate) decoded_tables: usize,
    pub(crate) decoded_entries: usize,
    pub(crate) interfaces: usize,
}

impl InventoryWindowLimits {
    pub fn new(
        io_bytes: u64,
        work_units: u64,
        decoded_tables: usize,
        decoded_entries: usize,
        interfaces: usize,
    ) -> Result<Self, String> {
        if io_bytes == 0
            || work_units == 0
            || decoded_tables == 0
            || decoded_entries == 0
            || interfaces == 0
        {
            return Err("inventory discovery window limits must all be non-zero".into());
        }
        Ok(Self {
            io_bytes,
            work_units,
            decoded_tables,
            decoded_entries,
            interfaces,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryRetainedLimits {
    pub(super) table_keys: usize,
    pub(super) runtime_keys: usize,
    pub(super) interface_keys: usize,
    pub(super) inspection_cache_entries: usize,
    pub(super) export_cache_entries: usize,
    /// Accounted key/value payload bytes. This excludes allocator and BTree
    /// node overhead and is not a heap or RSS measurement.
    pub(super) cache_bytes: u64,
}

impl InventoryRetainedLimits {
    pub fn new(
        table_keys: usize,
        runtime_keys: usize,
        interface_keys: usize,
        inspection_cache_entries: usize,
        export_cache_entries: usize,
        cache_bytes: u64,
    ) -> Result<Self, String> {
        if table_keys == 0
            || runtime_keys == 0
            || interface_keys == 0
            || inspection_cache_entries == 0
            || export_cache_entries == 0
            || cache_bytes == 0
        {
            return Err("inventory retained discovery limits must all be non-zero".into());
        }
        Ok(Self {
            table_keys,
            runtime_keys,
            interface_keys,
            inspection_cache_entries,
            export_cache_entries,
            cache_bytes,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryDiscoveryLimits {
    pub(crate) per_operation_bytes: u64,
    pub(crate) window: InventoryWindowLimits,
    pub(super) retained: InventoryRetainedLimits,
}

impl InventoryDiscoveryLimits {
    /// The retained-file ceilings, for pass-limit reshaping that keeps
    /// the run's retained maps.
    #[cfg(test)]
    pub(crate) fn retained(&self) -> InventoryRetainedLimits {
        self.retained
    }

    pub fn new(
        per_operation_bytes: u64,
        window: InventoryWindowLimits,
        retained: InventoryRetainedLimits,
    ) -> Result<Self, String> {
        if per_operation_bytes == 0 {
            return Err("inventory per-operation byte limit must be non-zero".into());
        }
        if per_operation_bytes > window.io_bytes {
            return Err(format!(
                "inventory per-operation byte limit {per_operation_bytes} exceeds the {}-byte window",
                window.io_bytes
            ));
        }
        Ok(Self {
            per_operation_bytes,
            window,
            retained,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryPolicy {
    DetailedLegacy,
    Inventory(InventoryDiscoveryLimits),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WindowId(pub(super) u64);

impl WindowId {
    pub const fn new(id: u64) -> Self {
        Self(id)
    }
}

#[derive(Debug, Clone)]
pub struct WindowToken {
    pub(crate) domain: Arc<BudgetDomain>,
    pub(crate) id: WindowId,
}

impl PartialEq for WindowToken {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && Arc::ptr_eq(&self.domain, &other.domain)
    }
}

impl Eq for WindowToken {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCheckpoint {
    pub(crate) token: WindowToken,
    pub(crate) serial: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowReceipt {
    pub(crate) id: WindowId,
    pub(crate) io_bytes: u64,
    pub(crate) work_units: u64,
    pub(crate) stop_reason: Option<&'static str>,
}

impl WindowReceipt {
    pub const fn id(&self) -> WindowId {
        self.id
    }

    pub const fn io_bytes(&self) -> u64 {
        self.io_bytes
    }

    pub const fn work_units(&self) -> u64 {
        self.work_units
    }

    pub const fn stop_reason(&self) -> Option<&'static str> {
        self.stop_reason
    }
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            // v0.8.0: both allowances are time/progress budgets enforced
            // incrementally as bytes stream, never whole-size gates (no
            // object is refused for its own size). 256 MiB bounds one
            // operation's reads (a snapshot, a hash, one module's data
            // pages); the 512 MiB total bounds the capture. Measured
            // (cgroup-256 Task 5, 2026-09-17): libxul.so is 183,575,264
            // bytes on disk with 63,639,548 readable data bytes, so the
            // old 64 MiB allowance starved its snapshots; 256 MiB holds
            // it with margin while still bounding the worst case.
            // Numeric literal: the artifact contract parses this
            // expression to check the docs quote it.
            per_object_bytes: 256 * 1024 * 1024,
            total_bytes: DETAILED_CAPTURE_IO_BYTES,
        }
    }
}
