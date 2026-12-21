//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/budget.rs
//!
//! Capture budget: consumption and retained counts.

use super::*;

impl CaptureWorkBudget {
    /// Snapshot the consumed allowance (see [`BudgetConsumption`]).
    pub(crate) fn consumption_snapshot(&self) -> BudgetConsumption {
        self.pass.consumption_snapshot()
    }

    #[cfg(test)]
    pub(crate) fn retained_counts(&self) -> BudgetRetainedCounts {
        BudgetRetainedCounts {
            tables: self.admitted_tables.len(),
            runtime_tables: self.admitted_runtime_tables.len(),
            interfaces: self.admitted_interfaces.len(),
            inspected: self.inspected_files.len(),
            exports: self.elf_export_facts.len(),
            bytes: self.retained_cache_bytes,
        }
    }

    #[cfg(test)]
    pub(crate) fn loader_cache_len(&self) -> usize {
        self.loader_elf_facts.len()
    }

    #[cfg(test)]
    pub(crate) fn preopen_cache_len(&self) -> usize {
        self.preopen_file_facts.len()
    }

    /// The byte counter recomputed from the retained entries themselves,
    /// for tests that pin the eviction accounting.
    #[cfg(test)]
    pub(crate) fn retained_file_bytes_recount(&self) -> u64 {
        file_fact_bytes(
            &self.inspected_files,
            &self.elf_export_facts,
            &self.table_cap_refusals,
            &self.loader_elf_facts,
            &self.preopen_file_facts,
        )
    }

    /// Test-only: how many insertion refusals ran the untouched-entry
    /// eviction scan.
    #[cfg(test)]
    pub(crate) fn eviction_scans_count(&self) -> u64 {
        self.eviction_scans
    }
}
