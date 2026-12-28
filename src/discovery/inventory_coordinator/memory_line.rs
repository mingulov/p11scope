//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// When the memory line prints next, and the start-up memory it compares with.
    pub(crate) struct MemoryLine {
        /// A0 memory-line cadence: first line at 60 s, then every 60 s.
        memory_cadence: crate::memory_counters::MemoryCadence,
        /// A0 floor row: the observer's own RSS sampled once at
        /// coordinator construction (the discovery-baseline proxy A1
        /// refines against smaps).
        memory_baseline_rss_kb: Option<u64>,
    }
}

impl MemoryLine {
    pub(crate) fn new() -> Self {
        Self {
            memory_cadence: crate::memory_counters::MemoryCadence::new(),
            // Gated on diagnostics (Minor 1): the default path pays no
            // `/proc/self/status` read at construction.
            memory_baseline_rss_kb: crate::memory_counters::baseline_rss_if_diagnostics(
                crate::run::capture_diagnostics_on(),
            ),
        }
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// A0 snapshot over the coordinator's owned structures (R1-R4,
    /// R6, metadata). Read-only; the R3 aggregation is O(edges) on
    /// the emit path, never on the hot path.
    pub(crate) fn memory_snapshot(
        &self,
        elapsed_secs: u64,
    ) -> crate::memory_counters::MemorySnapshot {
        crate::memory_counters::MemorySnapshot::for_inventory(
            elapsed_secs,
            crate::memory_counters::InventoryLens {
                adapter: self.adapter.memory_lens(),
                native: self.native_memory_lens(),
                registry: self.registry.memory_lens(),
                history: self.engine.memory_history_lens(),
                model: self.joint_capture.memory_lens(),
                ownership: self.pairs.ownership().memory_row(),
                metadata_rows: self
                    .caller_metadata
                    .as_ref()
                    .map(|lane| lane.frame().memory_row()),
                metadata_table: self.caller_metadata.as_ref().map(|lane| lane.table_row()),
                baseline_rss_kb: self.memory_line.memory_baseline_rss_kb,
            },
            p11scope_ebpf_common::RING_BYTES,
        )
    }

    /// A0 periodic emit, called once per pass: one `-v` stderr
    /// `p11scope: memory` line every 60 s.
    pub(crate) fn maybe_emit_memory_line(&mut self) {
        if !crate::run::capture_diagnostics_on() {
            return;
        }
        let now = crate::clock::now();
        if !self.memory_line.memory_cadence.due(now) {
            return;
        }
        self.memory_line.memory_cadence.mark(now);
        let elapsed = self.memory_line.memory_cadence.elapsed_secs(now);
        crate::memory_counters::emit_line(&self.memory_snapshot(elapsed));
    }

    /// A0 end-of-run line, called once when the run ends.
    pub(crate) fn emit_memory_end_line(&self) {
        if !crate::run::capture_diagnostics_on() {
            return;
        }
        crate::memory_counters::emit_line(
            &self.memory_snapshot(
                self.memory_line
                    .memory_cadence
                    .elapsed_secs(crate::clock::now()),
            ),
        );
    }

    /// R1 native-retention rows: every coordinator-owned per-ever map
    /// that the pass prune bounds, so a soak attributes the native lane
    /// instead of lumping it into the RSS residual.
    fn native_memory_lens(&self) -> crate::memory_counters::NativeRetentionLens {
        use crate::memory_counters::{HEAP_MAP_ENTRY, counter_row};
        use std::mem::size_of;
        let preadmission = self
            .coverage
            .capture()
            .map_or(0, |capture| capture.preadmission.len);
        let binder = self.binder.retention_rows();
        let [exec_exe, exec_pruned, exec_loss_domains, exe_probe_cache] =
            self.exec_stash.retention();
        let programs = self.programs.retention();
        let (seen_programs, seen_program_bytes) = self.engine.unseen.retained();
        let [pair_targets, pair_counts] = self.pairs.retention();
        let [pair_tombstones, pair_totals] = self.pruned_pairs.retention();
        let [
            pair_folded,
            pair_fold_lost,
            pair_fold_lost_overflow,
            pair_fold_lost_poisoned,
        ] = self.folded_pairs.retention();
        let [pending_ids, placement_generations] = self.placement.retention();
        crate::memory_counters::NativeRetentionLens {
            // One row for both views of the exec records: the line has to
            // stay one atomic write.
            exec_exe: crate::memory_counters::CounterRow {
                len: exec_exe.len.saturating_add(programs.len),
                bytes: exec_exe.bytes.saturating_add(programs.bytes),
            },
            exec_pruned,
            exec_loss_domains,
            pair_targets,
            pair_counts,
            pair_tombstones,
            pair_totals,
            pair_folded,
            pair_fold_lost,
            pair_fold_lost_overflow,
            pair_fold_lost_poisoned,
            preadmission: counter_row(
                preadmission,
                size_of::<(u32, PreadmissionEntry)>(),
                HEAP_MAP_ENTRY,
            ),
            pending_ids,
            placement_generations,
            recoveries: self.recovery.retention(),
            rendered_callers: self.fold.retention(),
            ever_enumerated: counter_row(seen_programs, seen_program_bytes, HEAP_MAP_ENTRY),
            scan_freshness: counter_row(
                self.engine.budget.pass_owner_ref().cursor().examined_len(),
                size_of::<(u32, Option<u64>)>(),
                HEAP_MAP_ENTRY,
            ),
            proven_images: self.semantic_tail.retention(),
            exe_probe_cache,
            binder: crate::memory_counters::CounterRow {
                len: binder.exec_ns.len.saturating_add(binder.cookies.len),
                bytes: binder.exec_ns.bytes.saturating_add(binder.cookies.bytes),
            },
        }
    }
}
