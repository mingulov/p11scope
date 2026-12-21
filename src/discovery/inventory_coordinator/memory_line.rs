//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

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
                ownership: self.count_ownership.memory_row(),
                metadata_rows: self
                    .caller_metadata
                    .as_ref()
                    .map(|lane| lane.frame().memory_row()),
                metadata_table: self.caller_metadata.as_ref().map(|lane| lane.table_row()),
                baseline_rss_kb: self.memory_baseline_rss_kb,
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
        let now = std::time::Instant::now();
        if !self.memory_cadence.due(now) {
            return;
        }
        self.memory_cadence.mark(now);
        let elapsed = self.memory_cadence.elapsed_secs(now);
        crate::memory_counters::emit_line(&self.memory_snapshot(elapsed));
    }

    /// A0 end-of-run line, called once when the run ends.
    pub(crate) fn emit_memory_end_line(&self) {
        if !crate::run::capture_diagnostics_on() {
            return;
        }
        crate::memory_counters::emit_line(
            &self.memory_snapshot(self.memory_cadence.elapsed_secs(std::time::Instant::now())),
        );
    }

    /// R1 native-retention rows: every coordinator-owned per-ever map
    /// that the pass prune bounds, so a soak attributes the native lane
    /// instead of lumping it into the RSS residual.
    fn native_memory_lens(&self) -> crate::memory_counters::NativeRetentionLens {
        use crate::memory_counters::{HEAP_MAP_ENTRY, counter_row};
        use std::mem::size_of;
        let preadmission = self
            .capture
            .as_ref()
            .map_or(0, |capture| capture.preadmission.len);
        let binder = self.binder.retention_rows();
        crate::memory_counters::NativeRetentionLens {
            exec_exe: counter_row(
                self.exec_exe.len(),
                size_of::<(DomainCookie, StashedExec)>(),
                0,
            ),
            exec_pruned: counter_row(
                self.exec_pruned.len(),
                size_of::<(DomainCookie, u64)>(),
                HEAP_MAP_ENTRY,
            ),
            exec_loss_domains: counter_row(
                self.exec_loss_domains.len(),
                size_of::<NativeDomainId>(),
                HEAP_MAP_ENTRY,
            ),
            pair_targets: counter_row(
                self.pair_targets.len(),
                size_of::<(PairKey, PairTarget)>(),
                HEAP_MAP_ENTRY,
            ),
            pair_counts: counter_row(
                self.pair_counts.len(),
                size_of::<(PairKey, HeldPairCount)>(),
                0,
            ),
            pair_tombstones: counter_row(
                self.pair_dropped_tombstones.len(),
                size_of::<(PairKey, PrunedPairBase)>(),
                0,
            ),
            pair_totals: counter_row(
                self.pair_dropped_totals.len(),
                size_of::<(PairKeyClass, DroppedPairTotal)>(),
                0,
            ),
            pair_folded: counter_row(
                self.pair_folded.len(),
                size_of::<(PairKey, FoldedPair)>(),
                0,
            ),
            pair_fold_lost: counter_row(
                self.pair_fold_lost.len(),
                size_of::<PairKey>(),
                HEAP_MAP_ENTRY,
            ),
            pair_fold_lost_overflow: counter_row(
                self.pair_fold_lost_overflow.len(),
                size_of::<PairKey>(),
                HEAP_MAP_ENTRY,
            ),
            pair_fold_lost_poisoned: counter_row(
                self.pair_fold_lost_poisoned.len(),
                size_of::<PairKeyClass>(),
                HEAP_MAP_ENTRY,
            ),
            preadmission: counter_row(
                preadmission,
                size_of::<(u32, PreadmissionEntry)>(),
                HEAP_MAP_ENTRY,
            ),
            pending_ids: counter_row(
                self.pending_ids.len(),
                size_of::<(u64, PendingCountObservation)>(),
                0,
            ),
            placement_generations: counter_row(
                self.placement_generations.len(),
                size_of::<(PairKey, Option<u64>)>(),
                0,
            ),
            recoveries: counter_row(
                self.recoveries.len(),
                size_of::<(PairKey, PairRecovery)>(),
                HEAP_MAP_ENTRY,
            ),
            rendered_callers: counter_row(
                self.rendered_callers.len(),
                size_of::<CallerId>(),
                HEAP_MAP_ENTRY,
            ),
            ever_enumerated: counter_row(
                self.ever_enumerated.len(),
                size_of::<(u32, Option<u64>)>(),
                HEAP_MAP_ENTRY,
            ),
            scan_freshness: counter_row(
                self.engine.budget.pass_owner_ref().cursor().examined_len(),
                size_of::<(u32, Option<u64>)>(),
                HEAP_MAP_ENTRY,
            ),
            proven_images: counter_row(
                self.proven_images.len(),
                size_of::<((NativeDomainId, u64), u64)>(),
                HEAP_MAP_ENTRY,
            ),
            exe_probe_cache: counter_row(
                self.exe_probe_cache.len(),
                size_of::<(String, Option<(u64, u64)>)>(),
                crate::memory_counters::HEAP_MODULE_KEY,
            ),
            binder: crate::memory_counters::CounterRow {
                len: binder.exec_ns.len.saturating_add(binder.cookies.len),
                bytes: binder.exec_ns.bytes.saturating_add(binder.cookies.bytes),
            },
        }
    }
}
