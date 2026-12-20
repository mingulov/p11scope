//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

impl CallerRegistry {
    /// A0 lens (R2+R3): caller/module/edge tables, plus the R3 edge
    /// maps summed over materialized edges. Read-only; O(edges) on
    /// the emit path, never on the hot path.
    pub(crate) fn memory_lens(&self) -> crate::memory_counters::RegistryLens {
        use crate::memory_counters::{
            HEAP_EDGE_RECORD, HEAP_MAP_ENTRY, HEAP_MODULE_KEY, HEAP_MODULE_RECORD, counter_row,
        };
        use std::mem::size_of;
        let mut open = (0u64, 0u64);
        let mut active = (0u64, 0u64);
        let mut mechs = (0u64, 0u64);
        let mut pending = (0u64, 0u64);
        let mut detached = (0u64, 0u64);
        #[cfg(test)]
        self.note_registry_visits(self.edges.len());
        for edge in self.edges.values() {
            let Some(semantics) = edge.semantics.as_ref() else {
                continue;
            };
            let lens = semantics.memory_lens();
            open.0 += lens.open.len;
            open.1 += lens.open.bytes;
            active.0 += lens.active.len;
            active.1 += lens.active.bytes;
            mechs.0 += lens.mechs.len;
            mechs.1 += lens.mechs.bytes;
            pending.0 += lens.pending.len;
            pending.1 += lens.pending.bytes;
            detached.0 += lens.detached.len;
            detached.1 += lens.detached.bytes;
        }
        let row = |(len, bytes): (u64, u64)| crate::memory_counters::CounterRow { len, bytes };
        // Three module walks below (unbound images, departed
        // identities, departed mechs): one hoisted bump.
        #[cfg(test)]
        self.note_registry_visits(self.modules.len().saturating_mul(3));
        crate::memory_counters::RegistryLens {
            callers: counter_row(self.callers.len(), size_of::<CallerId>(), HEAP_MAP_ENTRY),
            // One range per contiguous retired-ID run, never one row
            // per retired caller: late evidence is still refused
            // exactly, and a long capture keeps this flat.
            retired: counter_row(
                self.retired.range_count(),
                size_of::<(u32, u32)>(),
                HEAP_MAP_ENTRY,
            ),
            modules: counter_row(
                self.modules.len(),
                size_of::<(ModuleId, ModuleRecord)>(),
                HEAP_MODULE_RECORD,
            ),
            edges: counter_row(
                self.edges.len(),
                size_of::<((CallerId, ModuleId), EdgeRecord)>(),
                HEAP_EDGE_RECORD,
            ),
            modules_by_key: counter_row(
                self.modules_by_key.len(),
                size_of::<(ModuleKey, ModuleId)>(),
                HEAP_MODULE_KEY,
            ),
            // Unidentified caller-image sets (capped, saturation
            // disclosed): the run-wide union and the per-module sums.
            unbound_images: counter_row(
                self.unidentified_images.len(),
                size_of::<(DomainCookie, UnboundPid)>(),
                HEAP_MODULE_KEY,
            ),
            unbound_module_images: counter_row(
                self.modules
                    .values()
                    .filter_map(|module| module.unbound_use.as_ref())
                    .map(|unbound| unbound.images.len())
                    .sum(),
                size_of::<(DomainCookie, UnboundPid)>(),
                HEAP_MODULE_KEY,
            ),
            // Folded run-wide exe groups (bounded buckets with their
            // pid samples); the retained map above plus these bound
            // the same data the live stream view clones.
            unbound_folded: counter_row(
                self.unidentified_folded.len(),
                size_of::<(UnboundFoldKey, UnboundExeGroup)>(),
                crate::memory_counters::HEAP_UNBOUND_FOLD,
            ),
            // Recently-folded cookies with their fold keys (the
            // bounded re-witness ring plus its FIFO order queue):
            // fixed cost under the ring bound.
            unbound_fold_ring: counter_row(
                self.unidentified_fold_ring.len(),
                size_of::<(DomainCookie, UnboundFoldKey)>()
                    .saturating_add(size_of::<DomainCookie>()),
                crate::memory_counters::HEAP_UNBOUND_FOLD_RING,
            ),
            // Folded departed identities and mechanism rows, summed
            // over the per-module aggregates (both bounded; saturation
            // disclosed on the rows themselves).
            departed_identities: counter_row(
                self.modules
                    .values()
                    .filter_map(|module| module.departed_use.as_ref())
                    .map(|departed| departed.identities.len())
                    .sum(),
                size_of::<(CallerId, DepartedIdentity)>(),
                HEAP_MODULE_KEY,
            ),
            departed_mechs: counter_row(
                self.modules
                    .values()
                    .filter_map(|module| module.departed_use.as_ref())
                    .map(|departed| departed.mechs.len())
                    .sum(),
                size_of::<(u64, FoldedMech)>(),
                HEAP_MODULE_KEY,
            ),
            gap_index: counter_row(
                self.gap_index.len(),
                size_of::<(RegistryGap, usize)>(),
                HEAP_MODULE_KEY,
            ),
            edge: crate::memory_counters::EdgeLens {
                open: row(open),
                active: row(active),
                mechs: row(mechs),
                pending: row(pending),
                detached: row(detached),
            },
            // Minor 2: the whole shared semantic pool (custody pins at
            // `SharedCallerPin::new`, joint grants, instance input, and
            // mechanism cells), not mechanism cells alone.
            mech_pool_used_bytes: self.semantic_resource_snapshot().charged_bytes as u64,
        }
    }

    pub(crate) fn semantic_storage_reserver(&self) -> SemanticResourceReserver {
        self.semantic_resources.reserver()
    }

    /// Provider copies and their retained containers share the reducers' one
    /// capture-wide pool. The move-only lease follows the actual allocation.
    pub(crate) fn reserve_semantic_storage(
        &self,
        bytes: usize,
    ) -> Result<
        crate::semantics_edge::resources::ResourceLease,
        crate::semantics_edge::resources::SemanticResourceRefusal,
    > {
        self.semantic_resources.reserve(bytes)
    }

    pub(crate) fn semantic_resource_snapshot(
        &self,
    ) -> crate::semantics_edge::resources::SemanticResourceSnapshot {
        self.semantic_resources.snapshot()
    }

    /// Shrink the pool to `room` bytes above its current charges, which
    /// stay owned by the capture itself (no outside lease).
    #[cfg(test)]
    pub(crate) fn clamp_semantic_resource_room_for_test(&self, room: usize) {
        let charged = self.semantic_resources.snapshot().charged_bytes;
        self.semantic_resources.reference_set_limit(charged + room);
    }

    #[cfg(test)]
    pub(crate) fn reference_semantic_resource_limit(&mut self, limit: usize) {
        assert_eq!(
            self.semantic_occupied + self.instance_semantic_occupied(),
            0
        );
        self.semantic_resources.reference_set_limit(limit);
    }

    pub(crate) fn new(limits: RegistryLimits) -> Self {
        let semantic_resources = crate::semantics_edge::resources::SemanticResourcePool::default();
        let assoc_fallback = crate::semantics_objects::journal::StagingLedger::with_resources(
            semantic_resources.reserver(),
        );
        Self {
            semantic_resources,
            instance_state: instance_input::InstanceState::default(),
            limits,
            next_module: 0,
            callers: BTreeSet::new(),
            retired: RetiredCallers::default(),
            modules: BTreeMap::new(),
            modules_by_key: BTreeMap::new(),
            edges: BTreeMap::new(),
            demand_shield: BTreeMap::new(),
            gaps: Vec::new(),
            gap_repeats: Vec::new(),
            gap_classes: Vec::new(),
            notes_suppressed: 0,
            gap_index: HashMap::new(),
            suppressed_seen: HashMap::new(),
            suppressed_hasher: std::hash::RandomState::new(),
            gaps_suppressed: 0,
            unrouted_aggregates: BTreeMap::new(),
            shed_aggregates: BTreeMap::new(),
            terminal_aggregate_retained: 0,
            exhaustion_aggregate: None,
            demoted_placed_aggregates: BTreeMap::new(),
            unproven_seed_excluded_aggregates: BTreeMap::new(),
            info_lane_pending: None,
            terminal_phase: false,
            staged: Vec::new(),
            joint_publication: None,
            quantum_touched_feeds: BTreeSet::new(),
            passes_since_session_abandon: crate::semantics_key_use::RESEED_HEALTH_CLEAN_PASSES,
            uncovered_reason: UnknownReason::ScanOnly,
            last_health_regression_ns: None,
            watches_ended_ns: None,
            counted_loss: false,
            counted_clean_exit: false,
            counted_generic_loss: false,
            coverage_gap_memo: BTreeSet::new(),
            witness_gap_memo: BTreeSet::new(),
            witness_placement: WitnessPlacement::default(),
            unbound_image_limits: UnboundImageLimits::default(),
            unidentified_images: HashMap::new(),
            unidentified_images_saturated: false,
            unidentified_pids_dropped: 0,
            unidentified_folded: HashMap::new(),
            unidentified_fold_overflow_images: 0,
            unidentified_fold_overflow_calls: 0,
            unidentified_folded_total: 0,
            unidentified_fold_ring: HashMap::new(),
            unidentified_fold_ring_order: VecDeque::new(),
            folded_mechs_global: 0,
            folded_identities_global: 0,
            folded_instances_global: 0,
            pending_count_decisions: Vec::new(),
            demoted_place_growth: HashMap::new(),
            witness_census: BindingCensus::default(),
            facts_revision: 1,
            published_revision: 0,
            endpoints_total: 0,
            callers_refused: 0,
            retired_mapping_refusals: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            semantic_occupied: 0,
            semantic_refused: 0,
            joint_grants: HashMap::new(),
            origin_grant_keys: HashSet::new(),
            validate_epoch: 0,
            grant_by_image_router: HashMap::new(),
            joint_grant_allocation: instance_input::JointGrantTableAllocation::for_entries(0)
                .expect("empty grant table has no allocation"),
            joint_grant_storage: None,
            joint_keyuse: crate::semantics_key_use::KeyUseReducer::new(),
            assoc_fallback,
            staged_disposal: None,
            #[cfg(test)]
            test_disposal_reads: std::cell::Cell::new(0),
            #[cfg(test)]
            test_registry_visits: std::cell::Cell::new(0),
            joint_feeds: 0,
            joint_accounting: false,
            key_projection: None,
            joint_direct_fallback: 0,
            joint_reseed_queue: VecDeque::new(),
            joint_reseed_queued: HashMap::new(),
            module_mapping_counts: HashMap::new(),
            entry_pass: 0,
            tick_queue: VecDeque::new(),
            tick_queued: HashSet::new(),
            release_queue: VecDeque::new(),
            release_queued: HashSet::new(),
            instance_first_observed: BTreeMap::new(),
            dirty_observe_pairs: BTreeSet::new(),
            reseed_queue: VecDeque::new(),
            reseed_queued: HashSet::new(),
            joint_take_reseed_spent: BTreeMap::new(),
            foreign_unrouted_calls: 0,
            settlement_latency: None,
            module_init: BTreeMap::new(),
            semantic_sealed: false,
        }
    }

    /// Count calls shed unrouted from a provably other caller.
    pub(crate) fn note_foreign_unrouted_calls(&mut self, count: u64) {
        self.foreign_unrouted_calls = self.foreign_unrouted_calls.saturating_add(count);
    }

    /// Calls shed unrouted from provably other callers, lifetime.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn foreign_unrouted_calls(&self) -> u64 {
        self.foreign_unrouted_calls
    }

    /// Test-only: count registry rows a scan examined.
    #[cfg(test)]
    pub(super) fn note_registry_visits(&self, rows: usize) {
        self.test_registry_visits
            .set(self.test_registry_visits.get().saturating_add(rows));
    }

    /// Test-only registry visit meter reading.
    #[cfg(test)]
    pub(crate) fn registry_visits_for_test(&self) -> usize {
        self.test_registry_visits.get()
    }

    /// Test-only registry visit meter reset.
    #[cfg(test)]
    pub(crate) fn reset_registry_visits_for_test(&self) {
        self.test_registry_visits.set(0);
    }

    /// Test-only: count instance-table rows a scan examined.
    #[cfg(test)]
    pub(super) fn note_instance_visits(&self, rows: usize) {
        self.instance_state.test_instance_visits.set(
            self.instance_state
                .test_instance_visits
                .get()
                .saturating_add(rows),
        );
    }

    /// Test-only instance-table visit meter reading.
    #[cfg(test)]
    pub(crate) fn instance_visits_for_test(&self) -> usize {
        self.instance_state.test_instance_visits.get()
    }

    /// Test-only instance-table visit meter reset.
    #[cfg(test)]
    pub(crate) fn reset_instance_visits_for_test(&self) {
        self.instance_state.test_instance_visits.set(0);
    }

    /// Fold one observed `C_Initialize` return into a module's
    /// roll-up. The finalizer taps joined (converted) and shed
    /// Events; both flow only past the lane seal.
    pub(crate) fn note_module_init(&mut self, module: ModuleId, rv: u64) {
        self.module_init.entry(module).or_default().note(rv);
    }

    /// One module's init roll-up: zeros when nothing tapped it.
    pub(crate) fn module_init_rollup(&self, module: ModuleId) -> module_init::ModuleInitRollup {
        self.module_init.get(&module).copied().unwrap_or_default()
    }

    /// Latch the run's semantic seal: from now on init returns are
    /// recorded, and a quiet module honestly reads unseen.
    pub(crate) fn set_semantic_sealed(&mut self) {
        self.semantic_sealed = true;
    }

    /// Whether the run's semantic lane sealed.
    pub(crate) fn semantic_sealed(&self) -> bool {
        self.semantic_sealed
    }

    /// Whether run-wide EVENTS loss (or an unreadable loss counter)
    /// may have hidden init evidence: init verdicts without observed
    /// proof read unknown then.
    pub(crate) fn semantic_events_lossy(&self) -> bool {
        #[cfg(test)]
        self.note_registry_visits(self.gaps.len());
        self.gaps.iter().any(|gap| {
            gap.subject == module_init::NATIVE_EVENTS_LOST
                || gap.subject == module_init::NATIVE_EVENTS_LOSS_UNKNOWN
        })
    }

    /// Enable or disable the diagnostic settlement-latency
    /// histogram. Enabling allocates the buckets; disabling drops
    /// them with their samples. Default off.
    pub(crate) fn set_diagnostic_settlement_latency(&mut self, on: bool) {
        if on {
            if self.settlement_latency.is_none() {
                self.settlement_latency = Some(Box::new(SettlementLatencyHist::new()));
            }
        } else {
            self.settlement_latency = None;
        }
    }

    /// The cumulative settlement-latency summary, when enabled.
    pub(crate) fn settlement_latency_summary(&self) -> Option<SettlementLatencySummary> {
        self.settlement_latency
            .as_deref()
            .map(SettlementLatencyHist::summary)
    }

    /// Why edges no producer covered read unknown. The scan lane leaves
    /// `ScanOnly`; the native lane (Task 6 C5) sets `NotAttached`. This
    /// only names the reason — it never makes a zero read observed.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 native lane.
    pub(crate) fn set_uncovered_reason(&mut self, reason: UnknownReason) {
        self.uncovered_reason = reason;
    }

    /// Pose the run's `--key-sizes` request on the Joint key-use
    /// reducer, so off-mode lengths drop with `size_inference_off`.
    pub(crate) fn set_joint_key_sizes(&mut self, requested: bool) {
        self.joint_keyuse.set_key_sizes(requested);
    }

    /// Keymeta Task 7 (spec §17.5): read the admitted module for
    /// one module key, if the registry projected it. The INFO drain
    /// resolves endpoint → module keys through the attach set and
    /// looks each key up here; unprojected keys refuse (`None`).
    pub(crate) fn module_by_key(&self, key: &ModuleKey) -> Option<ModuleId> {
        self.modules_by_key.get(key).copied()
    }

    /// Latch the sizes-unavailable mode on the Joint key-use
    /// reducer: the flag was on but the sizes lane failed to start,
    /// so lengths drop with `key_sizes_unavailable`.
    pub(crate) fn set_joint_key_sizes_unavailable(&mut self) {
        self.joint_keyuse.set_key_sizes_unavailable();
    }

    /// Tests-only reference wiring (N1): bind one module key to one
    /// caller edge, retained exactly as a mapped admission would
    /// leave it. Skips admission verdicts: the guarded-path tests
    /// prove feed selection, not admission.
    #[cfg(test)]
    pub(crate) fn scripted_module_edge(&mut self, key: ModuleKey, caller: CallerId) -> ModuleId {
        let module = self.modules_by_key.get(&key).copied().unwrap_or_else(|| {
            let id = ModuleId(self.next_module);
            self.next_module = self.next_module.saturating_add(1);
            let mut paths = BTreeSet::new();
            paths.insert("/scripted/driver.so".to_string());
            self.modules.insert(
                id,
                ModuleRecord {
                    id,
                    key: key.clone(),
                    paths,
                    build_id: None,
                    identity_source: None,
                    admission: AdmissionState::Admitted,
                    admission_class: None,
                    admission_endpoints: None,
                    admission_reasons: Vec::new(),
                    admission_history: Vec::new(),
                    lifecycle: ModuleLifecycle::Mapped,
                    unloaded_observed: false,
                    unbound_use: None,
                    departed_use: None,
                },
            );
            self.modules_by_key.insert(key, id);
            id
        });
        let was = self.edges.get(&(caller, module)).map(|edge| edge.mapping);
        self.edges.insert(
            (caller, module),
            EdgeRecord {
                caller,
                module,
                mapping: MappingState::Mapped,
                mapping_reason: None,
                mapping_evidence: MappingEvidence::DeepScan,
                mapping_first_seen_ns: 0,
                mapping_last_seen_ns: 0,
                mapping_interruptions: 0,
                entry_count: 0,
                entry_saturated: false,
                entry_first_seen_ns: None,
                entry_last_seen_ns: None,
                entry_in_flight: false,
                entry_rose_pass: 0,
                semantics: None,
                double_loaded: false,
                coverage: EdgeCoverage::default(),
            },
        );
        match was {
            Some(was) => self.note_edge_mapping_transition(module, was, MappingState::Mapped),
            None => self.note_edge_mapping_insert(module, MappingState::Mapped),
        }
        module
    }

    /// Whether the edge's entry count rose during the latest
    /// publication: its rose mark names this pass. The clock
    /// advance at each publication's start expires stale marks,
    /// so no clearing sweep walks the edges per pass.
    pub(crate) fn entry_rose_this_pass(&self, edge: &EdgeRecord) -> bool {
        edge.entry_rose_pass == self.entry_pass
    }

    /// The pair's observed floor from the incremental minima map
    /// (tests only): `None` once the pair holds no instances.
    #[cfg(test)]
    pub(crate) fn observe_floor_for_test(&self, caller: CallerId, module: ModuleId) -> Option<u64> {
        self.instance_first_observed.get(&(caller, module)).copied()
    }

    /// Whether any edge currently maps uncertain (tests only):
    /// the churn twin's engagement oracle. A direct map walk,
    /// unbumped: oracles measure nothing.
    #[cfg(test)]
    pub(crate) fn any_edge_uncertain_for_test(&self) -> bool {
        self.edges
            .values()
            .any(|edge| edge.mapping == MappingState::Uncertain)
    }
}
