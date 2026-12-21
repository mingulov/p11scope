//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/records.rs

use super::*;

pub(in crate::discovery::engine) struct PendingEndedPidRetirement {
    pub(in crate::discovery::engine) owner: ProcessView,
    pub(in crate::discovery::engine) proof: crate::attach::EndedPidRetirement,
}

/// Test-only clone of one pre-mutation candidate: the pins and modules an
/// entry built, as `apply_candidate` received them.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct CapturedCandidateForTest {
    pub(crate) pinned: PinnedObjects,
    pub(crate) modules: Vec<ReconciledModule>,
}
pub(in crate::discovery::engine) struct LoaderPlanCache {
    pub(in crate::discovery::engine) revision: u64,
    pub(in crate::discovery::engine) broad_admit: bool,
    pub(in crate::discovery::engine) counter_hint: bool,
    pub(in crate::discovery::engine) plan: plan::AttachPlan,
}
pub(in crate::discovery::engine) fn candidate_publication_disposition(
    retired: bool,
    publication: &Result<()>,
) -> ApplyDisposition {
    if retired || publication.is_err() {
        ApplyDisposition::ConservativeRetirement
    } else {
        ApplyDisposition::Accepted
    }
}

/// Corroboration facts staged across the Facts phase (§1.8). Every
/// buffer is measured, reserved and filled strided; `storage` holds one
/// lease per reservation. Index buffers (`module_by_object`,
/// `module_objects`, `live_views`, `module_provider_objects`,
/// `slot_index`) keep per-entry work logarithmic.
pub(in crate::discovery::engine) struct CollectedFacts {
    pub(in crate::discovery::engine) step: FactsStep,
    pub(in crate::discovery::engine) substep: u8,
    pub(in crate::discovery::engine) index: usize,
    pub(in crate::discovery::engine) measured: bool,
    pub(in crate::discovery::engine) measure_bytes: usize,
    pub(in crate::discovery::engine) skips: VecDeque<Skipped>,
    pub(in crate::discovery::engine) table_skips: VecDeque<Skipped>,
    pub(in crate::discovery::engine) plan_skipped: VecDeque<Skipped>,
    pub(in crate::discovery::engine) corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    pub(in crate::discovery::engine) fallbacks: Vec<ManifestFallback>,
    pub(in crate::discovery::engine) invalidated_modules: BTreeSet<plan::ModuleId>,
    pub(in crate::discovery::engine) invalidated_fallbacks: BTreeSet<(u32, u32)>,
    pub(in crate::discovery::engine) claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    pub(in crate::discovery::engine) tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    pub(in crate::discovery::engine) drop_tables: BTreeSet<SelectionTableKey>,
    pub(in crate::discovery::engine) active_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    pub(in crate::discovery::engine) drop_claims: Vec<SelectionClaimKey>,
    pub(in crate::discovery::engine) drop_cursor: Option<SelectionClaimKey>,
    pub(in crate::discovery::engine) claims_cursor: Option<SelectionClaimKey>,
    pub(in crate::discovery::engine) tables_cursor: Option<SelectionTableKey>,
    pub(in crate::discovery::engine) dedup: BTreeSet<(String, String)>,
    pub(in crate::discovery::engine) plan_dedup: BTreeSet<(String, String)>,
    pub(in crate::discovery::engine) module_by_object: BTreeMap<PinnedObjectId, (usize, u8)>,
    pub(in crate::discovery::engine) module_objects: BTreeSet<PinnedObjectId>,
    pub(in crate::discovery::engine) live_views: BTreeSet<ProcessViewId>,
    pub(in crate::discovery::engine) module_provider_objects:
        BTreeMap<(ProcessViewId, PinnedTimingKey), PinnedObjectId>,
    pub(in crate::discovery::engine) slot_index: BTreeMap<plan::AttachKey, usize>,
    pub(in crate::discovery::engine) active_keys: BTreeSet<plan::AttachKey>,
    pub(in crate::discovery::engine) scratch: Option<plan::AttachPlan>,
    pub(in crate::discovery::engine) scratch_manifest: usize,
    pub(in crate::discovery::engine) scratch_table: usize,
    pub(in crate::discovery::engine) scratch_storage: Option<ResourceLease>,
    pub(in crate::discovery::engine) storage: Vec<ResourceLease>,
    /// Leases paying for buffers Install makes live (claims, tables,
    /// corroboration, fallbacks, skips). They move into the installed
    /// backing at Install step 4; `storage` keeps the graph-private
    /// index leases until their Reclaim step drains them.
    pub(in crate::discovery::engine) live_storage: Vec<ResourceLease>,
}
impl CollectedFacts {
    pub(in crate::discovery::engine) fn new() -> Self {
        Self {
            step: FactsStep::Overlay,
            substep: 0,
            index: 0,
            measured: false,
            measure_bytes: 0,
            skips: VecDeque::new(),
            table_skips: VecDeque::new(),
            plan_skipped: VecDeque::new(),
            corroboration: Vec::new(),
            fallbacks: Vec::new(),
            invalidated_modules: BTreeSet::new(),
            invalidated_fallbacks: BTreeSet::new(),
            claims: BTreeMap::new(),
            tables: BTreeMap::new(),
            drop_tables: BTreeSet::new(),
            active_tables: BTreeMap::new(),
            drop_claims: Vec::new(),
            drop_cursor: None,
            claims_cursor: None,
            tables_cursor: None,
            dedup: BTreeSet::new(),
            plan_dedup: BTreeSet::new(),
            module_by_object: BTreeMap::new(),
            module_objects: BTreeSet::new(),
            live_views: BTreeSet::new(),
            module_provider_objects: BTreeMap::new(),
            slot_index: BTreeMap::new(),
            active_keys: BTreeSet::new(),
            scratch: None,
            scratch_manifest: 0,
            scratch_table: 0,
            scratch_storage: None,
            storage: Vec::new(),
            live_storage: Vec::new(),
        }
    }

    /// Advance to the next row with a fresh measure/fill cursor.
    pub(in crate::discovery::engine) fn advance(&mut self, step: FactsStep) {
        self.step = step;
        self.substep = 0;
        self.index = 0;
        self.measured = false;
        self.measure_bytes = 0;
        self.drop_cursor = None;
        self.claims_cursor = None;
        self.tables_cursor = None;
    }
}
