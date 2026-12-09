//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

// consumed by T4: constructed only by graph callers and cursor tests.
#[allow(dead_code)]
pub(crate) struct ConservativePlanSources<'a> {
    pub(super) modules: &'a [ReconciledModule],
    pub(super) manifests: &'a [Manifest],
    pub(super) pins: &'a PinnedObjects,
    pub(super) broad_admit: bool,
}

// consumed by T4: constructed only by graph callers and cursor tests.
#[allow(dead_code)]
impl<'a> ConservativePlanSources<'a> {
    pub(crate) fn new(
        modules: &'a [ReconciledModule],
        manifests: &'a [Manifest],
        pins: &'a PinnedObjects,
        broad_admit: bool,
    ) -> Self {
        Self {
            modules,
            manifests,
            pins,
            broad_admit,
        }
    }
}

// consumed by T4: stored in the graph backing until the old canonical is reclaimed.
#[allow(dead_code)]
pub(crate) struct InstalledPlanBacking {
    pub(super) output: Option<ResourceLease>,
    pub(super) header: Option<ResourceLease>,
}

/// One lowered source piece, fully owned so the cursor can suspend and
/// resume across credits without retaining source borrows. Targets are kept
/// only as occurrence-count triples plus their keys: names feed the
/// occurrence recount, keys feed the live set.
// consumed by T4: read only inside the cursor derivation.
#[allow(dead_code)]
pub(super) struct OwnedPiece {
    pub(super) object: PinnedObjectId,
    pub(super) key: ObjectKey,
    pub(super) path: String,
    /// The scanned piece's opened file matched an operator-named `--module`
    /// input, carried from [`Discovered::module_named`]. Kept for copy
    /// fidelity; the removal-only cursor never re-admits, so no admission
    /// pass reads it back.
    pub(super) module_named: bool,
    pub(super) source: &'static str,
    pub(super) tables: Vec<TableSummary>,
    pub(super) interfaces: usize,
    pub(super) surfaces: Vec<SurfaceSummary>,
    pub(super) count_targets: Vec<(String, PinnedObjectId, u64)>,
    pub(super) skipped: Vec<Skipped>,
}

// consumed by T4: called only by the cursor lowering phase.
#[allow(dead_code)]
pub(super) fn own_piece(piece: Discovered<'_>) -> OwnedPiece {
    OwnedPiece {
        object: piece.object,
        key: piece.key,
        path: piece.path.to_owned(),
        module_named: piece.module_named,
        source: piece.source,
        tables: piece.tables,
        interfaces: piece.interfaces,
        surfaces: piece.surfaces,
        count_targets: piece
            .targets
            .iter()
            .map(|target| (target.name.to_owned(), target.object, target.file_offset))
            .collect(),
        skipped: piece.skipped,
    }
}

/// One old plan module, cached for the slot remap, refusal attribution
/// and its deciding admission class (which survives with the module).
// consumed by T4: read only inside the cursor derivation.
#[allow(dead_code)]
pub(super) struct OldModuleInfo {
    pub(super) id: ModuleId,
    pub(super) object: PinnedObjectId,
    pub(super) path: String,
    pub(super) admission_class: Option<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
// consumed by T4: transitioned only inside the cursor derivation.
#[allow(dead_code)]
pub(super) enum ConservativePlanPhase {
    New,
    Measure,
    Measured,
    Lower,
    DrainKeys,
    RecordModules,
    Replicate,
    Derive,
    CopyMaps,
    Retire,
    Ready,
    Installed,
    Cancelled,
    Refused,
    Reclaim,
    Reclaimed,
}

// consumed by T4: driven only by graph callers and cursor tests.
#[allow(dead_code)]
pub(crate) struct ConservativePlanCursor {
    pub(super) phase: ConservativePlanPhase,
    pub(super) fence: Option<PlanFence>,
    pub(super) refusal: Option<GraphRefusal>,
    pub(super) broad_admit: bool,
    // Measure (allocation-free lens only).
    pub(super) measured: usize,
    pub(super) measured_slots: usize,
    pub(super) required: Option<usize>,
    pub(super) measure_stage: u8,
    pub(super) measure_slot: usize,
    pub(super) measure_module: usize,
    pub(super) measure_source: usize,
    pub(super) measure_table: usize,
    pub(super) measure_manifest: usize,
    pub(super) measure_surface: usize,
    pub(super) measure_ordinals_after: Option<AttachKey>,
    pub(super) measure_identities_after: Option<PinnedObjectId>,
    pub(super) measure_provisional_after: Option<AttachKey>,
    pub(super) measure_reasons_after: Option<AttachKey>,
    pub(super) measure_refused: usize,
    pub(super) measure_skipped: usize,
    // Owned derivation state (allocated after the reservation).
    pub(super) storage: Option<ResourceLease>,
    pub(super) live: BTreeSet<AttachKey>,
    pub(super) pieces: Vec<OwnedPiece>,
    pub(super) groups: BTreeMap<PinnedObjectId, Vec<usize>>,
    pub(super) group_order: Vec<PinnedObjectId>,
    pub(super) manifest_orphaned: Vec<Skipped>,
    pub(super) orphan_idx: usize,
    pub(super) old_modules: Vec<OldModuleInfo>,
    pub(super) old_id_objects: BTreeMap<ModuleId, PinnedObjectId>,
    pub(super) old_objects: BTreeSet<PinnedObjectId>,
    pub(super) old_paths: BTreeSet<String>,
    pub(super) surviving_paths: BTreeSet<String>,
    pub(super) stable_ids: BTreeMap<PinnedObjectId, ModuleId>,
    pub(super) lower_source: usize,
    pub(super) lower_manifest: usize,
    pub(super) drain_piece: usize,
    pub(super) drain_target: usize,
    pub(super) record_module: usize,
    pub(super) replicate_group: usize,
    pub(super) replicate_step: u8,
    pub(super) replicate_piece: usize,
    pub(super) replicate_item: usize,
    pub(super) replicate_count_only: bool,
    pub(super) in_summary: Option<ModuleSummary>,
    pub(super) piece_tables: Vec<TableSummary>,
    pub(super) piece_surfaces: Vec<SurfaceSummary>,
    pub(super) piece_skip_occurrences: BTreeMap<(String, String), usize>,
    pub(super) seen_tables: Vec<(&'static str, TableSummary, usize)>,
    pub(super) seen_surfaces: Vec<(&'static str, SurfaceSummary, usize)>,
    pub(super) seen_skips: BTreeSet<(&'static str, String, String, usize)>,
    pub(super) counter: OccurrenceCounter<String, String>,
    pub(super) within_targets: BTreeMap<(String, PinnedObjectId, u64), usize>,
    pub(super) within_skips: BTreeMap<(String, String), usize>,
    pub(super) entries_seen: usize,
    pub(super) derive_slot: usize,
    pub(super) output_slots: Vec<Slot>,
    pub(super) output_slot_by_key: BTreeMap<AttachKey, usize>,
    pub(super) output_retired: BTreeSet<usize>,
    pub(super) output_owners: Vec<AggregateOwner>,
    pub(super) retired_by_cursor: BTreeSet<usize>,
    pub(super) ambiguous_count: usize,
    pub(super) output_modules: Vec<ModuleSummary>,
    pub(super) output_skipped: Vec<Skipped>,
    pub(super) output_surfaces: Vec<SurfaceSummary>,
    pub(super) copy_stage: u8,
    pub(super) copy_key: Option<AttachKey>,
    pub(super) copy_object: Option<PinnedObjectId>,
    pub(super) copy_provisional: Option<AttachKey>,
    pub(super) copy_reasons: Option<AttachKey>,
    pub(super) copy_index: usize,
    pub(super) output_ordinals: BTreeMap<AttachKey, BTreeSet<SlotOrdinal>>,
    pub(super) output_identities: BTreeMap<PinnedObjectId, TargetObject>,
    pub(super) output_provisional: BTreeMap<AttachKey, PinnedObjectId>,
    pub(super) output_reasons: BTreeMap<AttachKey, BTreeSet<UnprovenNames>>,
    pub(super) output_refused: Vec<(PinnedObjectId, Skipped, RefusalKind)>,
    pub(super) output_modules_skipped: Vec<Skipped>,
    pub(super) retire_slot: usize,
    pub(super) retire_key: Option<AttachKey>,
    pub(super) output_removed: Vec<u32>,
    pub(super) output_retire: Vec<Slot>,
    pub(super) output: Option<AttachPlan>,
    pub(super) delta: Option<AttachDelta>,
    pub(super) old: Option<AttachPlan>,
    pub(super) reclaim_step: u8,
}
