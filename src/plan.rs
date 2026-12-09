//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Discovered modules → one attach plan. The eBPF side has a single fixed-size
//! slot array, so every module a capture found shares one slot space: one slot per
//! unique {object, file_offset} across all of them. A target two modules both hand
//! out is attached once (attaching twice would double-count every call through it),
//! and because its counts then belong to neither module its semantics degrade to
//! COUNT_ONLY (spec §4.7). A module is never silently truncated: a partially
//! attached module would under-report a provider. Scan tables admit in
//! publication-evidence order: unresolved heuristic tables admit until the
//! per-object cap, and their spill is reported as `uncorroborated_candidates`
//! rather than refused. The demand that must fit atomically — the manifest
//! subset, the strongest table, the union of the corroborated/published
//! tables (which bypass the per-object cap), and under broad or Inventory
//! admission the complete validated union — refuses the module whole when it
//! exceeds the remaining budget. That holds for a module new to the capture
//! and for one whose sources no longer list any endpoint the capture attached
//! for it (its old endpoints retire; capture history still names it), except
//! that a shared-scope Detailed ordinary provider refused whole retries as
//! its leading-tables prefix with a named partial gap (JK-22a) — whole
//! refusal stays only when not even the strongest table fits within its
//! reserve-aware budget, or when its corroborated (published) tables
//! together do not fit. A
//! module whose sources still list such endpoints is never refused whole
//! (G-03): when what it needs next does not fit, it keeps those endpoints, no
//! prefix of the rest is attached, and the omission is reported, so it is
//! partial but never silent.
//!
//! Both discovery sources — the memory scan and a manifest — lower into `Discovered`
//! and go through the same `merge`, so there is exactly one implementation of the
//! merge rules rather than two that can drift.

use crate::discovery::identity::{
    GraphRefusal, GraphStep, PinnedObjectId, PinnedObjects, ReconciledModule, forwardable_getter,
};
pub use crate::discovery::scan::Skipped;
use crate::discovery::scan::{
    ObjectExports, ScannedEntry, ScannedInterface, ScannedTable, TableEvidenceScore,
    export_agreement, order_tables_by_evidence, published_walk, standard_ordinal,
    table_evidence_score, table_linkage, table_name_authorized, table_observation_authorized,
};
use crate::inventory_semantics::SemanticRefusal;
use crate::kinds::AliasAgreement;
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceReserver,
};
use p11scope_ebpf_common::SlotSemantics;
use p11scope_manifest::manifest::{
    Acquisition, InterfaceClassification, Manifest, ObjectRecord, Resolution, SurfaceSource,
    WalkOutcome,
};
use p11scope_manifest::maps::{Device, ObjectKey};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

mod build_entries;
mod build_lower;
mod build_manifest;
mod build_pieces;
mod conservative_budget;
mod conservative_cursor;
mod conservative_drain;
mod conservative_measure;
mod conservative_model;
mod conservative_replicate;
mod merge;
mod model_policy;
mod model_scope;
mod model_slots;
mod plan_conservative;
mod plan_extend;
mod plan_rebuild;
mod plan_retire;
mod plan_shed;
mod plan_slots;
mod plan_state;
mod plan_validate;
mod refusal_admission;
mod refusal_kinds;

pub use self::build_entries::*;
use self::build_lower::*;
pub use self::build_manifest::*;
pub use self::build_pieces::*;
pub(crate) use self::conservative_budget::*;
pub(crate) use self::conservative_model::*;
use self::merge::*;
pub use self::model_policy::*;
pub use self::model_scope::*;
pub use self::model_slots::*;
pub use self::plan_state::*;
pub(crate) use self::refusal_admission::*;
pub(crate) use self::refusal_kinds::*;

#[cfg(test)]
#[path = "plan_selection_recovery_tests.rs"]
mod selection_recovery_tests;

#[derive(Debug, Clone, PartialEq)]
pub struct AttachPlan {
    pub slots: Vec<Slot>,
    pub modules: Vec<ModuleSummary>,
    /// Heuristic tables decoded but not admitted: past the per-object cap or
    /// past the remaining global budget. Evidence, never slots — the module
    /// they were decoded from is still admitted on its strongest tables.
    pub uncorroborated_candidates: u64,
    pub skipped: Vec<Skipped>,
    /// Modules the slot ceiling cut short: refused whole, or — for a module
    /// already attached whose growth did not fit — partially covered, its
    /// endpoints kept and its growth omitted (G-03, [`is_growth_omission`]).
    pub modules_skipped: Vec<Skipped>,
    // Exact private owner for each public capacity refusal. Paths remain
    // diagnostic text and never identify capture-lifetime history. The kind
    // travels beside the reason so the engine decides on types, never on
    // wording.
    refused_module_objects: Vec<(PinnedObjectId, Skipped, RefusalKind)>,
    /// Total function records seen across every walked surface.
    pub entries_seen: usize,
    /// One entry per surface, so evidence can see discovery gaps (partial
    /// walks, failed acquisitions) even when they produced no skipped/aliased
    /// function records of their own.
    pub surfaces: Vec<SurfaceSummary>,
    /// Present-but-undecoded vendor interfaces (never walked).
    pub vendor_interfaces: usize,
    /// Outcome of the manifest-level C_GetInterfaceList enumeration.
    pub interface_list: String,
    /// Slots claimed by >=2 modules — count-only, forces PARTIAL (spec §4.7).
    pub module_ambiguous: usize,
    // Exact target -> allocated slot. Retired targets leave this index;
    // an exact reappearance revives its retired position once the engine
    // clears it, else it gets a fresh monotonic slot.
    slot_by_key: BTreeMap<AttachKey, usize>,
    // Exact target -> retired generations (at most one count-only and one
    // semantic retired position), for absence-retired slots only. Remembers
    // where a target was so a later reappearance can revive it once the
    // engine proves its links are gone and its counts final (see
    // `revivable`); never populated for descriptor-replaced slots. An
    // active key may still hold its retired other-shape generation, so a
    // flip-flop keeps both shapes within two generations per key.
    retired_keys: BTreeMap<AttachKey, RetiredPositions>,
    // Absence-retired exact targets the engine cleared for revival this
    // rebuild: their links are physically detached, a drain barrier passed
    // since, and no call is in flight. Recomputed before every live rebuild;
    // merge budgets same-target revival, and same-file cross-ID reclaim
    // (positive file identity), free and extend reoccupies their positions
    // when descriptor and names still match. Same two-generation shape as
    // `retired_keys`: the cleared subset of it, per shape.
    revivable: BTreeMap<AttachKey, RetiredPositions>,
    // Exact bootstrap targets which have not yet acquired table authority.
    provisional_get_function_list: BTreeMap<AttachKey, PinnedObjectId>,
    // Rebuild-only reclaim ticket: each new exact target computed by merge
    // as eligible to reoccupy one retired slot index, one position per key
    // and one key per position. Extend applies exactly this assignment (and
    // clears it), so merge accounting, capacity validation and allocation
    // cannot disagree about what rides free. Empty on committed plans.
    reclaimed: BTreeMap<AttachKey, usize>,
    // Every table ordinal that reached an exact target this capture. Keyed
    // like `slot_by_key`, retained only while the key's cell is live or
    // retired (`prune_capture_memory`): a retired row keeps its ordinals.
    slot_ordinals: BTreeMap<AttachKey, BTreeSet<SlotOrdinal>>,
    // Why an exact target's names stayed unknown: the union of its
    // contributors' reasons, present exactly while the slot's final names
    // are `[UNKNOWN_FUNCTION_NAME]`. An authorized name displaces both
    // `unknown` and its reasons, so a named slot never carries an entry.
    slot_unnamed_reasons: BTreeMap<AttachKey, BTreeSet<UnprovenNames>>,
    // Identity of every pinned object a live or retired slot or live module
    // used, recorded where the pins were in hand and bounded with them.
    object_identities: BTreeMap<PinnedObjectId, TargetObject>,
    // Retired slot indices. Their historical aggregate-map cells remain
    // readable; a cleared same-target revival or same-file cross-ID reclaim
    // takes an index out of this set and receives new links on it.
    retired_slots: BTreeSet<usize>,
    // Capture-lifetime ownership for every allocated aggregate cell. Active
    // topology remains in `slot_by_key` and each slot's current `module_ids`.
    aggregate_owners: Vec<AggregateOwner>,
    // Counter staging consumed these original positions, including inactive
    // published rows and never-published rollback holes. Retention only:
    // the counter directory, not this floor, records publication.
    counter_consumed_end: u32,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
    // Build input for refusal text: a metrics capture without an explicit
    // `--counter-mode` names that remedy in provider-refusal reasons. Set
    // once per build; every derivation of the plan carries it.
    counter_hint: bool,
    // Objects present in the capture's first plan input (PA-5 C1): a proxy
    // closure array gets its heuristic prefix only when here (the late-start
    // case); a closure first mapped during the capture admits only its
    // publication-authorized tables. Carried through rebuilds, never grown.
    // Generic object identity only — no provider names, offsets or symbols.
    first_plan_objects: BTreeSet<PinnedObjectId>,
    // Whether the capture's first plan admitted at least one non-closure
    // provider onto a slot (PA-9/C1). A closure without one in the first
    // plan takes no late-start prefix — it is treated like a mid-capture
    // one — so a backend decoded later still fits. Set by an initial build
    // as providers are admitted, carried through rebuilds like
    // `first_plan_objects`.
    first_plan_had_provider: bool,
    // Slots whose semantic authority rests on standard-layout scan
    // evidence only (controller ruling 2026-11-11: mechanisms without
    // --manifest), not on a manifest/confirmed table. Mechanism values
    // read through these slots publish only when they are exact members
    // of the registered CKM_* registry; other values count without
    // their number. Empty for synthetic/manifest plans.
    standard_layout_slots: BTreeSet<u32>,
    // Layout-evidence labels behind `standard_layout_slots`
    // ("interface linkage", "sole complete table", ...), for the one
    // plain coverage note. Static labels only, never provider data.
    standard_layout_evidence: BTreeSet<&'static str>,
    // Slots this lowering re-proved except for scan finished-ness: the
    // table passes the clause-1 core and every other sole-complete or
    // getter-export conjunct, but `tables_scan_finished` is false (a
    // metadata-only loader scan restores retained tables onto a fresh
    // shell it never observed). Carry permission only, consulted solely
    // by `extend_exact_prepared` against the old plan's verified basis
    // for the same exact target — never a grant, so a fresh plan built
    // from an unfinished scan stays count-only. Empty for finished
    // lowerings; remapped with `standard_layout_slots` on every
    // position change, and never carried across a merge except from the
    // fresh rebuilt lowering (a permission always reflects the newest
    // evidence, never superseded history).
    reproven_unfinished_slots: BTreeSet<u32>,
    // Plan fence for the conservative rebuild cursor: every `&mut self`
    // method bumps `mutations` first, and `token` is minted fresh per plan
    // value (`Clone` mints, so whole-plan replacement changes the token).
    // Both are transparent to `PartialEq`.
    mutations: MutationCount,
    token: PlanToken,
}

impl AttachPlan {}

pub fn ensure_capacity(plan: &AttachPlan) -> Result<(), String> {
    let required = plan.slots.len();
    plan.admission_policy
        .validate_count(required)
        .map_err(|_| {
            let available = plan.admission_policy.endpoint_limit();
            format!(
                "attach plan requires {required} slots but only {available} are available; refusing to attach a prefix"
            )
        })
}

/// A stand-in object identity for slot fixtures in other modules' unit tests.
#[cfg(test)]
pub(crate) const TEST_OBJECT: ObjectKey = ObjectKey {
    device: Device { major: 8, minor: 1 },
    inode: 42,
};

#[cfg(test)]
pub(crate) const TEST_PINNED_OBJECT: PinnedObjectId = PinnedObjectId(42);

#[cfg(test)]
fn build_from_test_sources(scanned: &[ReconciledModule], manifests: &[Manifest]) -> AttachPlan {
    build_from_test_sources_with_policy(scanned, manifests, AdmissionPolicy::detailed())
}

#[cfg(test)]
fn build_from_test_sources_with_policy(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    admission_policy: AdmissionPolicy,
) -> AttachPlan {
    build_from_sources_with(
        scanned,
        manifests,
        &[],
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        None,
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        admission_policy,
        AdmissionScope::Named,
        false,
    )
}

#[cfg(test)]
fn build(m: &Manifest) -> AttachPlan {
    let mut ids = BTreeMap::new();
    for key in m.objects.iter().filter_map(|object| object_key(m, object)) {
        let next = PinnedObjectId(ids.len() as u32);
        ids.entry(key).or_insert(next);
    }
    let (discovered, orphaned) = lower_manifest(m, |key, _| ids.get(&key).copied(), |_, _| true);
    let mut plan = merge(
        discovered.into_iter().collect(),
        m.vendor_interfaces.len(),
        acquisition_label(&m.interface_list),
        &BTreeMap::new(),
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    );
    plan.skipped.extend(orphaned);
    plan
}

// consumed by T4: constructed only by graph callers and cursor tests.

// consumed by T4: driven only by graph callers and cursor tests.
#[allow(dead_code)]
impl ConservativePlanCursor {}

// consumed by T4: polled only by graph callers and cursor tests.
#[allow(dead_code)]
impl AttachPlan {}

// consumed by T4: stepped only inside the cursor derivation.
#[allow(dead_code)]
impl ConservativePlanCursor {}

impl ConservativePlanCursor {}

/// Upper-bound label bytes for one manifest surface summary, read from the
/// source records without allocating.
// consumed by T4: used only by the cursor measure phase.
#[allow(dead_code)]
fn manifest_surface_label_bytes(
    surface: &p11scope_manifest::manifest::SurfaceRecord,
) -> (usize, usize, usize) {
    let source = match &surface.source {
        SurfaceSource::LegacyFunctionList => "legacy_function_list".len(),
        SurfaceSource::Interface { .. } => 48,
    };
    let walk = match &surface.walk {
        WalkOutcome::Unreadable { detail } => detail.len().checked_add(16),
        _ => Some(16),
    };
    let acquisition = match &surface.acquisition {
        Acquisition::Error { detail } => detail.len().checked_add(16),
        _ => Some(16),
    };
    (
        source,
        walk.unwrap_or(usize::MAX),
        acquisition.unwrap_or(usize::MAX),
    )
}

#[cfg(test)]
mod decoded_occurrence_count_tests;
#[cfg(test)]
pub(crate) mod tests;
