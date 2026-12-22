//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

/// Merges every reconciled scanned module into one plan over a single slot space.
pub fn build_from_reconciled_modules(modules: &[ReconciledModule]) -> AttachPlan {
    merge(
        modules.iter().map(lower_scanned).collect(),
        0,
        "absent".into(),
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
    )
}

/// Every module discovery found — scanned and manifest-supplied — merged into one
/// plan over the single slot space the eBPF side has. Both sources lower into
/// `Discovered`, so a target both describe becomes one slot rather than two probes
/// on one address (spec §4.12's union).
pub fn build_from_sources(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
) -> AttachPlan {
    build_from_sources_broad(scanned, manifests, pinned, false)
}

/// Task 1.6 experiment: `broad_admit` lifts the per-object heuristic cap
/// and refuses a module whole unless every validated table fits. Only the
/// engine's broad pass sets this; every other caller keeps `false`.
pub fn build_from_sources_broad(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    broad_admit: bool,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        &[],
        pinned,
        broad_admit,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    )
}

/// Builds the initial detailed plan of a capture under `admission_scope`,
/// which every live rebuild of it keeps. `broad_admit` is the Task 1.6
/// experiment, as for [`build_from_sources_broad`]. `counter_hint` names
/// `--counter-mode counts` in provider-refusal reasons; only the engine's
/// metrics-capture pass sets this, every other caller keeps `false`.
pub fn build_from_sources_scoped(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    broad_admit: bool,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    build_from_sources_scoped_with_prearm(
        scanned,
        manifests,
        &[],
        pinned,
        broad_admit,
        admission_scope,
        counter_hint,
    )
}

/// [`build_from_sources_scoped`] plus resolved `--prearm-module` pieces
/// (packet 6.13). Pre-arm pieces lower like manifest pieces under the
/// unchanged admission caps; an empty slice builds exactly the old plan.
pub fn build_from_sources_scoped_with_prearm(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    pinned: &PinnedObjects,
    broad_admit: bool,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        prearm,
        pinned,
        broad_admit,
        AdmissionPolicy::detailed(),
        admission_scope,
        counter_hint,
    )
}

/// Builds an initial plan under an explicit immutable admission policy.
/// Inventory callers do not depend on the detailed-mode broad-admit experiment.
pub fn build_from_sources_for_policy(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    admission_policy: AdmissionPolicy,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        &[],
        pinned,
        false,
        admission_policy,
        AdmissionScope::Named,
        false,
    )
}

/// Builds an initial plan under an explicit immutable admission policy and
/// admission scope. The `inspect --system` catalog lowers Detailed and the
/// inventory catalog lowers Inventory through this one entry point, so the
/// two differ only in the policy they pass.
pub fn build_from_sources_for_policy_scoped(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        &[],
        pinned,
        false,
        admission_policy,
        admission_scope,
        false,
    )
}

/// [`build_from_sources_for_policy_scoped`] plus resolved `--prearm-module`
/// pieces: the inventory lane lowers proved pre-arm offsets under its own
/// policy through the same merge, so admission caps and the
/// count-only-unless-manifest-authorized rule are unchanged. An empty slice
/// builds exactly the old plan.
pub fn build_from_sources_for_policy_scoped_with_prearm(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    pinned: &PinnedObjects,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        prearm,
        pinned,
        false,
        admission_policy,
        admission_scope,
        false,
    )
}

/// [`build_from_sources_scoped_with_prearm`] under an explicit immutable
/// admission policy: the capture engine lowers its host-sized Detailed
/// ceiling through this one entry point, so admission caps and the
/// count-only-unless-manifest-authorized rule are unchanged. An empty
/// prearm slice with [`AdmissionPolicy::detailed`] builds exactly the old plan.
#[allow(clippy::too_many_arguments)]
pub fn build_from_sources_for_policy_scoped_with_prearm_and_flags(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    pinned: &PinnedObjects,
    broad_admit: bool,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        prearm,
        pinned,
        broad_admit,
        admission_policy,
        admission_scope,
        counter_hint,
    )
}

/// Builds the initial Detailed/Named plan for the no-manifest
/// semantic subset (DEMO-4): scanned pieces lower with scan
/// authorization, manifest pieces keep their own authority. Used
/// only by the scan subset mint; broad/capture plans grant the same
/// standard-layout legs (interface linkage, sole-complete table,
/// typed-getter export) while the live-return leg stays subset-only.
pub(crate) fn build_from_sources_scan_authorized(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
) -> AttachPlan {
    let (mut pinned_id, mut compatible) = pinned_manifest_lookups(pinned);
    let mut discovered: Vec<Discovered<'_>> = scanned
        .iter()
        .map(|module| lower_scanned_with(module, true))
        .collect();
    let mut orphaned = Vec::new();
    for manifest in manifests {
        let (module, skipped) = lower_manifest(manifest, &mut pinned_id, &mut compatible);
        discovered.extend(module);
        orphaned.extend(skipped);
    }
    let mut plan = merge(
        discovered,
        manifests.iter().map(|m| m.vendor_interfaces.len()).sum(),
        manifests.first().map_or_else(
            || "absent".to_string(),
            |m| acquisition_label(&m.interface_list),
        ),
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
    plan.note_object_identities(pinned);
    plan
}

/// Complete target requirements before table/slot admission. These are negative
/// completeness and ambiguity facts, never permission to read arguments.
pub(crate) struct SemanticSourceClaims {
    pub(crate) providers: BTreeMap<PinnedObjectId, BTreeSet<AttachKey>>,
    pub(crate) degraded: BTreeSet<AttachKey>,
    pub(crate) incomplete: BTreeSet<PinnedObjectId>,
}

pub(crate) fn semantic_source_claims(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
) -> SemanticSourceClaims {
    semantic_source_claims_with(scanned, manifests, pinned, false)
}

/// [`semantic_source_claims`] for the no-manifest scan subset:
/// scanned pieces lower with scan authorization, so a key is
/// degraded only for the same rival/ambiguity reasons as a
/// manifest key — never merely for being scan-discovered.
pub(crate) fn semantic_source_claims_scan_authorized(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
) -> SemanticSourceClaims {
    semantic_source_claims_with(scanned, manifests, pinned, true)
}

pub(super) fn semantic_source_claims_with(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    scan_authorized: bool,
) -> SemanticSourceClaims {
    let affecting = |name: &str| {
        crate::kinds::descriptor(name)
            .is_none_or(|descriptor| descriptor != SlotSemantics::COUNT_ONLY)
    };
    let mut incomplete: BTreeSet<_> = scanned
        .iter()
        .filter(|module| {
            // The same witness `lower_scanned` publishes by, so semantic
            // completeness and the reported walk never disagree about one
            // table.
            let exports = ObjectExports {
                object: module.scanned.key,
                symbols: &module.exports,
                getter_present: module.getter_present,
                witness_fault: module.witness_fault,
            };
            module
                .scanned
                .tables
                .iter()
                .enumerate()
                .any(|(index, table)| {
                    let walk = published_walk(
                        index,
                        &module.scanned.tables,
                        &module.scanned.interfaces,
                        &exports,
                    );
                    walk != "full" || table.unpinned.iter().any(|entry| affecting(&entry.subject))
                })
        })
        .map(|module| module.object)
        .collect();
    let mut pieces: Vec<_> = scanned
        .iter()
        .map(|module| lower_scanned_with(module, scan_authorized))
        .collect();
    let mut selection_claims = Vec::new();
    for manifest in manifests {
        let (piece, _) = lower_manifest(
            manifest,
            |key, path| pinned.id_for_manifest(key, path),
            // A retained target rejected by ordinary ABI admission still
            // belongs to the complete demand; omitting it cannot certify a prefix.
            |_, _| true,
        );
        if let Some(piece) = &piece {
            if manifest.surfaces.iter().any(|surface| {
                (matches!(surface.acquisition, Acquisition::Ok)
                    && !crate::manifest_input::surface_function_inventory_complete(surface))
                    || surface.functions.iter().any(|function| {
                        affecting(&function.name)
                            && !matches!(
                                function.resolution,
                                Resolution::Resolved { .. } | Resolution::NullPointer
                            )
                    })
            }) {
                // Only typed null/absent entries prove optional absence.
                // A successfully acquired undecoded table is incomplete;
                // diagnostic strings cannot stand in for either fact.
                incomplete.insert(piece.object);
            }
            if manifest.selection_evidence.tables.iter().any(|table| {
                crate::manifest_input::selection_table_inventory_incomplete(
                    &manifest.selection_evidence,
                    table,
                )
            }) {
                incomplete.insert(piece.object);
            }
            for (table_id, targets) in
                crate::discovery::engine::manifest_selection_targets(manifest, pinned)
            {
                if manifest
                    .selection_evidence
                    .tables
                    .iter()
                    .find(|table| table.id == table_id)
                    .is_some_and(|table| {
                        table
                            .functions
                            .iter()
                            .filter(|function| {
                                matches!(function.resolution, Resolution::Resolved { .. })
                            })
                            .count()
                            != targets.len()
                    })
                {
                    incomplete.insert(piece.object);
                }
                selection_claims.extend(targets.into_iter().map(|target| (piece.object, target)));
            }
        }
        pieces.extend(piece);
    }
    let mut providers = BTreeMap::<_, BTreeSet<_>>::new();
    let mut owners = BTreeMap::<_, BTreeSet<_>>::new();
    let mut names = BTreeMap::<_, BTreeMap<String, bool>>::new();
    for piece in pieces {
        for target in piece.targets {
            let key = AttachKey {
                object: target.object,
                file_offset: target.file_offset,
            };
            providers.entry(piece.object).or_default().insert(key);
            owners.entry(key).or_default().insert(piece.object);
            let claims = names.entry(key).or_default();
            for name in std::iter::once(presented_name(target.name_authorized, target.name))
                .chain(target.aliases)
            {
                claims
                    .entry(name.to_owned())
                    .and_modify(|attested| *attested |= target.semantic_authorized)
                    .or_insert(target.semantic_authorized);
            }
        }
    }
    let mut selection_keys = BTreeSet::new();
    for (provider, target) in selection_claims {
        let key = AttachKey {
            object: target.object,
            file_offset: target.file_offset,
        };
        providers.entry(provider).or_default().insert(key);
        owners.entry(key).or_default().insert(provider);
        names
            .entry(key)
            .or_default()
            .entry(target.name.to_owned())
            .or_insert(false);
        // Selection-only input grants no semantic authority, even when a
        // target also has a trusted name. Keep that negative claim before
        // provider selection/admission can hide it.
        selection_keys.insert(key);
    }
    let degraded = names
        .into_iter()
        .filter_map(|(key, mut names)| {
            if names.len() > 1 {
                names.remove(UNKNOWN_FUNCTION_NAME);
            }
            let labels = names.keys().cloned().collect::<Vec<_>>();
            (selection_keys.contains(&key)
                || owners[&key].len() > 1
                || names.values().any(|attested| !attested)
                || crate::kinds::descriptor_index(&labels).1)
                .then_some(key)
        })
        .collect();
    SemanticSourceClaims {
        providers,
        degraded,
        incomplete,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_from_sources_with_policy(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    pinned: &PinnedObjects,
    broad_admit: bool,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    let (pinned_id, compatible) = pinned_manifest_lookups(pinned);
    let mut plan = build_from_sources_with(
        scanned,
        manifests,
        prearm,
        pinned_id,
        compatible,
        Some(pinned),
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
        broad_admit,
        admission_policy,
        admission_scope,
        counter_hint,
    );
    plan.note_object_identities(pinned);
    plan
}

/// Historical allocations, their still-active subset, and its current owners
/// travel together. Retired slots count against capacity even though they are
/// absent from `active`.
pub(super) struct ExistingAllocation<'a> {
    pub(super) slots: usize,
    pub(super) active: &'a BTreeMap<AttachKey, usize>,
    /// Absence-retired targets cleared for same-target revival this
    /// rebuild (see [`AttachPlan::revivable`): they reoccupy their old
    /// positions at extend, so merge charges them no new slot. Cross-ID
    /// same-file reclaim (slot reclaim) also reads this: a new pin for the
    /// same file reuses a revivable retired index with the same file
    /// offset and path, so short-lived churn stops burning fresh slots.
    pub(super) revivable: &'a BTreeMap<AttachKey, RetiredPositions>,
    /// Exact target -> retired generations, for the same reclaim memory.
    pub(super) retired_keys: &'a BTreeMap<AttachKey, RetiredPositions>,
    /// Retired positions, for the same reclaim memory.
    pub(super) retired_slots: &'a BTreeSet<usize>,
    /// Allocated slots by index, for cross-ID reclaim path comparison
    /// (old retired index path vs new target path). Empty for an initial
    /// build; borrowed from the prior plan for a rebuild.
    pub(super) prior_slots: &'a [Slot],
    /// Recorded identities of the prior plan's objects: cross-ID reclaim
    /// requires a positive match against the returning object.
    pub(super) prior_identities: &'a BTreeMap<PinnedObjectId, TargetObject>,
    /// `active`, under the object of each module that currently owns a
    /// target: a module listed here is already admitted (G-03).
    pub(super) owned: &'a BTreeMap<PinnedObjectId, BTreeSet<AttachKey>>,
    /// Objects in the capture's first plan input (`None` for an initial
    /// build, whose input IS the first plan). A closure array gets its
    /// heuristic prefix only when its object is here (PA-5 C1).
    pub(super) first_plan: Option<&'a BTreeSet<PinnedObjectId>>,
    /// Whether the capture's first plan admitted a non-closure provider
    /// onto a slot (PA-9/C1). Read only when `first_plan` is `Some`; an
    /// initial build sets it as its providers are admitted instead.
    pub(super) first_plan_had_provider: bool,
}

/// The standard manifest lookups over live pins: manifest keys resolve to
/// pinned objects, and a retained target is admitted only under the
/// provider's own ABI. Shared by the build paths and the conservative plan
/// cursor so manifest keys cannot resolve differently between them.
pub(super) fn pinned_manifest_lookups(
    pinned: &PinnedObjects,
) -> (
    impl FnMut(ObjectKey, &str) -> Option<PinnedObjectId> + '_,
    impl FnMut(PinnedObjectId, PinnedObjectId) -> bool + '_,
) {
    (
        |key, path| pinned.id_for_manifest(key, path),
        |provider, target| {
            matches!(
                (pinned.abi_for(provider), pinned.abi_for(target)),
                (Some(provider), Some(target)) if provider == target
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_from_sources_with(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    mut pinned_id: impl FnMut(ObjectKey, &str) -> Option<PinnedObjectId>,
    mut compatible: impl FnMut(PinnedObjectId, PinnedObjectId) -> bool,
    pinned: Option<&PinnedObjects>,
    new_identities: Option<&BTreeMap<PinnedObjectId, TargetObject>>,
    allocated: ExistingAllocation<'_>,
    broad_admit: bool,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    let mut discovered: Vec<Discovered<'_>> = scanned
        .iter()
        .zip(repeated_scans(scanned))
        .filter(|(_, repeated)| !repeated)
        .map(|(module, _)| lower_scanned(module))
        .collect();
    let mut orphaned = Vec::new();
    for manifest in manifests {
        let (module, skipped) = lower_manifest(manifest, &mut pinned_id, &mut compatible);
        discovered.extend(module);
        orphaned.extend(skipped);
    }
    // Pre-arm pieces arrive resolved against the current pin set (the
    // engine resolves fresh before each build, so a retired object simply
    // has no piece here).
    discovered.extend(prearm.iter().map(lower_prearm));
    // Identities of the objects this rebuild names, from the pins in hand
    // (or an explicit test injection). Merge needs them for the fail-closed
    // cross-ID reclaim predicate; the plan records them after the build.
    let new_identities: BTreeMap<PinnedObjectId, TargetObject> =
        if let Some(identities) = new_identities {
            identities.clone()
        } else {
            let mut identities = BTreeMap::new();
            if let Some(pinned) = pinned {
                for module in &discovered {
                    for object in std::iter::once(module.object)
                        .chain(module.targets.iter().map(|target| target.object))
                    {
                        if identities.contains_key(&object) {
                            continue;
                        }
                        if let Some(summary) = pinned.summary(object) {
                            identities.insert(object, target_object_from_summary(&summary));
                        }
                    }
                }
            }
            identities
        };
    // The scan never calls the provider, so it contributes no C_GetInterfaceList
    // enumeration and leaves nothing present-but-undecoded: every interface it
    // records names a table it decoded. Only a manifest can report either.
    let mut plan = merge(
        discovered,
        manifests.iter().map(|m| m.vendor_interfaces.len()).sum(),
        manifests.first().map_or_else(
            || "absent".to_string(),
            |m| acquisition_label(&m.interface_list),
        ),
        &new_identities,
        allocated,
        broad_admit,
        admission_policy,
        admission_scope,
        counter_hint,
    );
    plan.skipped.extend(orphaned);
    plan
}
