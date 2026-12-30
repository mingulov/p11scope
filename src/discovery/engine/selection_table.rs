//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

/// Every provider file the capture ever published, by its lasting number.
pub(crate) type KnownModules = BTreeMap<plan::ModuleId, render::DiscoveredModule>;

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct CaptureHistory {
    pub(super) modules: KnownModules,
    pub(super) decoded: BTreeSet<DecodedOccurrence>,
    pub(super) surfaces: BTreeMap<SurfaceOccurrence, plan::SurfaceSummary>,
    pub(super) tables: BTreeMap<TableOccurrence, plan::TableSummary>,
    pub(super) skips: BTreeMap<DecodedOccurrence, Skipped>,
    /// Which of these rows only say that a manifest has no place for a name.
    pub(super) nameless: BTreeSet<DecodedOccurrence>,
    /// Which of these rows are there only until a process shows the rest of a
    /// table.
    pub(super) open_in_files: OpenInFiles,
    pub(super) losses: BTreeMap<(String, String), Skipped>,
    pub(super) refusals: BTreeMap<plan::ModuleId, (Skipped, plan::RefusalKind)>,
    /// At-capacity semantic lowerings, one high-water entry per module
    /// beside `refusals`: the module attached (partial coverage), so
    /// its lowering must never replace — or be replaced by — a
    /// refusal or omission for the same module.
    pub(super) lowerings: BTreeMap<plan::ModuleId, Skipped>,
    pub(super) fallbacks: BTreeMap<(u32, u32), render::ManifestObjectFallback>,
    pub(super) corroboration_tombstones: BTreeSet<plan::ModuleId>,
    /// §4.12 outcomes re-derived after attach. Corroboration is a
    /// capture-lifetime fact: once the scan reached this object, a view
    /// retiring later does not unsay it, so the outcome is retained here
    /// rather than recomputed from whatever the current pin set happens to
    /// show. A fresher reading replaces it; only a corroboration tombstone
    /// revokes it.
    pub(super) recorroborated: BTreeMap<plan::ModuleId, Corroboration>,
    /// Every module the capture-end pass has ever derived a `Conflict` for.
    /// Corroboration is revocable and replaceable, so `recorroborated` above
    /// changes; a disagreement the capture actually observed is neither, and
    /// counting it off that map would let a tombstone or a later agreement
    /// decrement `discovery_conflicts`. Nothing is ever removed from this set —
    /// it is the derived half of the same high-water mark `conflicts` is.
    pub(super) conflicted: BTreeSet<plan::ModuleId>,
    pub(super) fallback_tombstones: BTreeSet<(u32, u32)>,
    pub(super) conflicts: u64,
    /// The latched attach-time base only — never the published value. It stays
    /// a pure high-water mark of `current.uncorroborated`, so it can never drop
    /// below what the plan reports; the derived corroborations subtracted from
    /// it and the tombstone gaps added to it are separate facts, kept
    /// separately and combined once, in `discovery`.
    pub(super) uncorroborated: u64,
    /// Proofs a later exact identity collision revoked, for modules that were
    /// *not* corroborated by the capture-end re-derivation. Each is a gap the
    /// base above never counted, so it is additive and permanent — mixing it
    /// into the base would let another module's re-derivation subtract it away.
    pub(super) uncorroborated_tombstones: u64,
    /// The high-water mark of `plan.uncorroborated_candidates`. The plan's
    /// counter is current-state — a live merge that bypasses a spilled table
    /// resolves it — but omission exposure is capture-lifetime evidence: a
    /// run that spilled and then settled must still report the earlier
    /// omission, so every merge latches the maximum and `discovery`
    /// publishes it. Nothing here ever decreases.
    pub(super) uncorroborated_candidates: u64,
    pub(super) scan_unavailable: Option<String>,
    pub(super) scan_ms: u64,
    pub(super) vendor_interfaces: usize,
    pub(super) interface_list: String,
    pub(super) selection_inventory: BTreeMap<ExactSelectionTable, Vec<InventorySurfaceKey>>,
    pub(super) selection_surfaces: BTreeSet<InventorySurfaceKey>,
    pub(super) manifest_selection_ordinals: BTreeSet<u32>,
    pub(super) selections: Vec<LiveSelectionTuple>,
    /// The published selection is incomplete. A report, never a gate.
    pub(super) selection_truncated: bool,
    /// The inventory that results are matched against is incomplete.
    pub(super) selection_inventory_truncated: bool,
    pub(super) standard_exports: BTreeMap<plan::ModuleId, BTreeSet<StandardExportFact>>,
}

pub(super) const MAX_LIVE_SELECTION_TUPLES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ExactSelectionTable {
    pub(super) view: ProcessViewId,
    pub(super) provider: PinnedTimingKey,
    pub(super) address: u64,
    pub(super) file_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LiveSelectionTuple {
    pub(super) module: plan::ModuleId,
    pub(super) request: SelectionRequest,
    pub(super) rv: u64,
    pub(super) result: Option<SelectionRequest>,
    pub(super) inventory_matches: Vec<LiveInventoryMatch>,
    pub(super) authority: SelectionAuthority,
    pub(super) count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct SelectionClaimKey {
    pub(super) binding_id: u64,
    pub(super) view: ProcessViewId,
    pub(super) context: u16,
    pub(super) hook_owner: PinnedObjectId,
    pub(super) provider: PinnedTimingKey,
    pub(super) selected_object: PinnedObjectId,
    pub(super) table_file_offset: u64,
    pub(super) version: SelectionVersionClass,
    pub(super) flags: u64,
    pub(super) name: &'static str,
    pub(super) file_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SelectionClaim {
    pub(super) target: plan::AttachKey,
    /// Diagnostic only; never part of selection identity.
    pub(super) object_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct SelectionTableKey {
    pub(super) view: ProcessViewId,
    pub(super) provider: PinnedTimingKey,
    pub(super) version: SelectionVersionClass,
    pub(super) flags: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SelectionTableFact {
    pub(super) object: PinnedObjectId,
    pub(super) file_offset: u64,
    pub(super) targets: Vec<plan::SelectionTableTarget>,
}

pub(super) fn insert_selection_loss(history: &mut CaptureHistory, reason: &str) {
    insert_selection_loss_for(history, "live interface selection", reason);
}

pub(super) fn selection_table_key(claim: &SelectionClaimKey) -> SelectionTableKey {
    SelectionTableKey {
        view: claim.view,
        provider: claim.provider.clone(),
        version: claim.version,
        flags: claim.flags,
    }
}

pub(super) fn same_selection_target_set(
    left: &[plan::SelectionTableTarget],
    right: &[plan::SelectionTableTarget],
) -> bool {
    let identity = |target: &plan::SelectionTableTarget| {
        (
            target.object,
            target.file_offset,
            target.name,
            target.ordinal,
        )
    };
    let mut left = left.iter().map(identity).collect::<Vec<_>>();
    let mut right = right.iter().map(identity).collect::<Vec<_>>();
    left.sort();
    right.sort();
    left == right
}

/// Drops ambiguous selection claims before rebuilding their table facts. One
/// semantic key is intentionally one physical table: a second offset or a
/// changed complete target set is factual loss, never a union of authorities.
pub(super) fn prune_selection_table_conflicts(
    claims: &mut BTreeMap<SelectionClaimKey, SelectionClaim>,
) -> BTreeSet<SelectionTableKey> {
    type ClaimEntries = Vec<(SelectionClaimKey, SelectionClaim)>;
    type ClaimsByBinding = BTreeMap<(u64, PinnedObjectId, u64), ClaimEntries>;
    let mut groups: BTreeMap<SelectionTableKey, ClaimsByBinding> = BTreeMap::new();
    for (key, claim) in claims.iter() {
        groups
            .entry(selection_table_key(key))
            .or_default()
            .entry((key.table_file_offset, key.hook_owner, key.binding_id))
            .or_default()
            .push((key.clone(), claim.clone()));
    }
    let mut remove = BTreeSet::new();
    let mut conflicts = BTreeSet::new();
    for (semantic, by_binding) in groups {
        let mut known: Option<(u64, PinnedObjectId, Vec<plan::SelectionTableTarget>)> = None;
        let mut conflict = false;
        for ((table_file_offset, hook_owner, _), entries) in by_binding {
            let targets = canonical_selection_targets(entries);
            if let Some((known_offset, known_owner, known_targets)) = &known {
                if *known_offset != table_file_offset
                    || *known_owner != hook_owner
                    || !same_selection_target_set(known_targets, &targets)
                {
                    conflict = true;
                    break;
                }
            } else {
                known = Some((table_file_offset, hook_owner, targets));
            }
        }
        if conflict {
            remove.extend(
                claims
                    .keys()
                    .filter(|claim| selection_table_key(claim) == semantic)
                    .cloned(),
            );
            conflicts.insert(semantic);
        }
    }
    for key in remove {
        claims.remove(&key);
    }
    conflicts
}

pub(super) fn selection_tables_from_claims(
    claims: &BTreeMap<SelectionClaimKey, SelectionClaim>,
) -> BTreeMap<SelectionTableKey, SelectionTableFact> {
    let mut grouped: BTreeMap<SelectionTableKey, Vec<(SelectionClaimKey, SelectionClaim)>> =
        BTreeMap::new();
    for (key, claim) in claims {
        grouped
            .entry(selection_table_key(key))
            .or_default()
            .push((key.clone(), claim.clone()));
    }
    grouped
        .into_iter()
        .filter_map(|(key, entries)| {
            let first = entries.first()?.0.clone();
            Some((
                key,
                SelectionTableFact {
                    object: first.hook_owner,
                    file_offset: first.table_file_offset,
                    targets: canonical_selection_targets(entries),
                },
            ))
        })
        .collect()
}

impl CaptureHistory {
    /// The rows that are no gap: a manifest had no place for the name, and a
    /// table of the library was read, so the table holds the function or the
    /// library does not have it. Every list of skipped functions leaves them out.
    pub(super) fn covered_by_a_table(&self) -> BTreeSet<&DecodedOccurrence> {
        let table_read: BTreeSet<plan::ModuleId> = (self.tables.keys())
            .filter_map(|table| match table {
                TableOccurrence::Scan {
                    module, entries, ..
                } if *entries > 0 => Some(*module),
                _ => None,
            })
            .collect();
        (self.nameless.iter())
            .filter(|occurrence| table_read.contains(&occurrence.module()))
            .collect()
    }

    /// Keeps the row of a function of a manifest that could not be hooked. Only
    /// its resolution says whether the manifest merely has no place for it.
    pub(super) fn note_manifest_skip(
        &mut self,
        key: DecodedOccurrence,
        resolution: &p11scope_manifest::manifest::Resolution,
        skipped: Skipped,
    ) {
        if matches!(
            resolution,
            p11scope_manifest::manifest::Resolution::NoSymbol
        ) {
            self.nameless.insert(key.clone());
        }
        self.skips.entry(key).or_insert(skipped);
    }
}
