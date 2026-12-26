//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/selection.rs

use super::*;

/// Historical schema spelling for a proven absent optional export. Version
/// metadata never makes an observed absence a discovery failure.
pub(in crate::discovery::engine) fn standard_export_status(
    exports: Option<&BTreeSet<StandardExportFact>>,
) -> &'static str {
    let Some(exports) = exports.filter(|facts| facts.len() == 1) else {
        return "unresolved";
    };
    match exports.first() {
        Some(StandardExportFact::Present) => "present",
        Some(StandardExportFact::Absent) => "legacy_absent",
        Some(StandardExportFact::Outside) => "outside_module",
        None => "unresolved",
    }
}

pub(in crate::discovery::engine) const MAX_LIVE_SELECTION_MATCHES: usize = 16;

pub(in crate::discovery::engine) const MAX_LIVE_SELECTION_SURFACES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::discovery::engine) enum InventorySurfaceKind {
    Legacy,
    Interface,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::discovery::engine) enum PrivateSelectionName {
    Legacy,
    Null,
    ExactStandard,
    Other(Vec<u8>),
    OtherUnmergeable(ProcessViewId, usize),
    Unreadable(ProcessViewId, usize),
}

impl PrivateSelectionName {
    pub(in crate::discovery::engine) fn class(&self) -> Option<SelectionNameClass> {
        match self {
            Self::Legacy => None,
            Self::Null => Some(SelectionNameClass::Null),
            Self::ExactStandard => Some(SelectionNameClass::ExactStandard),
            Self::Other(_) | Self::OtherUnmergeable(_, _) => Some(SelectionNameClass::Other),
            Self::Unreadable(_, _) => Some(SelectionNameClass::Unreadable),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::discovery::engine) struct LiveInventoryMatch {
    pub(in crate::discovery::engine) surface: InventorySurfaceKey,
    pub(in crate::discovery::engine) name_agrees: bool,
    pub(in crate::discovery::engine) version_agrees: bool,
}

#[derive(Debug, Clone)]
pub(in crate::discovery::engine) struct ManifestSelectionAdmission {
    pub(in crate::discovery::engine) source: (u32, u8),
    pub(in crate::discovery::engine) targets: Vec<plan::SelectionTableTarget>,
}

pub(in crate::discovery::engine) type SelectionClaims = BTreeMap<SelectionClaimKey, SelectionClaim>;

pub(in crate::discovery::engine) type SelectionTables =
    BTreeMap<SelectionTableKey, SelectionTableFact>;

pub(in crate::discovery::engine) type ProposedSelectionClaim =
    (SelectionClaims, SelectionTables, PendingSelectionAdmission);

#[derive(Debug, Clone)]
pub(in crate::discovery::engine) struct PendingSelectionAdmission {
    pub(in crate::discovery::engine) key: SelectionTableKey,
    pub(in crate::discovery::engine) table: SelectionTableFact,
    pub(in crate::discovery::engine) previous_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    pub(in crate::discovery::engine) previous_tables:
        BTreeMap<SelectionTableKey, SelectionTableFact>,
}

pub(in crate::discovery::engine) fn selection_name_class(class: u8) -> Option<SelectionNameClass> {
    match class {
        DISCOVERY_NAME_EXACT_STANDARD => Some(SelectionNameClass::ExactStandard),
        DISCOVERY_NAME_OTHER => Some(SelectionNameClass::Other),
        DISCOVERY_NAME_NULL => Some(SelectionNameClass::Null),
        DISCOVERY_NAME_UNREADABLE => Some(SelectionNameClass::Unreadable),
        _ => None,
    }
}

pub(in crate::discovery::engine) fn selection_version_class(
    class: u8,
) -> Option<SelectionVersionClass> {
    match class {
        DISCOVERY_VERSION_NULL => Some(SelectionVersionClass::Null),
        DISCOVERY_VERSION_UNREADABLE => Some(SelectionVersionClass::Unreadable),
        DISCOVERY_VERSION_V2_40 => Some(SelectionVersionClass::V2_40),
        DISCOVERY_VERSION_V3_0 => Some(SelectionVersionClass::V3_0),
        DISCOVERY_VERSION_V3_1 => Some(SelectionVersionClass::V3_1),
        DISCOVERY_VERSION_V3_2 => Some(SelectionVersionClass::V3_2),
        DISCOVERY_VERSION_OTHER => Some(SelectionVersionClass::Other),
        _ => None,
    }
}

pub(in crate::discovery::engine) fn inventory_version_class(
    version: (u8, u8),
) -> SelectionVersionClass {
    match version {
        (2, 40) => SelectionVersionClass::V2_40,
        (3, 0) => SelectionVersionClass::V3_0,
        (3, 1) => SelectionVersionClass::V3_1,
        (3, 2) => SelectionVersionClass::V3_2,
        _ => SelectionVersionClass::Other,
    }
}

pub(in crate::discovery::engine) fn private_selection_name(
    interface: &ScannedInterface,
    view: ProcessViewId,
) -> PrivateSelectionName {
    match interface.name_class {
        "exact_standard" => PrivateSelectionName::ExactStandard,
        "other" => interface.name_private.clone().map_or(
            PrivateSelectionName::OtherUnmergeable(view, interface.index),
            PrivateSelectionName::Other,
        ),
        "null" => PrivateSelectionName::Null,
        _ => PrivateSelectionName::Unreadable(view, interface.index),
    }
}

pub(in crate::discovery::engine) fn readable_name(class: SelectionNameClass) -> bool {
    !matches!(
        class,
        SelectionNameClass::Null | SelectionNameClass::Unreadable
    )
}

pub(in crate::discovery::engine) fn readable_version(class: SelectionVersionClass) -> bool {
    !matches!(
        class,
        SelectionVersionClass::Null | SelectionVersionClass::Unreadable
    )
}

pub(in crate::discovery::engine) fn insert_selection_loss_for(
    history: &mut CaptureHistory,
    subject: &str,
    reason: &str,
) {
    let skipped = Skipped {
        subject: subject.into(),
        reason: reason.into(),
    };
    history
        .losses
        .entry((skipped.subject.clone(), skipped.reason.clone()))
        .or_insert(skipped);
}

pub(in crate::discovery::engine) fn canonical_selection_targets(
    entries: impl IntoIterator<Item = (SelectionClaimKey, SelectionClaim)>,
) -> Vec<plan::SelectionTableTarget> {
    let mut targets = BTreeMap::<(PinnedObjectId, u64, &'static str), String>::new();
    for (key, claim) in entries {
        let target = claim.target;
        let target_key = (target.object, target.file_offset, key.name);
        targets
            .entry(target_key)
            .and_modify(|path| {
                if claim.object_path < *path {
                    *path = claim.object_path.clone();
                }
            })
            .or_insert(claim.object_path);
    }
    targets
        .into_iter()
        .map(|((object, file_offset, name), object_path)| {
            plan::SelectionTableTarget::provider_local(object, object_path, file_offset, name)
        })
        .collect()
}

pub(in crate::discovery::engine) fn prune_selection_inventory(
    history: &mut CaptureHistory,
    live_views: &BTreeSet<ProcessViewId>,
) {
    history
        .selection_inventory
        .retain(|table, _| live_views.contains(&table.view));
}

pub(in crate::discovery::engine) fn record_selection_in(
    history: &mut CaptureHistory,
    mut tuple: LiveSelectionTuple,
    matches_truncated: bool,
) -> bool {
    let was_truncated = history.selection_truncated;
    let existing = history.selections.iter_mut().find(|known| {
        known.module == tuple.module
            && known.request == tuple.request
            && known.rv == tuple.rv
            && known.result == tuple.result
            && known.inventory_matches == tuple.inventory_matches
            && known.authority == tuple.authority
    });
    if let Some(existing) = existing {
        existing.count = existing.count.saturating_add(1);
    } else if history.selections.len() < MAX_LIVE_SELECTION_TUPLES {
        tuple.count = 1;
        history.selections.push(tuple);
    } else {
        history.selection_truncated = true;
    }
    history.selection_truncated |= matches_truncated;
    if history.selection_truncated && !was_truncated {
        insert_selection_loss(history, "the bounded selection evidence was truncated");
    }
    !was_truncated && history.selection_truncated
}

/// One active slot that did not come through stable-ID binding whole. Retired
/// history never reports here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::discovery::engine) struct SlotBindingLoss {
    pub(in crate::discovery::engine) slot: u32,
    pub(in crate::discovery::engine) why: SlotLoss,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) enum SlotLoss {
    /// The provider exited between the scan and the bind. The slot is dropped.
    NoOwner,
    /// One of several providers did. The slot stays under the others.
    FewerOwners,
    /// Another slot counts the same function of the same file, which got two
    /// ids. The slot is dropped.
    SecondOnItsPlace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectionCoverageVerdict {
    Observed,
    ObservedUncovered,
    AbsentCovered,
    AbsentUncovered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) struct SelectionBindingFact {
    pub(in crate::discovery::engine) id: u64,
    pub(in crate::discovery::engine) context: LoaderContextId,
    pub(in crate::discovery::engine) view: ProcessViewId,
    pub(in crate::discovery::engine) object: PinnedObjectId,
    pub(in crate::discovery::engine) file_offset: u64,
    pub(in crate::discovery::engine) hook_id: u32,
    pub(in crate::discovery::engine) abi: HookAbi,
    pub(in crate::discovery::engine) attached: bool,
    pub(in crate::discovery::engine) retired: bool,
    pub(in crate::discovery::engine) provider: plan::ModuleId,
    pub(in crate::discovery::engine) observed: bool,
    pub(in crate::discovery::engine) coverage: SelectionCoverageState,
}
