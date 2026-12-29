//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/getter.rs

use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::discovery::engine) enum LoaderAggregateKey {
    Unbound,
    Bound(PinnedTimingKey),
    BoundUnkeyed(LoaderContextId),
}

/// One exact live-loader context, classified. `bound` is the §9.2 strategy
/// (`debug_state_every_hit` when the exact `_dl_debug_state` context was
/// armed, `unavailable` otherwise); `initial_set` selects which of the two
/// timing groups it counts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) struct LoaderContextClass {
    pub(in crate::discovery::engine) bound: bool,
    pub(in crate::discovery::engine) initial_set: bool,
}

/// Equality of two names (§8.3): length first, then a same-address
/// shortcut (one pointer comparison instead of a memcmp), then content.
/// Same address plus same length means the same live bytes. Exactly
/// `str` equality.
pub(in crate::discovery::engine) fn decoded_name_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.as_ptr() == right.as_ptr() || left == right
}

/// Order of two names (§8.3): same-address names compare equal by
/// pointer instead of memcmp; everything else compares by content.
/// Exactly `str` order.
pub(in crate::discovery::engine) fn decoded_name_cmp(
    left: &str,
    right: &str,
) -> std::cmp::Ordering {
    if left.as_ptr() == right.as_ptr() && left.len() == right.len() {
        return std::cmp::Ordering::Equal;
    }
    left.cmp(right)
}

/// Order of two shared opened identities (§8.3): the same allocation
/// compares equal without walking its content. Exactly the content
/// order otherwise.
pub(in crate::discovery::engine) fn shared_key_cmp(
    left: &Arc<PinnedTimingKey>,
    right: &Arc<PinnedTimingKey>,
) -> std::cmp::Ordering {
    if Arc::ptr_eq(left, right) {
        std::cmp::Ordering::Equal
    } else {
        left.cmp(right)
    }
}

/// Order of two static function names (§8.3): the same static compares
/// equal by pointer instead of memcmp. Exactly `str` order otherwise.
pub(in crate::discovery::engine) fn static_name_cmp(
    left: &'static str,
    right: &'static str,
) -> std::cmp::Ordering {
    if left.as_ptr() == right.as_ptr() && left.len() == right.len() {
        std::cmp::Ordering::Equal
    } else {
        left.cmp(right)
    }
}

/// Order of one decoded-target key (§8.3): static-name order, then
/// shared-key order, then offset. Exactly the tuple order; shared by
/// the occurrence sort and its run detection so grouping matches.
pub(in crate::discovery::engine) fn decoded_target_key_cmp(
    left: &(&'static str, Arc<PinnedTimingKey>, u64),
    right: &(&'static str, Arc<PinnedTimingKey>, u64),
) -> std::cmp::Ordering {
    static_name_cmp(left.0, right.0)
        .then_with(|| shared_key_cmp(&left.1, &right.1))
        .then_with(|| left.2.cmp(&right.2))
}

/// Whether `manifest` locates a `C_GetInterface` getter inside exactly
/// `object`: the export fact belongs to the getter's own resolved object,
/// never to a provider whose getter lives elsewhere.
pub(in crate::discovery::engine) fn locates_interface_getter_in(
    manifest: &Manifest,
    pinned: &PinnedObjects,
    object: PinnedObjectId,
) -> bool {
    manifest.getters.iter().any(|getter| {
        getter.name == "C_GetInterface"
            && matches!(getter.resolution, Resolution::Resolved { object: id, .. }
                if capture_manifest_object_key(manifest, id)
                    .and_then(|(key, path)| pinned.id_for_manifest(key, path))
                    == Some(object))
    })
}

/// The exact target a manifest function resolves to, in the identity the scan
/// records its decoded entries under. `None` for every record the scan cannot
/// have decoded the same target for: an unresolved pointer, or an object with
/// no comparable pinned identity — the cases `manifest_function_skip` reports.
pub(in crate::discovery::engine) fn manifest_function_target(
    manifest: &Manifest,
    pinned: &PinnedObjects,
    resolution: &Resolution,
) -> Option<(PinnedTimingKey, u64)> {
    let Resolution::Resolved {
        object,
        file_offset,
    } = resolution
    else {
        return None;
    };
    let (key, path) = capture_manifest_object_key(manifest, *object)?;
    let id = pinned.id_for_manifest(key, path)?;
    Some((pinned.owned_timing_key(id)?, *file_offset))
}

pub(in crate::discovery::engine) fn manifest_function_skip(
    manifest: &Manifest,
    pinned: &PinnedObjects,
    name: &str,
    resolution: &Resolution,
) -> Option<Skipped> {
    let reason = match resolution {
        Resolution::Resolved { object, .. } => {
            let Some((key, path)) = capture_manifest_object_key(manifest, *object) else {
                return Some(Skipped {
                    subject: name.into(),
                    reason: if manifest.objects.iter().any(|record| record.id == *object) {
                        format!("object id {object} has no provenance record")
                    } else {
                        format!("object id {object} missing from manifest")
                    },
                });
            };
            if pinned.id_for_manifest(key, path).is_some() {
                return None;
            }
            format!("object id {object} has no comparable pinned identity")
        }
        Resolution::NullPointer => "null pointer".into(),
        Resolution::NonFileBacked => "non-file-backed".into(),
        Resolution::Unmapped => "unmapped".into(),
        Resolution::UnusableFile { reason, .. } => reason.clone(),
        Resolution::NoSymbol => "no symbol of this name".into(),
    };
    Some(Skipped {
        subject: name.into(),
        reason,
    })
}

/// Who owns a view's manifest getter hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) enum GetterOwner {
    /// The view's unique attached loader context, or its view-owned id.
    Context(LoaderContextId),
    /// The group is ending: no hook is needed.
    Ending,
    /// A gated dynamic view: its loader arms on the requested next scan.
    AwaitLoader,
}

/// One owed no-context filing: the view allocation that filed, why, and
/// which row it owns. A reused numeric id never matches another
/// generation's allocation.
#[derive(Clone)]
pub(in crate::discovery::engine) struct LoaderContextGapOwed {
    pub(in crate::discovery::engine) view: ProcessViewId,
    pub(in crate::discovery::engine) admission: ViewAdmission,
    pub(in crate::discovery::engine) cause: LoaderContextGapCause,
    pub(in crate::discovery::engine) subject: LoaderContextGapSubject,
}

/// The settlement cause for a filing resolution. Only a missing context
/// may later settle; every other resolution (ambiguity today, any
/// future filing variant) stays permanent (fail-closed).
pub(in crate::discovery::engine) fn loader_context_gap_cause(
    resolution: LoaderAttachResolution,
) -> LoaderContextGapCause {
    match resolution {
        LoaderAttachResolution::NoneNoContext => LoaderContextGapCause::MissingContext,
        _ => LoaderContextGapCause::Ambiguous,
    }
}

/// Why a view has no manifest getter owner (typed so callers never match
/// the filing text to decide retry vs file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) enum GetterNoOwner {
    /// Zero or ambiguous attached contexts (see [`LoaderAttachResolution`]).
    NoUniqueContext,
    /// The loader could not be identified from maps/exe.
    LoaderUnidentifiable,
    /// The view-owned attach-owner ID space was exhausted.
    IdsExhausted,
}

/// Typed loader-attach resolution for one view (fail-closed): the single
/// decision shared by refreshed-export and manifest-getter attach, so the
/// two sites cannot diverge. Only [`LoaderAttachResolution::NoneDeferredRearm`]
/// may retry, and only while its typed re-arm mark is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) enum LoaderAttachResolution {
    /// Exactly one attached, non-tombstoned loader context: attach under it.
    Unique(LoaderContextId),
    /// Registry empty for the view and its queued refresh carries the typed
    /// deferred re-arm mark for this view: the re-arm resolves it next pass.
    NoneDeferredRearm,
    /// No attached context and no deferred re-arm owed (registry empty
    /// without a mark, or non-empty with none attached): file the gap.
    NoneNoContext,
    /// Two or more attached contexts with `n` counted: ambiguous, file.
    Ambiguous(usize),
}

pub(in crate::discovery::engine) struct CollectedExportWork {
    pub(in crate::discovery::engine) dynamic: Vec<DynamicExportWork>,
    pub(in crate::discovery::engine) count_only_seeds: Vec<CountOnlySeedWork>,
    pub(in crate::discovery::engine) required_seed_complete: bool,
}

pub(in crate::discovery::engine) fn interface_list_is_truncated(record: &DiscoveryRecord) -> bool {
    record.kind == DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN
        && record.interface_index == 0
        && record.announced_count > u32::from(DISCOVERY_INTERFACES)
}

/// Lowers one already-decoded export record through the same table-layout and
/// mapping authority as the memory scanner. Runtime addresses and custom hook
/// names remain private inputs to the candidate transaction.
pub(in crate::discovery::engine) fn lower_export_record(
    view: &ProcessView,
    maps: &MapIndex<'_>,
    hooks: &HookRegistry,
    record: &DiscoveryRecord,
    budget: &mut CaptureWorkBudget,
) -> Result<Option<(ScannedModule, bool)>, String> {
    if record.kind == DISCOVERY_KIND_INTERFACE_RETURN {
        return Err("selection record reached export lowering".into());
    }
    lower_publication_record(view, maps, hooks, record, budget, None)
}
