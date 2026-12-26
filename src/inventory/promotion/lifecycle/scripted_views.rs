//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/promotion/lifecycle.rs

use super::*;

/// Tests-only one-edge view (capture 11, revision 3, pair c3/m5)
/// for queueing promotion requests through a live Display or Promoter.
#[cfg(test)]
pub(crate) fn scripted_promotion_view_for_test() -> std::sync::Arc<super::super::PromotionView> {
    use crate::discovery::caller_registry::MappingState;
    use crate::inventory_present::{
        Activity, BudgetView, Capture, EdgeSemanticsView, EdgeView, Presence,
    };
    let edge = EdgeView {
        caller: CallerId(3),
        module: ModuleId(5),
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
        entry_observation: "",
        earlier_calls: None,
        counted_until_ns: None,
        coverage: UseCoverage::Counted {
            since_ns: 0,
            lossy: false,
            pid_exit: false,
        },
        presence: Presence::Mapped,
        capture: Capture::Armed,
        activity: Activity::Quiet,
        semantics: EdgeSemanticsView {
            label: "",
            mechanisms: Vec::new(),
            operations: None,
        },
    };
    let presentation = Presentation {
        scope_label: String::new(),
        started_ns: 0,
        ended_ns: 0,
        counting_ended_ns: None,
        counted_until_ns: None,
        passes: 0,
        usage_feed: false,
        native_witnesses: crate::discovery::native_binding::BindingCensus {
            rows: 0,
            bound: 0,
            unbound: std::collections::BTreeMap::new(),
            pending: 0,
            integrity: 0,
        },
        witness_placement: crate::discovery::caller_registry::WitnessPlacement {
            edge: 0,
            module: 0,
            ambiguous: 0,
            unresolved: 0,
        },
        unbound_images: 0,
        unbound_images_saturated: false,
        identity_unavailable_refused: 0,
        identity_budget_exhausted: false,
        unbound_exe_groups: Vec::new(),
        unbound_oldest_pids: Vec::new(),
        unbound_fold_overflow_images: 0,
        unbound_fold_overflow_calls: 0,
        unbound_pids_dropped: 0,
        caller_metadata: crate::caller_metadata::runtime::MetadataFrame::default(),
        callers: Vec::new(),
        modules: Vec::new(),
        edges: vec![edge],
        instances: Vec::new(),
        semantic_edges: Vec::new(),
        instance_reload_not_excluded: None,
        render_index: Default::default(),
        gaps: Vec::new(),
        gaps_suppressed: 0,
        pending_aggregate_loss: 0,
        notes: Vec::new(),
        notes_suppressed: 0,
        hooks_set: 0,
        unclaimed_hooks_waiting: 0,
        excluded_modules: Vec::new(),
        unmatched_excludes: Vec::new(),
        unmatched_modules: Vec::new(),
        unused_module_notes: Vec::new(),
        budgets: BudgetView {
            callers_limit: 0,
            callers_occupied: 0,
            callers_refused: 0,
            callers_retired: 0,
            callers_retired_with_calls: 0,
            callers_late_refused: 0,
            modules_limit: 0,
            modules_occupied: 0,
            modules_refused: 0,
            edges_limit: 0,
            edges_occupied: 0,
            edges_refused: 0,
            edges_folded: 0,
            edges_folded_entries: 0,
            departed_mech_overflow: 0,
            departed_identities_dropped: 0,
            endpoints_limit: 0,
            endpoints_occupied: 0,
            endpoints_refused: 0,
            inventory_endpoints_limit: 0,
            inventory_endpoints_occupied: 0,
            inventory_endpoints_refused: 0,
            inventory_modules_limit: 0,
            inventory_modules_occupied: 0,
            inventory_modules_refused: 0,
            counters_observed: 0,
            counters_saturated: 0,
            semantic_limit: 0,
            semantic_occupied: 0,
            semantic_unknown_edges: 0,
            semantic_refused: 0,
            semantic_folded_claims: false,
            instances_limit: 0,
            instances_occupied: 0,
            instances_refused: 0,
            instances_folded: 0,
            instance_semantic_occupied: 0,
            instance_semantic_unknown_edges: 0,
            instance_semantic_refused: 0,
            instance_negative_limit: 0,
            instance_negative_occupied: 0,
            instance_negative_refused: 0,
            instance_negative_exhausted: false,
            instance_semantic_resources: crate::inventory_present::SemanticResourceView::default(),
            retained_limit: 0,
            retained: 0,
            retained_suppressed: 0,
            preadmission: None,
            native_pair_dropped_rows: 0,
            native_pair_dropped_base: 0,
            native_pair_prune_overflow: 0,
            native_pair_fold_memory_overflow: 0,
            native_exec_prune_overflow: 0,
        },
        semantic_capture: crate::inventory_semantics::SemanticCaptureSummary::default(),
        object_observations: crate::key_operation_projection::ObjectObservations::unavailable(
            0,
            "bootstrap_unavailable",
        ),
        prearm: Vec::new(),
        key_operations_requested: false,
        key_sizes_requested: false,
        provider_info_requested: false,
        manifests_present: false,
        joint_audit_subjects: None,
        provider_observations: None,
    };
    std::sync::Arc::new(super::super::PromotionView::new(
        super::super::CaptureId::new(11),
        super::super::ViewRevision::new(3),
        std::sync::Arc::new(presentation),
    ))
}

/// Tests-only view like `scripted_promotion_view_for_test` plus one
/// Mapped caller row and a paired baseline batch carrying that
/// caller's acquired row: `for_request` genuinely derives a baseline
/// for the matching live original. The cookie/exec/incarnation are
/// scripted native observations (unobservable unprivileged).
/// Reclaim-path scenes only (I4).
#[cfg(test)]
pub(crate) fn scripted_promotion_view_with_baseline_for_test(
    pid: u32,
    start_time: Option<u64>,
    incarnation: u32,
    custody: crate::process::WeakProcessCustody,
    cookie: u64,
    exec_id: u64,
) -> std::sync::Arc<super::super::PromotionView> {
    use crate::discovery::caller_registry::{
        CallerId, CallerLifecycle, ImageAuthority, LauncherOrigin,
    };
    let mut presentation = (**scripted_promotion_view_for_test().presentation()).clone();
    presentation
        .callers
        .push(crate::inventory_present::CallerView {
            id: CallerId(3),
            pid,
            start_time,
            incarnation,
            exe: None,
            app_hint: None,
            launched_by: Vec::new(),
            launcher_gap: None,
            launched_by_origin: LauncherOrigin::Chain,
            launched_by_unit: None,
            exec_observed: true,
            authority: ImageAuthority::ScanPinned,
            lifecycle: CallerLifecycle::Mapped,
            lifecycle_reason: None,
            first_seen_ns: 0,
            last_seen_ns: 0,
            retired: false,
        });
    let presentation = std::sync::Arc::new(presentation);
    let batch = std::sync::Arc::new(
        crate::attach::selected_detailed::baseline::PromotionBaselineBatch::scripted_with_row_for_test(
            super::super::CaptureId::new(11),
            std::sync::Arc::clone(&presentation),
            CallerId(3),
            incarnation,
            custody,
            cookie,
            exec_id,
        ),
    );
    std::sync::Arc::new(
        super::super::PromotionView::with_baseline(
            super::super::CaptureId::new(11),
            super::super::ViewRevision::new(3),
            presentation,
            batch,
        )
        .expect("the scripted batch pairs with its frame"),
    )
}

/// Tests-only taken request over the scripted view, with its live
/// promoter for applying the service status updates.
#[cfg(test)]
pub(crate) fn taken_request_for_test() -> (super::super::Promoter, PromotionRequest) {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    let mut promoter = super::super::Promoter::new();
    assert!(promoter.enable(super::super::CaptureId::new(11)));
    let view = scripted_promotion_view_for_test();
    promoter
        .request(std::sync::Arc::clone(&view), CallerId(3), ModuleId(5))
        .expect("exact pair queues");
    let request = promoter.take_request().expect("mailbox holds it");
    (promoter, request)
}
