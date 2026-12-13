//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The gap catalogue: every gap kind, its stable id, its subject class
//! and its text template.
//!
//! `catalogue()` is the code side; `architecture/gap-catalogue.json` is
//! the checked-in document. The tests fail if the two differ, if a
//! covered enum variant has no row, or if a fixed public template is not
//! a golden schema reason. Templates with `{holes}` are pinned by
//! substitution against the renderers on canonical inputs.

use super::gap::{RecordKind, SubjectClass};

/// One catalogue row: a gap kind's stable id, family, subject class and
/// text template. Fixed templates render byte-identical; `{holes}` mark
/// the values a renderer fills.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct CatalogueRow {
    pub(crate) id: &'static str,
    pub(crate) kind: &'static str,
    pub(crate) subject_class: &'static str,
    pub(crate) template: &'static str,
}

/// The catalogue: one row per leaf kind, stable order. Row ids are
/// permanent; renaming one is a breaking change for qualifiers.
pub(crate) fn catalogue() -> Vec<CatalogueRow> {
    use super::deferral as d;
    use super::gap::RecordKind as K;
    use super::gap::SubjectClass as C;
    use super::skip as s;
    let row = |id: &'static str, kind: RecordKind, class: SubjectClass, template: &'static str| {
        CatalogueRow {
            id,
            kind: kind.as_str(),
            subject_class: class.as_str(),
            template,
        }
    };
    vec![
        // Refusals: one row per producer shape (10 rows, 7 kinds).
        row(
            "refusal.awaiting_publication",
            K::Refusal,
            C::Module,
            "a proxy closure array in a detailed capture attaches only its published tables, and none of its {tables} lookalike function tables is published yet, so calls through it are not counted {note}; the providers it forwards to attach when they load{naming}",
        ),
        row(
            "refusal.capacity_whole.provider",
            K::Refusal,
            C::Module,
            "module needs {needed} more; only {capacity} {subject} are available; {use} - refusing to attach a prefix; to capture one provider, name it with --module <path>; to free slots, exclude an unneeded module with --exclude-module <name>{counter}",
        ),
        row(
            "refusal.capacity_whole.provider_reserve",
            K::Refusal,
            C::Module,
            "module needs {needed} more; only {capacity} {subject} are available; {use}; {reserve} are reserved for providers with a corroborated function table - refusing to attach a prefix; to capture one provider, name it with --module <path>; to free slots, exclude an unneeded module with --exclude-module <name>{counter}",
        ),
        row(
            "refusal.capacity_whole.closure",
            K::Refusal,
            C::Module,
            "module needs {needed} more; only {capacity} {subject} are available; {use}{reserve} - refusing to attach a prefix of its {tables} lookalike function tables {note}{hint}",
        ),
        row(
            "refusal.closure_prefix",
            K::Refusal,
            C::Module,
            "{covered} of {total} template tables attached; calls through the others are not counted (closure_prefix)",
        ),
        row(
            "refusal.closure_published_only",
            K::Refusal,
            C::Module,
            "{covered} of {total} template tables attached; calls through the others are not counted (closure_published_only)",
        ),
        row(
            "refusal.provider_prefix",
            K::Refusal,
            C::Module,
            "{attached} of {needed} endpoints attached; calls through the others are not counted{reserve} (provider_prefix)",
        ),
        row(
            "refusal.provider_partial",
            K::Refusal,
            C::Module,
            "{attached} of {needed} endpoints attached; calls through the others are not counted{reserve} (provider_partial)",
        ),
        row(
            "refusal.growth_omission",
            K::Refusal,
            C::Module,
            "admitted module needs {omitted} more; only {capacity} {subject} are available; {use} - {omitted} {omitted_noun} not attached; kept its {kept} attached {kept_noun}{remedies}",
        ),
        row(
            "refusal.capacity_lowering",
            K::Refusal,
            C::Module,
            "{lowered} semantic {noun} attached count-only for capacity: no room for fresh semantic cells; {in_use} of {limit} {subject} are in use ({active} active, {retired} retired)",
        ),
        // Capture skips: one row per projection arm (45 rows).
        row(
            "skip.view_capacity",
            K::Skip,
            C::Discovery,
            s::PROCESS_VIEW_CAPACITY_EXHAUSTED,
        ),
        row(
            "skip.loader_context_capacity",
            K::Skip,
            C::Discovery,
            s::LOADER_CONTEXT_CAPACITY_EXHAUSTED,
        ),
        row(
            "skip.loader_child_reserve",
            K::Skip,
            C::Discovery,
            s::LOADER_CONTEXT_CHILD_RESERVE,
        ),
        row(
            "skip.loader_scan_ledger",
            K::Skip,
            C::Discovery,
            s::LOADER_SCAN_LEDGER_EXCEEDED,
        ),
        row(
            "skip.loader_arm_ledger",
            K::Skip,
            C::Discovery,
            s::LOADER_ARM_LEDGER_FULL,
        ),
        row(
            "skip.work_ceiling_deferred",
            K::Skip,
            C::Discovery,
            d::WORK_INTERVAL_GAP_REASON,
        ),
        row(
            "skip.deep_scan_capped",
            K::Skip,
            C::Discovery,
            s::DEEP_SCAN_SELECTION_CAPPED,
        ),
        row(
            "skip.run_tree.survivors",
            K::Skip,
            C::RunTree,
            s::RUN_TREE_SURVIVORS,
        ),
        row(
            "skip.run_tree.degraded",
            K::Skip,
            C::RunTree,
            s::RUN_TREE_DEGRADED,
        ),
        row(
            "skip.run_tree.membership_unknown",
            K::Skip,
            C::RunTree,
            s::RUN_TREE_MEMBERSHIP_UNKNOWN,
        ),
        row(
            "skip.coverage_retired",
            K::Skip,
            C::CountingCoverage,
            s::COVERAGE_RETIRED_REASON,
        ),
        row(
            "skip.pause.arm_failed",
            K::Skip,
            C::OwnedPause,
            s::PAUSE_ARM_FAILED_REASON,
        ),
        row(
            "skip.pause.release_unproven",
            K::Skip,
            C::OwnedPause,
            s::PAUSE_RELEASE_UNPROVEN_REASON,
        ),
        row(
            "skip.member_stop_unavailable",
            K::Skip,
            C::RunStop,
            s::MEMBER_STOP_UNAVAILABLE_REASON,
        ),
        row(
            "skip.learned.first_run",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_FIRST_RUN_REASON,
        ),
        row(
            "skip.learned.overflow",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_OVERFLOW_REASON,
        ),
        row(
            "skip.learned.cap",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_CAP_REASON,
        ),
        row(
            "skip.learned.table_cap",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_TABLE_CAP_REASON,
        ),
        row(
            "skip.learned.table_unbound",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_TABLE_UNBOUND_REASON,
        ),
        row(
            "skip.learned.unavailable",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_UNAVAILABLE_REASON,
        ),
        row(
            "skip.learned.replaced_deleted",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_REPLACED_DELETED_REASON,
        ),
        row(
            "skip.learned.disabled",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_DISABLED_REASON,
        ),
        row(
            "skip.learned.mount_namespace",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_MOUNT_NAMESPACE_REASON,
        ),
        row(
            "skip.learned.unmarked",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_UNMARKED_REASON,
        ),
        row(
            "skip.learned.unjoined",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_UNJOINED_REASON,
        ),
        row(
            "skip.learned.note_ambiguous",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_NOTE_AMBIGUOUS_REASON,
        ),
        row(
            "skip.learned.note_unpinned",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_NOTE_UNPINNED_REASON,
        ),
        row(
            "skip.learned.proof_past_retention",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_PROOF_PAST_RETENTION_REASON,
        ),
        row(
            "skip.learned.proof_scattered",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_PROOF_SCATTERED_REASON,
        ),
        row(
            "skip.learned.proof_witness",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_PROOF_WITNESS_REASON,
        ),
        row(
            "skip.learned.proof_refused",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_PROOF_REFUSED_REASON,
        ),
        row(
            "skip.metrics_short_lived",
            K::Skip,
            C::MetricsScope,
            s::METRICS_SHORT_LIVED_REASON,
        ),
        row(
            "skip.dropped_pass",
            K::Skip,
            C::Discovery,
            s::DISCOVERY_UNAVAILABLE,
        ),
        row(
            "skip.function_null",
            K::Skip,
            C::FunctionEntry,
            s::NULL_POINTER_REASON,
        ),
        row(
            "skip.function_entry",
            K::Skip,
            C::FunctionEntry,
            s::ENTRY_UNAVAILABLE,
        ),
        row(
            "skip.gated_null",
            K::Skip,
            C::FunctionEntry,
            s::NULL_POINTER_REASON,
        ),
        row(
            "skip.mid_flight",
            K::Skip,
            C::Discovery,
            s::MID_FLIGHT_REASON,
        ),
        row(
            "skip.exit_rescan",
            K::Skip,
            C::Discovery,
            s::EXIT_RESCAN_PUBLIC_REASON,
        ),
        row(
            "skip.exit_rescan_unproven",
            K::Skip,
            C::Discovery,
            s::EXIT_RESCAN_UNPROVEN_PUBLIC_REASON,
        ),
        row(
            "skip.scan_budget",
            K::Skip,
            C::Discovery,
            s::SCAN_BUDGET_REASON,
        ),
        row(
            "skip.loader_context_missing",
            K::Skip,
            C::Discovery,
            s::LOADER_CONTEXT_REASON,
        ),
        row(
            "skip.static_incomplete",
            K::Skip,
            C::StaticProbe,
            s::STATIC_GAP_INCOMPLETE,
        ),
        row(
            "skip.static_recovered",
            K::Skip,
            C::StaticProbe,
            s::STATIC_GAP_RECOVERED,
        ),
        row(
            "skip.overlay_uncertainty",
            K::Skip,
            C::Discovery,
            s::SHARED_OVERLAY_UNCERTAINTY,
        ),
        row(
            "skip.identity_ambiguity",
            K::Skip,
            C::Discovery,
            s::PHYSICAL_IDENTITY_AMBIGUITY,
        ),
        row(
            "skip.table_version",
            K::Skip,
            C::Discovery,
            s::UNSUPPORTED_TABLE_VERSION,
        ),
        row(
            "skip.table_unavailable",
            K::Skip,
            C::Discovery,
            s::TABLE_UNAVAILABLE,
        ),
        row(
            "skip.manifest_unavailable",
            K::Skip,
            C::Discovery,
            s::MANIFEST_OBJECT_UNAVAILABLE,
        ),
        row(
            "skip.prearm_unavailable",
            K::Skip,
            C::Discovery,
            s::PREARM_OBJECT_UNAVAILABLE,
        ),
        row(
            "skip.transport_unavailable",
            K::Skip,
            C::Discovery,
            s::DISCOVERY_TRANSPORT_UNAVAILABLE,
        ),
        row(
            "skip.generic_discovery",
            K::Skip,
            C::Discovery,
            s::DISCOVERY_UNAVAILABLE,
        ),
        // Owned handoffs: the twelve seal reasons (12 rows).
        row(
            "handoff.step_profile",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_STEP_PROFILE,
        ),
        row(
            "handoff.step_trace",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_STEP_TRACE,
        ),
        row(
            "handoff.identity",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_IDENTITY,
        ),
        row(
            "handoff.tail_retire",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_TAIL_RETIRE,
        ),
        row(
            "handoff.tail_cancelled",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_TAIL_CANCELLED,
        ),
        row(
            "handoff.tail_deadline",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_TAIL_DEADLINE,
        ),
        row(
            "handoff.tail_drain",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_TAIL_DRAIN,
        ),
        row(
            "handoff.events_drain",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_EVENTS_DRAIN,
        ),
        row(
            "handoff.events_open",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_EVENTS_OPEN,
        ),
        row(
            "handoff.counter",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_COUNTER,
        ),
        row(
            "handoff.ring_loss",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_RING_LOSS,
        ),
        row(
            "handoff.kernel",
            K::Skip,
            C::OwnedHandoff,
            s::HANDOFF_REASON_KERNEL,
        ),
        // Internal scan sentences: one row per leaf (21 rows).
        row(
            "scan.replaced_provider",
            K::Skip,
            C::Module,
            s::REPLACED_PROVIDER_REASON,
        ),
        row(
            "scan.maps_ceiling",
            K::Skip,
            C::Discovery,
            s::MAPS_CEILING_REASON,
        ),
        row(
            "scan.maps_entry_ceiling",
            K::Skip,
            C::Discovery,
            s::MAPS_ENTRY_CEILING_REASON,
        ),
        row(
            "scan.mountinfo_ceiling",
            K::Skip,
            C::Discovery,
            s::MOUNTINFO_CEILING_REASON,
        ),
        row(
            "scan.mountinfo_entry_ceiling",
            K::Skip,
            C::Discovery,
            s::MOUNTINFO_ENTRY_CEILING_REASON,
        ),
        row(
            "scan.mountinfo_resume",
            K::Skip,
            C::Discovery,
            s::MOUNTINFO_RESUME_REASON,
        ),
        row(
            "scan.mountinfo_park_refused",
            K::Skip,
            C::Discovery,
            s::MOUNTINFO_PARK_REFUSED_REASON,
        ),
        row(
            "scan.mountinfo_generation_changed",
            K::Skip,
            C::Discovery,
            s::MOUNTINFO_GENERATION_CHANGED_REASON,
        ),
        row(
            "scan.io_ceiling",
            K::Skip,
            C::Discovery,
            s::IO_CEILING_REASON,
        ),
        row(
            "scan.per_object_allowance",
            K::Skip,
            C::Discovery,
            s::PER_OBJECT_ALLOWANCE_REASON,
        ),
        row(
            "scan.work_ceiling",
            K::Skip,
            C::Discovery,
            s::WORK_CEILING_REASON,
        ),
        row(
            "scan.deadline",
            K::Skip,
            C::Discovery,
            s::SCAN_DEADLINE_REASON,
        ),
        row("scan.clock", K::Skip, C::Discovery, s::SCAN_CLOCK_REASON),
        row(
            "scan.table_window_ceiling",
            K::Skip,
            C::Discovery,
            s::TABLE_WINDOW_CEILING_REASON,
        ),
        row(
            "scan.interface_window_ceiling",
            K::Skip,
            C::Discovery,
            s::INTERFACE_WINDOW_CEILING_REASON,
        ),
        row(
            "scan.collection_stop",
            K::Skip,
            C::Discovery,
            s::COLLECTION_STOP_REASON,
        ),
        row(
            "scan.initial_maps_unavailable",
            K::Skip,
            C::Discovery,
            s::INITIAL_MAPS_UNAVAILABLE_REASON,
        ),
        row(
            "scan.final_maps_unavailable",
            K::Skip,
            C::Discovery,
            s::FINAL_MAPS_UNAVAILABLE_REASON,
        ),
        row(
            "scan.generation_changed",
            K::Skip,
            C::Discovery,
            s::SCAN_GENERATION_CHANGED_REASON,
        ),
        row(
            "scan.hint_not_mapped",
            K::Skip,
            C::Module,
            s::HINT_NOT_MAPPED_REASON,
        ),
        row(
            "scan.no_absolute_pathname",
            K::Skip,
            C::Module,
            s::NO_ABSOLUTE_PATHNAME_REASON,
        ),
        row(
            "scan.no_table_found",
            K::Skip,
            C::Module,
            "{named}no function table was found in its file-backed data; a table built at run time in .bss or on the heap is outside the memory scan's reach; to observe it, run p11scope-discover --module {quoted} -o <manifest.json> and pass --manifest <manifest.json>",
        ),
        // Deferrals: one row per kind (4 rows).
        row(
            "deferral.receipt",
            K::Deferral,
            C::Endpoint,
            "{count} endpoint(s) still deferred when the receipt closed; counted uses are lower bounds",
        ),
        row(
            "deferral.fold",
            K::Deferral,
            C::Endpoint,
            "{head}: {total} endpoint(s){scope} {span} ({outcome}); counted uses are lower bounds",
        ),
        row(
            "deferral.prearm",
            K::Deferral,
            C::Module,
            "prearm object unavailable: {detail}",
        ),
        row(
            "deferral.work_interval",
            K::Deferral,
            C::Discovery,
            d::WORK_INTERVAL_GAP_REASON,
        ),
        // Coverage: one row per unknown reason (13 rows) and usage state (4 rows).
        row(
            "coverage.scan_only",
            K::Coverage,
            C::CallerEdge,
            "scan only",
        ),
        row(
            "coverage.not_admitted",
            K::Coverage,
            C::CallerEdge,
            "not admitted",
        ),
        row(
            "coverage.not_attached",
            K::Coverage,
            C::CallerEdge,
            "not attached",
        ),
        row(
            "coverage.attach_failed",
            K::Coverage,
            C::CallerEdge,
            "attach failed",
        ),
        row(
            "coverage.identity_unavailable",
            K::Coverage,
            C::CallerEdge,
            "caller identity unavailable",
        ),
        row(
            "coverage.scope_membership_unproven",
            K::Coverage,
            C::CallerEdge,
            "continuous cgroup membership unproven",
        ),
        row(
            "coverage.capacity_limited",
            K::Coverage,
            C::CallerEdge,
            "capacity limited: {resource}",
        ),
        row(
            "coverage.loss",
            K::Coverage,
            C::CallerEdge,
            "loss: {reason}",
        ),
        row(
            "coverage.retired_before_coverage",
            K::Coverage,
            C::CallerEdge,
            "retired before coverage",
        ),
        row(
            "coverage.use_before_admission",
            K::Coverage,
            C::CallerEdge,
            "use before admission",
        ),
        row(
            "coverage.caller_exited_before_match",
            K::Coverage,
            C::CallerEdge,
            "the caller exited before it could be matched",
        ),
        row(
            "coverage.pending_first_use",
            K::Coverage,
            C::CallerEdge,
            "first use undecided",
        ),
        row(
            "coverage.uncounted",
            K::Coverage,
            C::CallerEdge,
            "uncounted: {evidence}",
        ),
        row(
            "coverage.usage.counted",
            K::Coverage,
            C::CallerEdge,
            "counted",
        ),
        row(
            "coverage.usage.witnessed",
            K::Coverage,
            C::CallerEdge,
            "witnessed",
        ),
        row(
            "coverage.usage.watched_no_use",
            K::Coverage,
            C::CallerEdge,
            "watched_no_use",
        ),
        row(
            "coverage.usage.unknown",
            K::Coverage,
            C::CallerEdge,
            "unknown",
        ),
    ]
}

/// Fill a template's `{holes}` from ordered pairs. Every hole in the
/// template must be filled exactly once; unknown holes fail.
#[cfg(test)]
pub(crate) fn fill(template: &str, pairs: &[(&str, &str)]) -> String {
    let mut out = template.to_string();
    for (name, value) in pairs {
        let hole = format!("{{{name}}}");
        assert!(
            out.contains(&hole),
            "template lacks {{{name}}}: {template:?}"
        );
        out = out.replace(&hole, value);
    }
    assert!(
        !out.contains('{') && !out.contains('}'),
        "unfilled holes remain: {out:?}"
    );
    out
}

/// Look up one row by id. Panics on a missing id: the id set is exact.
#[cfg(test)]
pub(crate) fn row_by_id(id: &str) -> CatalogueRow {
    catalogue()
        .into_iter()
        .find(|row| row.id == id)
        .unwrap_or_else(|| panic!("no catalogue row {id:?}"))
}

#[cfg(test)]
mod tests {
    use super::super::coverage::{CoverageKind, UseCoverageKind};
    use super::super::deferral as d;
    use super::super::gap::{RecordKind, SubjectClass};
    use super::super::refusal as r;
    use super::super::skip as s;
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    /// The id set is exact: 112 rows, unique, stable order, well-formed
    /// families. A renamed or dropped id fails here and in the JSON.
    #[test]
    fn catalogue_id_set_is_exact() {
        let rows = catalogue();
        assert_eq!(rows.len(), 116);
        let ids: Vec<&str> = rows.iter().map(|row| row.id).collect();
        let unique: BTreeSet<&str> = ids.iter().copied().collect();
        assert_eq!(unique.len(), ids.len(), "duplicate ids");
        for id in &ids {
            assert!(!id.is_empty());
            assert!(!id.contains(' '));
            assert!(id.contains('.'), "{id}");
        }
        assert_eq!(
            ids.iter().filter(|id| id.starts_with("refusal.")).count(),
            10
        );
        assert_eq!(ids.iter().filter(|id| id.starts_with("skip.")).count(), 51);
        assert_eq!(ids.iter().filter(|id| id.starts_with("scan.")).count(), 22);
        assert_eq!(
            ids.iter().filter(|id| id.starts_with("deferral.")).count(),
            4
        );
        assert_eq!(
            ids.iter().filter(|id| id.starts_with("coverage.")).count(),
            17
        );
        assert_eq!(
            ids.iter().filter(|id| id.starts_with("handoff.")).count(),
            12
        );
    }

    /// Every row's kind and subject class parse, and every template is
    /// non-empty with balanced holes.
    #[test]
    fn catalogue_rows_are_well_formed() {
        for row in catalogue() {
            assert_eq!(
                RecordKind::parse(row.kind).map(|k| k.as_str()),
                Some(row.kind),
                "{}",
                row.id
            );
            assert_eq!(
                SubjectClass::parse(row.subject_class).map(|c| c.as_str()),
                Some(row.subject_class),
                "{}",
                row.id
            );
            assert!(!row.template.is_empty(), "{}", row.id);
            assert_eq!(
                row.template.matches('{').count(),
                row.template.matches('}').count(),
                "{}",
                row.id
            );
        }
    }

    /// Every covered enum variant has at least one row, and every row
    /// grounds in a variant. Not covered (documented): `DeferredReason`
    /// (a wait-site class with no text of its own), `PrearmStage`
    /// (operator-channel labels pinned by the stage tests),
    /// `CoverageNoteKind` (staged data with no render), the verdict
    /// statuses and the cause tags (golden schema and the all-hit test).
    #[test]
    fn catalogue_matches_the_enums() {
        use super::super::deferral::DeferralKind as D;
        use super::super::refusal::RefusalKind as R;
        use super::super::skip::{
            InternalSkip as I, LearnedReason, PauseReason, RunTreeReason, SkipKind as S,
        };
        // (variant probe, row ids). `S` probes carry payloads; one row
        // per payload value is asserted below through the sub-enums.
        let refusal: &[(R, &[&str])] = &[
            (R::AwaitingPublication, &["refusal.awaiting_publication"]),
            (
                R::CapacityWhole,
                &[
                    "refusal.capacity_whole.provider",
                    "refusal.capacity_whole.provider_reserve",
                    "refusal.capacity_whole.closure",
                ],
            ),
            (
                R::ClosurePrefix,
                &["refusal.closure_prefix", "refusal.closure_published_only"],
            ),
            (R::ProviderPrefix, &["refusal.provider_prefix"]),
            (R::ProviderPartial, &["refusal.provider_partial"]),
            (R::GrowthOmission, &["refusal.growth_omission"]),
            (R::CapacityLowering, &["refusal.capacity_lowering"]),
        ];
        assert_eq!(refusal.len(), 7);
        let skip: &[(S, &[&str])] = &[
            (S::ViewCapacityExhausted, &["skip.view_capacity"]),
            (S::LoaderContextCapacity, &["skip.loader_context_capacity"]),
            (S::LoaderChildReserve, &["skip.loader_child_reserve"]),
            (S::LoaderScanLedger, &["skip.loader_scan_ledger"]),
            (S::LoaderArmLedger, &["skip.loader_arm_ledger"]),
            (S::WorkCeilingDeferred, &["skip.work_ceiling_deferred"]),
            (S::DeepScanCapped, &["skip.deep_scan_capped"]),
            (
                S::RunTree(RunTreeReason::Survivors),
                &[
                    "skip.run_tree.survivors",
                    "skip.run_tree.degraded",
                    "skip.run_tree.membership_unknown",
                ],
            ),
            (S::CoverageRetired, &["skip.coverage_retired"]),
            (
                S::Pause(PauseReason::ArmFailed),
                &["skip.pause.arm_failed", "skip.pause.release_unproven"],
            ),
            (S::MemberStopUnavailable, &["skip.member_stop_unavailable"]),
            (
                S::Learned(LearnedReason::FirstRun),
                &[
                    "skip.learned.first_run",
                    "skip.learned.overflow",
                    "skip.learned.cap",
                    "skip.learned.table_cap",
                    "skip.learned.table_unbound",
                    "skip.learned.unavailable",
                    "skip.learned.replaced_deleted",
                    "skip.learned.disabled",
                    "skip.learned.mount_namespace",
                    "skip.learned.unmarked",
                    "skip.learned.unjoined",
                    "skip.learned.note_ambiguous",
                    "skip.learned.note_unpinned",
                    "skip.learned.proof_past_retention",
                    "skip.learned.proof_scattered",
                    "skip.learned.proof_witness",
                    "skip.learned.proof_refused",
                ],
            ),
            (S::MetricsShortLived, &["skip.metrics_short_lived"]),
            (S::DroppedPass, &["skip.dropped_pass"]),
            (S::FunctionNull, &["skip.function_null"]),
            (S::FunctionEntry, &["skip.function_entry"]),
            (S::GatedNull, &["skip.gated_null"]),
            (S::MidFlight, &["skip.mid_flight"]),
            (S::ExitRescan, &["skip.exit_rescan"]),
            (S::ExitRescanUnproven, &["skip.exit_rescan_unproven"]),
            (S::ScanBudget, &["skip.scan_budget"]),
            (S::LoaderContextMissing, &["skip.loader_context_missing"]),
            (S::StaticGapIncomplete, &["skip.static_incomplete"]),
            (S::StaticGapRecovered, &["skip.static_recovered"]),
            (S::OverlayUncertainty, &["skip.overlay_uncertainty"]),
            (S::IdentityAmbiguity, &["skip.identity_ambiguity"]),
            (S::TableVersion, &["skip.table_version"]),
            (S::TableUnavailable, &["skip.table_unavailable"]),
            (S::ManifestUnavailable, &["skip.manifest_unavailable"]),
            (S::PrearmUnavailable, &["skip.prearm_unavailable"]),
            (S::TransportUnavailable, &["skip.transport_unavailable"]),
            (S::GenericDiscovery, &["skip.generic_discovery"]),
        ];
        assert_eq!(skip.len(), 32);
        // Hints agree with the rows' subject classes.
        for (probe, ids) in skip {
            for id in *ids {
                assert_eq!(
                    row_by_id(id).subject_class,
                    probe.subject_class_hint().as_str(),
                    "{id}"
                );
            }
        }
        let internal: &[(I, &str)] = &[
            (I::ReplacedProvider, "scan.replaced_provider"),
            (I::MapsCeiling, "scan.maps_ceiling"),
            (I::MapsEntryCeiling, "scan.maps_entry_ceiling"),
            (I::MountinfoCeiling, "scan.mountinfo_ceiling"),
            (I::MountinfoEntryCeiling, "scan.mountinfo_entry_ceiling"),
            (I::MountinfoResume, "scan.mountinfo_resume"),
            (I::MountinfoParkRefused, "scan.mountinfo_park_refused"),
            (
                I::MountinfoGenerationChanged,
                "scan.mountinfo_generation_changed",
            ),
            (I::IoCeiling, "scan.io_ceiling"),
            (I::PerObjectAllowance, "scan.per_object_allowance"),
            (I::WorkCeiling, "scan.work_ceiling"),
            (I::ScanDeadline, "scan.deadline"),
            (I::ScanClock, "scan.clock"),
            (I::TableWindowCeiling, "scan.table_window_ceiling"),
            (I::InterfaceWindowCeiling, "scan.interface_window_ceiling"),
            (I::CollectionStop, "scan.collection_stop"),
            (I::InitialMapsUnavailable, "scan.initial_maps_unavailable"),
            (I::FinalMapsUnavailable, "scan.final_maps_unavailable"),
            (I::GenerationChanged, "scan.generation_changed"),
            (I::HintNotMapped, "scan.hint_not_mapped"),
            (I::NoAbsolutePathname, "scan.no_absolute_pathname"),
        ];
        assert_eq!(internal.len(), s::InternalSkip::all().len());
        // Fixed leaf templates equal their variant templates.
        for (variant, id) in internal {
            assert_eq!(row_by_id(id).template, variant.template(), "{id}");
        }
        let deferral: &[(D, &[&str])] = &[
            (D::Receipt { count: 0 }, &["deferral.receipt"]),
            (
                D::Fold {
                    total: 0,
                    no_recorded_module: false,
                    passes: 0,
                    max_deferred: 0,
                    attached: 0,
                    failed: 0,
                    still: 0,
                },
                &["deferral.fold"],
            ),
            (
                D::Prearm {
                    detail: String::new(),
                },
                &["deferral.prearm"],
            ),
            (D::WorkInterval, &["deferral.work_interval"]),
        ];
        assert_eq!(deferral.len(), 4);
        let coverage: &[(CoverageKind, &[&str])] = &[
            (CoverageKind::ScanOnly, &["coverage.scan_only"]),
            (CoverageKind::NotAdmitted, &["coverage.not_admitted"]),
            (CoverageKind::NotAttached, &["coverage.not_attached"]),
            (CoverageKind::AttachFailed, &["coverage.attach_failed"]),
            (
                CoverageKind::IdentityUnavailable,
                &["coverage.identity_unavailable"],
            ),
            (
                CoverageKind::ScopeMembershipUnproven,
                &["coverage.scope_membership_unproven"],
            ),
            (
                CoverageKind::CapacityLimited(""),
                &["coverage.capacity_limited"],
            ),
            (CoverageKind::Loss(Arc::from("")), &["coverage.loss"]),
            (
                CoverageKind::RetiredBeforeCoverage,
                &["coverage.retired_before_coverage"],
            ),
            (
                CoverageKind::UseBeforeAdmission,
                &["coverage.use_before_admission"],
            ),
            (
                CoverageKind::CallerExitedBeforeMatch,
                &["coverage.caller_exited_before_match"],
            ),
            (
                CoverageKind::PendingFirstUse,
                &["coverage.pending_first_use"],
            ),
            (
                CoverageKind::Uncounted(Arc::from("")),
                &["coverage.uncounted"],
            ),
        ];
        assert_eq!(coverage.len(), 13);
        let usage: &[(UseCoverageKind, &str)] = &[
            (
                UseCoverageKind::Counted {
                    since_ns: 0,
                    lossy: false,
                    pid_exit: false,
                },
                "coverage.usage.counted",
            ),
            (
                UseCoverageKind::Witnessed { first_ns: 0 },
                "coverage.usage.witnessed",
            ),
            (
                UseCoverageKind::WatchedNoUse {
                    since_ns: 0,
                    until_ns: None,
                },
                "coverage.usage.watched_no_use",
            ),
            (
                UseCoverageKind::Unknown(CoverageKind::ScanOnly),
                "coverage.usage.unknown",
            ),
        ];
        for (variant, id) in usage {
            assert_eq!(row_by_id(id).template, variant.state(), "{id}");
        }
        let handoff: &[(s::HandoffKind, &str)] = &[
            (s::HandoffKind::StepProfile, "handoff.step_profile"),
            (s::HandoffKind::StepTrace, "handoff.step_trace"),
            (s::HandoffKind::Identity, "handoff.identity"),
            (s::HandoffKind::TailRetire, "handoff.tail_retire"),
            (s::HandoffKind::TailCancelled, "handoff.tail_cancelled"),
            (s::HandoffKind::TailDeadline, "handoff.tail_deadline"),
            (s::HandoffKind::TailDrain, "handoff.tail_drain"),
            (s::HandoffKind::EventsDrain, "handoff.events_drain"),
            (s::HandoffKind::EventsOpen, "handoff.events_open"),
            (s::HandoffKind::Counter, "handoff.counter"),
            (s::HandoffKind::RingLoss, "handoff.ring_loss"),
            (s::HandoffKind::Kernel, "handoff.kernel"),
        ];
        assert_eq!(handoff.len(), s::HandoffKind::all().len());
        for (variant, id) in handoff {
            let row = row_by_id(id);
            assert_eq!(row.template, variant.reason(), "{id}");
            assert_eq!(row.kind, "skip", "{id}");
            assert_eq!(row.subject_class, "owned_handoff", "{id}");
        }
        // Every row id is claimed by exactly one mapping above, plus
        // the parameterized no-table producer row.
        let mut claimed: BTreeSet<&str> = BTreeSet::new();
        for (_, ids) in refusal {
            for id in *ids {
                assert!(claimed.insert(id), "duplicate claim {id}");
            }
        }
        for (_, ids) in skip {
            for id in *ids {
                assert!(claimed.insert(id), "duplicate claim {id}");
            }
        }
        for (_, ids) in deferral {
            for id in *ids {
                assert!(claimed.insert(id), "duplicate claim {id}");
            }
        }
        for (_, id) in internal {
            assert!(claimed.insert(id), "duplicate claim {id}");
        }
        for (_, ids) in coverage {
            for id in *ids {
                assert!(claimed.insert(id), "duplicate claim {id}");
            }
        }
        for id in [
            "coverage.usage.counted",
            "coverage.usage.witnessed",
            "coverage.usage.watched_no_use",
            "coverage.usage.unknown",
            "scan.no_table_found",
        ] {
            assert!(claimed.insert(id), "duplicate claim {id}");
        }
        for (_, id) in handoff {
            assert!(claimed.insert(id), "duplicate claim {id}");
        }
        let have: BTreeSet<&str> = catalogue().iter().map(|row| row.id).collect();
        assert_eq!(have, claimed);
    }

    /// Parameterized refusal templates fill to the renderer outputs on
    /// canonical inputs (both branches of every conditional fragment).
    #[test]
    fn refusal_templates_fill_to_renders() {
        use crate::plan::AdmissionPolicy;
        let policy = AdmissionPolicy::detailed();
        // Awaiting publication, unnamed and named.
        for (tables, naming, named) in [
            (64, "", false),
            (
                3,
                "; naming it with --module <path> attaches its leading-templates prefix but narrows discovery to the named modules, so a provider it forwards to is captured only when also named",
                true,
            ),
        ] {
            let rendered = r::CapacityRefusal {
                policy,
                needed: 0,
                capacity: 512,
                in_use: 0,
                retired: 0,
                holders: vec![],
                reserve: None,
                closure_tables: Some(tables),
                aim_hint: false,
                naming_hint: named,
                counter_hint: false,
                unpublished: true,
                broad_admit: false,
            }
            .reason();
            assert_eq!(
                fill(
                    row_by_id("refusal.awaiting_publication").template,
                    &[
                        ("tables", &tables.to_string()),
                        ("note", r::CLOSURE_ARRAY_NOTE_DETAILED),
                        ("naming", naming),
                    ]
                ),
                rendered,
                "tables={tables} named={named}"
            );
        }
        // Whole provider refusals, plain and reserved, with and without
        // the counter hint.
        for (reserve, id) in [
            (None, "refusal.capacity_whole.provider"),
            (Some(7), "refusal.capacity_whole.provider_reserve"),
        ] {
            for counter_hint in [false, true] {
                let rendered = r::CapacityRefusal {
                    policy,
                    needed: 5,
                    capacity: 512,
                    in_use: 511,
                    retired: 1,
                    holders: vec![("h", 9)],
                    reserve,
                    closure_tables: None,
                    aim_hint: false,
                    naming_hint: false,
                    counter_hint,
                    unpublished: false,
                    broad_admit: false,
                }
                .reason();
                let counter = if counter_hint {
                    "; to count every endpoint in this metrics capture, re-run with --counter-mode counts"
                } else {
                    ""
                };
                let use_fragment = r::slot_use(511, 1, &[("h", 9)]);
                let mut pairs = vec![
                    ("needed", "5"),
                    ("capacity", "512"),
                    ("subject", "attach slots"),
                    ("use", use_fragment.as_str()),
                    ("counter", counter),
                ];
                if reserve.is_some() {
                    pairs.push(("reserve", "7"));
                }
                assert_eq!(fill(row_by_id(id).template, &pairs), rendered, "{id}");
            }
        }
        // Whole closure refusals: no hint, aim hint, naming hint.
        for (aim, naming, hint) in [
            (false, false, ""),
            (
                true,
                false,
                "; to capture one provider, name it with --module <path>",
            ),
            (
                false,
                true,
                "; to capture its leading-templates prefix, name it with --module <path>",
            ),
        ] {
            let rendered = r::CapacityRefusal {
                policy,
                needed: 7000,
                capacity: 512,
                in_use: 512,
                retired: 0,
                holders: vec![],
                reserve: None,
                closure_tables: Some(64),
                aim_hint: aim,
                naming_hint: naming,
                counter_hint: false,
                unpublished: false,
                broad_admit: false,
            }
            .reason();
            assert_eq!(
                fill(
                    row_by_id("refusal.capacity_whole.closure").template,
                    &[
                        ("needed", "7000"),
                        ("capacity", "512"),
                        ("subject", "attach slots"),
                        ("use", &r::slot_use(512, 0, &[])),
                        ("reserve", ""),
                        ("tables", "64"),
                        ("note", r::CLOSURE_ARRAY_NOTE_DETAILED),
                        ("hint", hint),
                    ]
                ),
                rendered,
                "aim={aim} naming={naming}"
            );
        }
        // Closure and provider partials.
        assert_eq!(
            fill(
                row_by_id("refusal.closure_prefix").template,
                &[("covered", "1"), ("total", "64")]
            ),
            r::closure_prefix_reason(1, 64, false)
        );
        assert_eq!(
            fill(
                row_by_id("refusal.closure_published_only").template,
                &[("covered", "63"), ("total", "64")]
            ),
            r::closure_prefix_reason(63, 64, true)
        );
        assert_eq!(
            fill(
                row_by_id("refusal.provider_prefix").template,
                &[("attached", "60"), ("needed", "64"), ("reserve", "")]
            ),
            r::provider_prefix_reason(60, 64, None, r::ProviderTag::Prefix)
        );
        assert_eq!(
            fill(
                row_by_id("refusal.provider_partial").template,
                &[
                    ("attached", "60"),
                    ("needed", "64"),
                    (
                        "reserve",
                        "; 4 are reserved for providers with a corroborated function table"
                    ),
                ]
            ),
            r::provider_prefix_reason(60, 64, Some(4), r::ProviderTag::Partial)
        );
        // Growth omissions, plain and with remedies.
        for (remedies, provider_remedies, counter_hint) in [
            ("", false, false),
            (
                "; to capture one provider, name it with --module <path>; to free slots, exclude an unneeded module with --exclude-module <name>",
                true,
                false,
            ),
            (
                "; to capture one provider, name it with --module <path>; to free slots, exclude an unneeded module with --exclude-module <name>; to count every endpoint in this metrics capture, re-run with --counter-mode counts",
                true,
                true,
            ),
        ] {
            let rendered = r::growth_omission_reason(&r::GrowthOmission {
                omitted: 2,
                capacity: 512,
                in_use: 511,
                retired: 3,
                kept: 7,
                policy,
                holders: &[],
                provider_remedies,
                counter_hint,
            });
            assert_eq!(
                fill(
                    row_by_id("refusal.growth_omission").template,
                    &[
                        ("omitted", "2"),
                        ("capacity", "512"),
                        ("subject", "attach slots"),
                        ("use", &r::slot_use(511, 3, &[])),
                        ("omitted_noun", "endpoints"),
                        ("kept", "7"),
                        ("kept_noun", "endpoints"),
                        ("remedies", remedies),
                    ]
                ),
                rendered,
                "{remedies:?}"
            );
        }
        // Capacity lowering.
        assert_eq!(
            fill(
                row_by_id("refusal.capacity_lowering").template,
                &[
                    ("lowered", "1"),
                    ("noun", "endpoint"),
                    ("in_use", "90"),
                    ("limit", &r::endpoint_limit(policy).to_string()),
                    ("subject", "attach slots"),
                    ("active", "80"),
                    ("retired", "10"),
                ]
            ),
            r::capacity_lowering_reason(1, policy, 90, 80, 10)
        );
    }

    /// Parameterized deferral, scan-producer and coverage templates fill
    /// to the renderer outputs.
    #[test]
    fn producer_templates_fill_to_renders() {
        assert_eq!(
            fill(row_by_id("deferral.receipt").template, &[("count", "3")]),
            d::receipt_reason(3)
        );
        for (total, unscoped, passes, peak, attached, failed, still) in [
            (26, false, 13, 26, 26, 0, 0),
            (2, false, 1, 1, 1, 1, 0),
            (3, true, 0, 0, 0, 0, 3),
        ] {
            assert_eq!(
                fill(
                    row_by_id("deferral.fold").template,
                    &[
                        ("head", d::fold_head(failed, still)),
                        ("total", &total.to_string()),
                        ("scope", d::fold_scope(unscoped)),
                        ("span", &d::fold_span(passes)),
                        (
                            "outcome",
                            &d::fold_outcome(total, passes, peak, attached, failed, still)
                        ),
                    ]
                ),
                d::fold_reason(total, unscoped, passes, peak, attached, failed, still),
            );
        }
        assert_eq!(
            fill(
                row_by_id("deferral.prearm").template,
                &[("detail", "fstat failed: os error 9")]
            ),
            d::prearm_reason("fstat failed: os error 9")
        );
        assert_eq!(
            fill(
                row_by_id("scan.no_table_found").template,
                &[("named", ""), ("quoted", "'/opt/with space/lib.so'")]
            ),
            s::no_table_found_reason("/opt/with space/lib.so", false)
        );
        assert_eq!(
            fill(
                row_by_id("scan.no_table_found").template,
                &[
                    ("named", "matched a --module hint; "),
                    ("quoted", "/usr/lib/libvendor.so"),
                ]
            ),
            s::no_table_found_reason("/usr/lib/libvendor.so", true)
        );
        assert_eq!(
            fill(
                row_by_id("coverage.capacity_limited").template,
                &[("resource", "attach slots")]
            ),
            CoverageKind::CapacityLimited("attach slots").text()
        );
        assert_eq!(
            fill(
                row_by_id("coverage.loss").template,
                &[("reason", "regression")]
            ),
            CoverageKind::Loss(Arc::from("regression")).text()
        );
        assert_eq!(
            fill(
                row_by_id("coverage.uncounted").template,
                &[("evidence", "pair insert failed")]
            ),
            CoverageKind::Uncounted(Arc::from("pair insert failed")).text()
        );
        // Fixed coverage texts equal their kind renders.
        for (kind, id) in [
            (CoverageKind::ScanOnly, "coverage.scan_only"),
            (CoverageKind::NotAdmitted, "coverage.not_admitted"),
            (CoverageKind::NotAttached, "coverage.not_attached"),
            (CoverageKind::AttachFailed, "coverage.attach_failed"),
            (
                CoverageKind::IdentityUnavailable,
                "coverage.identity_unavailable",
            ),
            (
                CoverageKind::ScopeMembershipUnproven,
                "coverage.scope_membership_unproven",
            ),
            (
                CoverageKind::RetiredBeforeCoverage,
                "coverage.retired_before_coverage",
            ),
            (
                CoverageKind::UseBeforeAdmission,
                "coverage.use_before_admission",
            ),
            (
                CoverageKind::CallerExitedBeforeMatch,
                "coverage.caller_exited_before_match",
            ),
            (CoverageKind::PendingFirstUse, "coverage.pending_first_use"),
        ] {
            assert_eq!(row_by_id(id).template, kind.text(), "{id}");
            assert_eq!(row_by_id(id).kind, "coverage");
        }
    }

    /// The golden schema skip enum and the fixed public templates
    /// agree both ways: every schema reason has a catalogue row and
    /// every fixed `skip.*`/`handoff.*` template is schema-accepted.
    /// Internal scan sentences and the parameterized no-table template
    /// are pre-projection vocabulary and stay out of the schema enum.
    /// Two rows share `null pointer` (function and gated null) and two
    /// share `discovery unavailable` (dropped pass and generic); those
    /// alias pairs are pinned explicitly below.
    #[test]
    fn fixed_skip_templates_match_schema_enum_both_ways() {
        let enums = schema_skip_reason_enums();
        assert!(!enums.is_empty(), "the schema names its skip reasons");
        let fixed: Vec<&str> = catalogue()
            .iter()
            .filter(|row| {
                (row.id.starts_with("skip.") || row.id.starts_with("handoff."))
                    && !row.template.contains('{')
            })
            .map(|row| row.template)
            .collect();
        for allowed in &enums {
            let schema: BTreeSet<&str> = allowed.iter().map(String::as_str).collect();
            let have: BTreeSet<&str> = fixed.iter().copied().collect();
            let missing: Vec<&&str> = schema.difference(&have).collect();
            let extra: Vec<&&str> = have.difference(&schema).collect();
            assert!(
                missing.is_empty(),
                "schema reasons without a row: {missing:?}"
            );
            assert!(extra.is_empty(), "rows without a schema reason: {extra:?}");
        }
        // Alias pairs: exactly these rows share a template.
        for (template, ids) in [
            (
                "null pointer",
                vec!["skip.function_null", "skip.gated_null"],
            ),
            (
                "discovery unavailable",
                vec!["skip.dropped_pass", "skip.generic_discovery"],
            ),
        ] {
            let rows: Vec<&str> = catalogue()
                .iter()
                .filter(|row| row.template == template)
                .map(|row| row.id)
                .collect();
            assert_eq!(rows, ids, "{template}");
        }
    }

    /// Typed constructors agree with the catalogue rows on subjects:
    /// every deferral kind files under its row's subject class.
    #[test]
    fn gap_constructors_agree_with_catalogue_subjects() {
        use super::super::deferral::DeferralKind as D;
        use super::super::gap::Gap;
        for (kind, id) in [
            (D::Receipt { count: 0 }, "deferral.receipt"),
            (
                D::Fold {
                    total: 0,
                    no_recorded_module: false,
                    passes: 0,
                    max_deferred: 0,
                    attached: 0,
                    failed: 0,
                    still: 0,
                },
                "deferral.fold",
            ),
            (
                D::Prearm {
                    detail: String::new(),
                },
                "deferral.prearm",
            ),
            (D::WorkInterval, "deferral.work_interval"),
        ] {
            let gap = Gap::deferral(&kind, None);
            assert_eq!(
                gap.subject_class().as_str(),
                row_by_id(id).subject_class,
                "{id}"
            );
        }
    }

    /// Every `reason` enum the published v3 schema allows for a capture's
    /// `evidence.skipped` entries. Same walk as the old owner's test.
    fn schema_skip_reason_enums() -> Vec<Vec<String>> {
        fn walk(value: &serde_json::Value, out: &mut Vec<Vec<String>>) {
            match value {
                serde_json::Value::Object(map) => {
                    if let Some(reasons) = map
                        .get("skipped")
                        .and_then(|skipped| skipped.pointer("/items/properties/reason/enum"))
                        .and_then(serde_json::Value::as_array)
                    {
                        out.push(
                            reasons
                                .iter()
                                .filter_map(|reason| reason.as_str().map(str::to_owned))
                                .collect(),
                        );
                    }
                    map.values().for_each(|child| walk(child, out));
                }
                serde_json::Value::Array(items) => items.iter().for_each(|child| walk(child, out)),
                _ => {}
            }
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/docs/schema/observed-profile-v3.schema.json"
        );
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut out = Vec::new();
        walk(&schema, &mut out);
        out
    }

    /// The checked-in JSON catalogue equals the code catalogue exactly:
    /// same rows, same order, same fields.
    #[test]
    fn catalogue_json_matches_the_code() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/architecture/gap-catalogue.json"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let document: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            document.get("schema").and_then(serde_json::Value::as_str),
            Some("p11scope-gap-catalogue/1"),
            "schema tag"
        );
        let rows = document
            .get("rows")
            .and_then(serde_json::Value::as_array)
            .expect("rows array");
        let expected: Vec<serde_json::Value> = catalogue()
            .iter()
            .map(|row| {
                serde_json::json!({
                    "id": row.id,
                    "kind": row.kind,
                    "subject_class": row.subject_class,
                    "template": row.template,
                })
            })
            .collect();
        assert_eq!(rows.len(), expected.len(), "row count");
        for (index, (got, want)) in rows.iter().zip(expected.iter()).enumerate() {
            assert_eq!(got, want, "row {index}");
        }
    }
}
