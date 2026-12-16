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
        // Capture skips: one row per projection arm (47 rows).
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
            "skip.tick_quantum_deferred",
            K::Skip,
            C::Discovery,
            s::TICK_QUANTUM_DEFERRED,
        ),
        row(
            "skip.admission_window_pending",
            K::Skip,
            C::Discovery,
            s::ADMISSION_WINDOW_PENDING,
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
            "skip.learned.proof_budget",
            K::Skip,
            C::LearnedFile,
            s::LEARNED_PROOF_BUDGET_REASON,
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
mod tests;
