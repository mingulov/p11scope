//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present/snapshot.rs

use super::*;

/// Whether a presented gap row is the presentation-synthesized bootstrap
/// row rather than a retained registry recording. The stream filter uses
/// this: a synthesized row can vanish between passes (once a real
/// Joint-birth refusal lands), which would break the gap emitter's
/// append-only index space. Matches exactly what the producer emits —
/// bare identities only — so a retained row can never be mistaken for one.
pub(crate) fn is_synthetic_bootstrap_gap(gap: &GapView) -> bool {
    gap.caller.is_none()
        && gap.module.is_none()
        && gap.pid.is_none()
        && gap.budget.is_none()
        && gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT
        && gap.reason == JOINT_BIRTH_UNOFFERED_REASON
}

/// The reason the Births tail's unarmed-retry disclosure carries
/// under [`JOINT_BIRTH_DEFERRED_SUBJECT`]: a sighted key's birth
/// retry stayed unarmed because the router's retry table was full
/// of live retries (the key offers its birth after a later arm).
/// One caller-less row; its repeats count every unarmed arm.
pub(crate) const JOINT_BIRTH_RETRY_FULL_REASON: &str = "joint_birth_deferred_retry_table_full";

/// The subject a transiently refused Joint birth discloses
/// under while its bounded re-offer is pending
/// (`disclose_s1_birth_deferred`): a counted delay, not a
/// permanent refusal.
pub(crate) const JOINT_BIRTH_DEFERRED_SUBJECT: &str =
    "Joint birth deferred; retained S1 until re-offer";

/// A linked lane with registered instances that neither published a
/// Joint feed nor disclosed why reads `bootstrap_unavailable` with no
/// cause anywhere in the document. Name that once, at presentation:
/// `joint_birth_unoffered` (no birth was ever offered for the
/// registered instances, whether or not any call reduced yet). Any
/// recorded birth refusal already names the cause.
pub(crate) fn silent_bootstrap_gap(
    observations: &crate::key_operation_projection::ObjectObservations,
    semantic_edges: usize,
    gaps: &[GapView],
) -> Option<GapView> {
    (observations.reason == "bootstrap_unavailable"
        && semantic_edges > 0
        && !gaps.iter().any(|gap| {
            gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT
                || gap.subject == JOINT_BIRTH_DEFERRED_SUBJECT
        }))
    .then(|| GapView {
        caller: None,
        module: None,
        pid: None,
        subject: JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
        reason: JOINT_BIRTH_UNOFFERED_REASON.into(),
        budget: None,
        repeats: 1,
    })
}

/// Run-scoped `--quiet` switch for the pager snapshot, mirroring the
/// scan-progress toggle: set once at run entry, restored on exit, so the
/// deep run wrappers need no new display parameter.
pub(in crate::inventory_present) static SNAPSHOT_SUMMARY_ONLY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Turns summary-only snapshots on or off; returns the previous setting.
pub(crate) fn set_snapshot_summary_only(on: bool) -> bool {
    SNAPSHOT_SUMMARY_ONLY.swap(on, std::sync::atomic::Ordering::SeqCst)
}

/// Whether the run renders summary-only snapshots (`--quiet`).
pub(crate) fn snapshot_summary_only() -> bool {
    SNAPSHOT_SUMMARY_ONLY.load(std::sync::atomic::Ordering::SeqCst)
}

/// Pager-friendly snapshot: a deterministic, stable text rendering of a
/// whole inventory (fit for `| less`, diffing, and test goldens).
/// Sorted, total-first, with the same identities, states, totals, and
/// gaps the JSON carries — pin equivalence with tests, not eyeballing.
/// Target-controlled strings are control-escaped; JSON is unaffected.
/// Renders at the run-scoped verbosity; see [`render_snapshot_with_verbosity`].
pub(crate) fn render_snapshot(presentation: &Presentation) -> String {
    let verbosity = if snapshot_summary_only() {
        crate::cli::TextVerbosity::Quiet
    } else {
        crate::cli::text_verbosity()
    };
    render_snapshot_with_verbosity(presentation, verbosity)
}

/// [`render_snapshot`] at an explicit verbosity: the tests' race-free
/// handle. Concise keeps the summary head, the limits line and the
/// `-v` hint; verbose is the full snapshot with the `Details:` tail;
/// quiet keeps the summary head only.
pub(crate) fn render_snapshot_with_verbosity(
    presentation: &Presentation,
    verbosity: crate::cli::TextVerbosity,
) -> String {
    let summary_only = verbosity == crate::cli::TextVerbosity::Quiet;
    render_snapshot_inner(presentation, summary_only, verbosity)
}

/// The concise limits line (INV-1): the headline budgets in words.
/// The full budget dump stays verbose-only; `--json` carries `budgets`.
/// Watched functions count against the real inventory endpoint budget
/// (the attach set's `--max-endpoints` limit), never the registry's
/// internal endpoint ceiling. A scan-only inventory (kept first pass,
/// scan fallback) records endpoints without attaching any: only when
/// every edge is unknown for a scan reason does the line say recorded
/// with 0 attached, never watched. Any other coverage — a watch, a
/// count, a witness, or an unknown with a non-scan reason — means a
/// producer ran, so "watched" stays.
pub(in crate::inventory_present) fn render_limits_line(
    out: &mut String,
    budgets: &BudgetView,
    edges: &[EdgeView],
) {
    use std::fmt::Write as _;
    let plural = |count: usize| if count == 1 { "" } else { "s" };
    let scan_only = budgets.inventory_endpoints_occupied > 0
        && edges.iter().all(|edge| {
            matches!(
                edge.coverage,
                UseCoverage::Unknown(UnknownReason::ScanOnly | UnknownReason::NotAttached)
            )
        });
    let _ = writeln!(
        out,
        "limits: {} caller{}, {} provider file{}, {} edge{} ({} refused); {} function{} {} of {} ({} refused). Full budget detail: -v or --json.",
        budgets.callers_occupied,
        plural(budgets.callers_occupied),
        budgets.modules_occupied,
        plural(budgets.modules_occupied),
        budgets.edges_occupied,
        plural(budgets.edges_occupied),
        budgets.refusals(),
        budgets.inventory_endpoints_occupied,
        plural(budgets.inventory_endpoints_occupied),
        if scan_only {
            "recorded, 0 attached"
        } else {
            "watched"
        },
        budgets.inventory_endpoints_limit,
        budgets.inventory_endpoints_refused,
    );
}

/// The operator's own exclusions, echoed at every verbosity: an
/// exclusion changes what the coverage above means, so it is never
/// silent — not even under `--quiet`.
pub(in crate::inventory_present) fn render_excluded_lines(
    out: &mut String,
    excluded_modules: &[crate::render::ExcludedOut],
    unmatched_excludes: &[String],
    unmatched_forwarding: &[String],
    unmatched_modules: &[String],
) {
    use std::fmt::Write as _;
    if !excluded_modules.is_empty() {
        if excluded_modules.len() == 1 {
            let _ = writeln!(out, "Excluded by you (1 file):");
        } else {
            let _ = writeln!(out, "Excluded by you ({} files):", excluded_modules.len());
        }
        for excluded in excluded_modules {
            let processes = if excluded.processes == 1 {
                "1 process mapped it".to_string()
            } else {
                format!("{} processes mapped it", excluded.processes)
            };
            let _ = writeln!(
                out,
                "  {}: excluded by you (device {} inode {}, {processes}); calls into this file were not observed",
                escape_controls(&excluded.path),
                excluded.dev,
                excluded.ino,
            );
        }
    }
    if !unmatched_excludes.is_empty() {
        let _ = writeln!(
            out,
            "Unmatched exclusions ({}): {}",
            unmatched_excludes.len(),
            unmatched_excludes
                .iter()
                .map(|input| escape_controls(input))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !unmatched_forwarding.is_empty() {
        let _ = writeln!(
            out,
            "Unmatched forwarding declarations ({}): {}",
            unmatched_forwarding.len(),
            unmatched_forwarding
                .iter()
                .map(|input| escape_controls(input))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !unmatched_modules.is_empty() {
        let _ = writeln!(
            out,
            "Unmatched --module inputs ({}): {}",
            unmatched_modules.len(),
            unmatched_modules
                .iter()
                .map(|input| escape_controls(input))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}
