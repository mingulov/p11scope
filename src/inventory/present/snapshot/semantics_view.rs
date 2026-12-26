//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/present/snapshot.rs

use super::*;

/// What an edge's semantic column reads while its per-edge feed stays
/// withheld but its instance children hold claims: the per-edge summary
/// is unknown, never the observed feed. Wording only; the S1 shape and
/// the childless withheld rendering are unchanged.
pub(in crate::inventory_present) const SEMANTIC_WITHHELD_WITH_CLAIMED_CHILDREN: &str =
    "unknown (per-edge summary withheld; see semantic children)";

/// One edge's semantic label: the reducer's own label when state is
/// materialized, else the withheld rendering (naming claimed instance
/// children when the edge has any). Shared by the view builder and
/// the departed fold so folded labels read exactly like live rows.
pub(crate) fn edge_semantic_label(
    state: Option<&EdgeSemantics>,
    claimed_children: bool,
) -> &'static str {
    match state {
        None => {
            if claimed_children {
                SEMANTIC_WITHHELD_WITH_CLAIMED_CHILDREN
            } else {
                SEMANTIC_UNKNOWN
            }
        }
        Some(state) => state.label(),
    }
}

/// Project one edge's semantic state into its owned view: the label
/// always, the mechanism rows and operation aggregates iff the edge
/// holds claims. Withheld edges keep the exact U0 unknown rendering,
/// except an edge with claimed instance children, which names them.
pub(in crate::inventory_present) fn semantics_view(
    state: Option<&EdgeSemantics>,
    claimed_children: bool,
) -> EdgeSemanticsView {
    let Some(state) = state else {
        return EdgeSemanticsView {
            label: edge_semantic_label(None, claimed_children),
            mechanisms: Vec::new(),
            operations: None,
        };
    };
    let label = edge_semantic_label(Some(state), claimed_children);
    if !state.has_claims() {
        return EdgeSemanticsView {
            label,
            mechanisms: Vec::new(),
            operations: None,
        };
    }
    let mechanisms = state
        .mechanisms()
        .iter()
        .map(|(id, stat)| MechanismView {
            id: *id,
            name: crate::mechanism_names::mechanism_name(*id),
            operations: stat.ops.iter().copied().collect(),
            calls: stat.calls,
            errors: stat.errors,
            last_seen_ns: stat.last_seen_ns,
            functions: stat.functions.iter().cloned().collect(),
            returns: stat.returns.iter().copied().collect(),
            truncated: stat.truncated,
        })
        .collect();
    let operations = OperationsView {
        calls: state.calls(),
        started: state.started(),
        completed: state.completed(),
        cancelled: state.cancelled(),
        failed: state.failed(),
        unknown: state.unknown(),
        orphans: state.orphans(),
        dropped: state.dropped(),
        last_seen_ns: state.last_seen_ns(),
        active: state
            .active_summary()
            .into_iter()
            .map(|(category, op_state, count)| ActiveOpView {
                category,
                state: op_state.label(),
                count,
            })
            .collect(),
        evidence: state.evidence(),
    };
    EdgeSemanticsView {
        label,
        mechanisms,
        operations: Some(operations),
    }
}

/// How long before the end of the capture something was last seen.
pub(crate) fn age(then_ns: u64, now_ns: u64) -> String {
    crate::render::fmt_ns(Some(now_ns.saturating_sub(then_ns)))
}

/// One mechanism's facts, as the report and the dashboard write them.
pub(crate) fn mechanism_fields(mech: &MechanismView, now_ns: u64) -> String {
    let id = match mech.name {
        Some(name) => format!("{name}/0x{:x}", mech.id),
        None => crate::mechanism_names::mechanism_label(mech.id),
    };
    let by = escape_controls(&mech.functions.join(",")).into_owned();
    let rv = mech
        .returns
        .iter()
        .map(|&rv| crate::semantics_edge::rv_label(rv))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{id} {} calls={} errors={} last={} ago by=[{by}] rv=[{rv}]{}",
        mech.operations.join(","),
        mech.calls,
        mech.errors,
        age(mech.last_seen_ns, now_ns),
        if mech.truncated { " truncated" } else { "" },
    )
}

/// One edge's semantic snapshot segment: the label, plus — when the
/// edge holds claims — every mechanism row (verbatim id, name,
/// categories, counts, recency, provenance) and the operation
/// aggregates. Unknown edges render the bare label, exactly as U0.
pub(in crate::inventory_present) fn snapshot_semantics_at(edge: &EdgeView, now_ns: u64) -> String {
    snapshot_semantics_view_at(&edge.semantics, now_ns)
}

pub(in crate::inventory_present) fn snapshot_semantics_view_at(
    semantics: &EdgeSemanticsView,
    now_ns: u64,
) -> String {
    let Some(operations) = semantics.operations.as_ref() else {
        return semantics.label.to_string();
    };
    let mechs: Vec<String> = semantics
        .mechanisms
        .iter()
        .map(|mech| format!("[{}]", mechanism_fields(mech, now_ns)))
        .collect();
    let active = operations
        .active
        .iter()
        .map(|op| format!("{}:{}x{}", op.category, op.state, op.count))
        .collect::<Vec<_>>()
        .join(",");
    let evidence = operations.evidence;
    format!(
        "{} mechs {} ops [calls={} started={} completed={} cancelled={} failed={} unknown={} orphans={} dropped={} last={} ago] active [{active}] evidence [state_reconciliations={} session_cancel_ambiguities={} session_cancel_unknown_flags={} operation_state_imports={} auth_state_ambiguities={} semantic_capture_failures={} async_duplicates={} async_evictions={} unmatched_closes={}]",
        semantics.label,
        mechs.join(" "),
        operations.calls,
        operations.started,
        operations.completed,
        operations.cancelled,
        operations.failed,
        operations.unknown,
        operations.orphans,
        operations.dropped,
        age(operations.last_seen_ns, now_ns),
        evidence.state_reconciliations,
        evidence.session_cancel_ambiguities,
        evidence.session_cancel_unknown_flags,
        evidence.operation_state_imports,
        evidence.auth_state_ambiguities,
        evidence.semantic_capture_failures,
        evidence.async_duplicates,
        evidence.async_evictions,
        evidence.unmatched_closes,
    )
}

/// The subject every Joint birth refusal discloses under
/// (`disclose_s1_birth_refusal`).
pub(crate) const JOINT_BIRTH_UNAVAILABLE_SUBJECT: &str = "Joint birth unavailable; retained S1";

/// The subject every Joint ending and retained-S1 claim gap discloses
/// under: per-call losses name their caller, capture-wide voids do not.
pub(crate) const JOINT_RETAINED_S1_SUBJECT: &str = "Joint key operations unavailable; retained S1";

/// The subject one Joint re-entry discloses under when a voided feed
/// reseeds onto a fresh birth: per-key tracking resumes for the
/// process while the voided window stays counted beside it.
pub(crate) const JOINT_REENTRY_SUBJECT: &str = "Joint key operations recovered after void";

/// The reason a Joint re-entry discloses: one counted row per feed
/// that reseeds onto a fresh birth after a void.
pub(crate) const JOINT_REENTRY_COMPLETED_REASON: &str = "joint_reentry_completed";

/// The subject one Joint taint-quarantine expiry discloses under:
/// the taint lifted after its bounded pass quarantine, its tainted
/// era's unconsumed claims pruned (named count), and fresh proof
/// binds again (resume).
pub(crate) const JOINT_TAINT_EXPIRED_SUBJECT: &str = "Joint taint quarantine expired; retained S1";

/// The reason prefix one Joint taint-quarantine expiry discloses
/// (the full reason appends `cause={label} pruned={n} pass={p}`;
/// the pass keeps every expiry a fresh row, never coalesced).
/// Contains `Tainted` so the loss vocabulary recognizes it.
pub(crate) const JOINT_TAINT_EXPIRED_REASON: &str = "joint_taint_expired_Tainted";

/// The subject one Joint uses-quorum mint discloses under: a
/// successorless uses-only binding minted a fresh live incarnation
/// after repeated futile re-offers, so attribution resumes.
pub(crate) const JOINT_USES_QUORUM_SUBJECT: &str = "Joint key operations recovered on uses quorum";

/// The reason only the presentation-synthesized bootstrap row carries
/// ([`silent_bootstrap_gap`]): no retained registry recording uses it.
/// Shared with [`is_synthetic_bootstrap_gap`] so the producer and the
/// stream filter recognize the same row.
pub(crate) const JOINT_BIRTH_UNOFFERED_REASON: &str = "joint_birth_unoffered";
