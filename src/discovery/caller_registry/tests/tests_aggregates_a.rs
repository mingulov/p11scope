//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

/// Fail-closed gate twin: reading the settled view while
/// accumulators hold undisclosed counts panics. Mutation: remove
/// the assert inside `settled_gaps_for_test` (or its gate) and
/// this twin fails (no panic).
#[test]
#[should_panic(expected = "unsettled unrouted aggregates")]
pub(super) fn unsettled_row_read_panics_before_settle() {
    let mut registry = registry();
    registry.record_aggregated_unrouted(
        "semantic calls unrouted".into(),
        2,
        vec![("unobserved".into(), 2)],
        0,
    );
    registry.publish();
    let _ = registry.settled_gaps_for_test();
}

#[test]
pub(super) fn per_drain_unrouted_gaps_aggregate_into_one_counted_row() {
    // Suite flood: 746 per-drain "semantic calls unrouted from
    // other callers" rows (one per distinct shed count) filled
    // the 1024 budget. Repeated-subject drains must aggregate
    // into one counted row with summed calls. Drains accumulate
    // silently; the settle disclosure retains the row.
    let mut registry = registry();
    registry.record_aggregated_unrouted(
        "semantic calls unrouted from other callers".into(),
        5,
        vec![("NoFile".into(), 5)],
        2,
    );
    registry.publish();
    registry.record_aggregated_unrouted(
        "semantic calls unrouted from other callers".into(),
        7,
        vec![("NoFile".into(), 4), ("foreign".into(), 3)],
        2,
    );
    registry.publish();
    registry.record_aggregated_unrouted(
        "semantic calls unrouted from other callers".into(),
        3,
        vec![("foreign".into(), 3)],
        2,
    );
    registry.publish();
    assert!(registry.gaps().is_empty(), "{:?}", registry.gaps());
    registry.stage_settled_aggregates();
    registry.publish();
    assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
    let gap = &registry.gaps()[0];
    assert_eq!(gap.subject, "semantic calls unrouted from other callers");
    assert!(
        gap.reason.starts_with("15 calls shed without a route ("),
        "summed total: {}",
        gap.reason
    );
    assert!(
        gap.reason.contains("NoFile=9"),
        "summed label: {}",
        gap.reason
    );
    assert!(
        gap.reason.contains("foreign=6"),
        "summed label: {}",
        gap.reason
    );
    // The oracle multiplies count by repeats: a summed row keeps
    // repeats 1, never drains.
    assert_eq!(registry.gap_repeats(), &[1]);
    assert_eq!(registry.gaps_suppressed(), 0);
}

#[test]
pub(super) fn per_stage_shed_filings_aggregate_into_one_counted_row() {
    // Per-tick shed counts must not mint a row per tick against
    // --max-gaps: repeated filings of one shed subject sum into a
    // single counted row with a stable identity, disclosed once
    // at settle like the unrouted aggregate.
    let mut registry = registry();
    registry.record_aggregated_shed("refresh interests refused".into(), 2, None);
    assert_eq!(
        registry.staged_aggregated_shed_for_test(),
        vec![("refresh interests refused".to_string(), 2, None)],
        "the staged filing is visible before it applies"
    );
    registry.publish();
    assert!(
        registry.gaps().is_empty(),
        "nothing retains mid-run: {:?}",
        registry.gaps()
    );
    registry.record_aggregated_shed("refresh interests refused".into(), 3, None);
    registry.record_aggregated_shed("refresh interests refused".into(), 1, None);
    assert_eq!(
        registry.staged_aggregated_shed_for_test(),
        vec![
            ("refresh interests refused".to_string(), 3, None),
            ("refresh interests refused".to_string(), 1, None),
        ],
        "stagings queue in order"
    );
    registry.publish();
    registry.publish();
    assert!(
        registry.gaps().is_empty(),
        "repeat filings still retain nothing mid-run: {:?}",
        registry.gaps()
    );
    registry.stage_settled_aggregates();
    registry.publish();
    assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
    let gap = &registry.gaps()[0];
    assert_eq!(gap.subject, "refresh interests refused");
    assert_eq!(
        gap.reason,
        "6 refresh interests refused at the take boundary (requeue- or ingress-refused)",
        "summed total: {}",
        gap.reason
    );
    assert_eq!(registry.gap_repeats(), &[1]);
    assert_eq!(
        registry.gap_classes(),
        &[GapClass::Loss],
        "refusals stay a loss"
    );
    assert_eq!(registry.gaps_suppressed(), 0);
}

#[test]
pub(super) fn stale_shed_aggregates_into_one_note_row() {
    // Stale, moved and custody-lost interests are non-events, not
    // loss: their aggregate row is a note, so churn with only
    // stale interests never drives a PARTIAL verdict.
    let mut registry = registry();
    registry.record_aggregated_shed(
        "refresh interests shed".into(),
        4,
        Some(NoteKind::RefreshInterestsShed),
    );
    registry.publish();
    registry.record_aggregated_shed(
        "refresh interests shed".into(),
        2,
        Some(NoteKind::RefreshInterestsShed),
    );
    registry.publish();
    assert!(
        registry.gaps().is_empty(),
        "nothing retains mid-run: {:?}",
        registry.gaps()
    );
    assert!(
        registry.stage_settled_aggregates(),
        "a note-only shed still stages its disclosure"
    );
    registry.publish();
    assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
    let gap = &registry.gaps()[0];
    assert_eq!(gap.subject, "refresh interests shed");
    assert_eq!(
        gap.reason, "6 refresh interests shed at the take boundary (stale, moved or custody-lost)",
        "summed total: {}",
        gap.reason
    );
    assert_eq!(registry.gap_repeats(), &[1]);
    assert_eq!(
        registry.gap_classes(),
        &[GapClass::Note(NoteKind::RefreshInterestsShed)],
        "stale shed is a note, never a loss"
    );
    assert_eq!(registry.gaps_suppressed(), 0);
    assert_eq!(registry.notes_suppressed(), 0);
}

#[test]
pub(super) fn shed_note_and_loss_keep_separate_rows() {
    // The stale note and the refusal loss aggregate independently:
    // one row each, each with its own class and total.
    let mut registry = registry();
    registry.record_aggregated_shed("refresh interests refused".into(), 2, None);
    registry.record_aggregated_shed(
        "refresh interests shed".into(),
        5,
        Some(NoteKind::RefreshInterestsShed),
    );
    registry.publish();
    assert!(
        registry.gaps().is_empty(),
        "nothing retains mid-run: {:?}",
        registry.gaps()
    );
    registry.stage_settled_aggregates();
    registry.publish();
    assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
    let subjects: Vec<&str> = registry
        .gaps()
        .iter()
        .map(|gap| gap.subject.as_str())
        .collect();
    assert_eq!(
        subjects,
        vec!["refresh interests refused", "refresh interests shed"],
        "one row per shed kind, in disclosure order"
    );
    assert_eq!(
        registry.gap_classes(),
        &[
            GapClass::Loss,
            GapClass::Note(NoteKind::RefreshInterestsShed),
        ],
        "each row keeps its own class"
    );
    assert_eq!(registry.gap_repeats(), &[1, 1]);
}

#[test]
pub(super) fn shed_aggregate_keys_note_and_loss_separately() {
    // Even one shared subject aggregates per class, never merged:
    // the class joins the aggregate key.
    let mut registry = registry();
    registry.record_aggregated_shed("shared shed".into(), 1, None);
    registry.record_aggregated_shed(
        "shared shed".into(),
        2,
        Some(NoteKind::RefreshInterestsShed),
    );
    registry.publish();
    assert!(
        registry.gaps().is_empty(),
        "nothing retains mid-run: {:?}",
        registry.gaps()
    );
    registry.stage_settled_aggregates();
    registry.publish();
    assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
    assert_eq!(
        registry.gap_classes(),
        &[
            GapClass::Loss,
            GapClass::Note(NoteKind::RefreshInterestsShed)
        ],
        "the class joins the aggregate key"
    );
}

#[test]
pub(super) fn suppressed_shed_aggregate_counts_once_per_class() {
    // Under a one-entry gap cap with its stop-time reserve filled
    // by unrelated gaps, the settle disclosure suppresses each
    // shed kind once, never once per merged filing: the loss in
    // gaps_suppressed, the note in notes_suppressed.
    let mut registry =
        CallerRegistry::new(RegistryLimits::new(64, 64, 64, 1, 1 << 20, 64).unwrap());
    registry.record_gap(RegistryGap {
        caller: None,
        module: None,
        pid: None,
        subject: "unrelated".into(),
        reason: "the gap that fills the cap".into(),
        budget: None,
        units: None,
    });
    registry.publish();
    registry.enter_terminal_phase();
    for n in 0..TERMINAL_GAP_RESERVE {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("terminal-{n}"),
            reason: "the gaps that fill the stop-time reserve".into(),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    registry.record_aggregated_shed("refresh interests refused".into(), 2, None);
    registry.publish();
    registry.record_aggregated_shed("refresh interests refused".into(), 3, None);
    registry.publish();
    registry.record_aggregated_shed(
        "refresh interests shed".into(),
        4,
        Some(NoteKind::RefreshInterestsShed),
    );
    registry.publish();
    registry.record_aggregated_shed(
        "refresh interests shed".into(),
        1,
        Some(NoteKind::RefreshInterestsShed),
    );
    registry.publish();
    assert_eq!(
        registry.gaps().len(),
        1 + TERMINAL_GAP_RESERVE,
        "only the unrelated gaps stand mid-run: {:?}",
        registry.gaps()
    );
    registry.stage_settled_aggregates();
    registry.publish();
    assert_eq!(
        registry.gaps().len(),
        1 + TERMINAL_GAP_RESERVE,
        "the filled reserve suppresses both shed rows: {:?}",
        registry.gaps()
    );
    assert_eq!(registry.gaps()[0].subject, "unrelated");
    assert_eq!(registry.gaps_suppressed(), 1, "the loss counts once");
    assert_eq!(registry.notes_suppressed(), 1, "the note counts once");
}

#[test]
pub(super) fn shed_loss_filings_stage_pending_until_the_settle_disclosure() {
    // Shed filings accumulate silently like every other settled
    // aggregate: nothing retains mid-run, the loss key stages
    // pending (mid-run PARTIAL stays honest), and the settle
    // disclosure retains one immutable row per key. The note key
    // never counts toward pending loss.
    let mut registry = registry();
    registry.record_aggregated_shed("refresh interests refused".into(), 2, None);
    registry.record_aggregated_shed(
        "refresh interests shed".into(),
        4,
        Some(NoteKind::RefreshInterestsShed),
    );
    registry.publish();
    assert!(
        registry.gaps().is_empty(),
        "nothing retains mid-run: {:?}",
        registry.gaps()
    );
    assert_eq!(
        registry.pending_aggregate_loss(),
        1,
        "the loss key stages pending; the note never drives PARTIAL"
    );
    assert!(
        registry.stage_settled_aggregates(),
        "the shed filings stage their disclosure"
    );
    registry.publish();
    assert_eq!(
        registry.pending_aggregate_loss(),
        0,
        "settle drains the accumulator"
    );
    assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
    assert!(
        !registry.stage_settled_aggregates(),
        "a repeat disclosure stages nothing"
    );
}

#[test]
pub(super) fn pool_exhaustion_filings_aggregate_into_one_max_row() {
    // Distinct per-staging attempted totals merge into the one
    // lane-wide exhaustion row: the deferred scans sum, the
    // budget keeps the largest attempted total, and repeats stays
    // 1 (consumers multiply count by repeats). Filings
    // accumulate silently; the settle disclosure retains the row.
    let mut registry = registry();
    registry.record_aggregated_exhaustion(2, 66_000, 65_536);
    registry.publish();
    registry.record_aggregated_exhaustion(1, 66_560, 65_536);
    registry.publish();
    registry.record_aggregated_exhaustion(4, 66_000, 65_536);
    registry.publish();
    assert!(registry.gaps().is_empty(), "{:?}", registry.gaps());
    registry.stage_settled_aggregates();
    registry.publish();
    assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
    let gap = &registry.gaps()[0];
    assert_eq!(gap.subject, "holder scan pool exhausted");
    assert_eq!(
        gap.budget,
        Some(BudgetRefusal {
            resource: "holder_scan_units",
            limit: 65_536,
            requested: 66_560,
        }),
        "the aggregate reports the largest attempted total: {gap:?}"
    );
    assert!(
        gap.reason.contains("7 scans deferred"),
        "summed deferred scans: {}",
        gap.reason
    );
    assert!(
        gap.reason.contains("largest attempted total 66560"),
        "the reason names the true maximum: {}",
        gap.reason
    );
    assert_eq!(registry.gap_repeats(), &[1]);
    assert_eq!(registry.gaps_suppressed(), 0);
}

#[test]
pub(super) fn pool_exhaustion_aggregate_holds_one_capped_slot() {
    // Under a one-entry gap cap, repeated exhaustion filings —
    // distinct totals and exact repeats — still retain exactly
    // one row without suppressing the condition itself; an
    // unrelated gap past the cap suppresses exactly once.
    let mut registry =
        CallerRegistry::new(RegistryLimits::new(64, 64, 64, 1, 1 << 20, 64).unwrap());
    registry.record_aggregated_exhaustion(1, 66_000, 65_536);
    registry.publish();
    registry.record_aggregated_exhaustion(1, 66_560, 65_536);
    registry.publish();
    registry.record_aggregated_exhaustion(1, 66_560, 65_536);
    registry.publish();
    assert!(registry.gaps().is_empty(), "{:?}", registry.gaps());
    registry.stage_settled_aggregates();
    registry.publish();
    assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
    let gap = &registry.gaps()[0];
    assert_eq!(gap.subject, "holder scan pool exhausted");
    assert_eq!(
        gap.budget.map(|budget| budget.requested),
        Some(66_560),
        "the capped row reports the true maximum: {gap:?}"
    );
    assert!(
        gap.reason.contains("3 scans deferred"),
        "repeats increment the aggregate: {}",
        gap.reason
    );
    assert_eq!(registry.gaps_suppressed(), 0);
    registry.record_gap(RegistryGap {
        caller: None,
        module: None,
        pid: None,
        subject: "unrelated".into(),
        reason: "an unrelated gap past the cap".into(),
        budget: None,
        units: None,
    });
    registry.publish();
    assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
    assert_eq!(registry.gaps_suppressed(), 1);
}
