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

/// MECHANICAL (fail-closed settle sweep): shared unrouted-row
/// readers go through the settled view, and every other
/// retained-row scan for aggregate unrouted sheds in test code
/// sits in a function that settles, runs a terminal path, or
/// checks typed pending state first. A bare row scan cannot see
/// silent accumulators, so presence and absence oracles alike
/// fail closed here instead of false-passing. Pure slice
/// scanners over caller-owned rows are allowlisted by name with
/// the caller-owned justification; producer reason formatting
/// never scans rows.
#[test]
pub(super) fn unrouted_row_reads_settle_or_check_pending_first() {
    fn code(line: &str) -> &str {
        line.split("//").next().unwrap_or("")
    }
    fn enclosing_fn(lines: &[&str], site: usize) -> (String, usize) {
        crate::test_support::fn_prefix::enclosing_fn(lines, site)
    }
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
    // Pure row-slice scanners: they never touch the registry, so
    // the settle obligation sits with their callers (verified at
    // each call site, not here).
    const SLICE_SCANNERS: &[&str] = &["r16_q1_coverage_fault_gap"];
    // Producer reason routing: formats a reason for an incoming
    // record, never scans retained rows.
    const ROUTING: &[&str] = &["aggregated_unrouted_reason"];
    // Terminal-report diagnostics: scan caller-owned JSON rows
    // from a finished report, never the live registry.
    const JSON_PRINTERS: &[&str] = &["print_scale_shed_reasons"];
    // Transitively covered (file, fn): these filter rows
    // already returned through the settled view by
    // `semantic_gap_subjects` (rowed above), so their own bodies
    // hold no direct registry read.
    const TRANSITIVE: &[(&str, &str)] = &[
        (
            "src/semantic_capture/tests/custody_chain_tests/sem3_feed.rs",
            "has_loss_subject",
        ),
        (
            "src/semantic_capture/tests/custody_chain_tests/sem4_feed.rs",
            "unrouted_reasons",
        ),
    ];
    // Shared readers that must go through the settled view (one
    // entry per definition site; duplicates across modules list
    // each file).
    const SETTLED_READERS: &[(&str, &str)] = &[
        (
            "src/discovery/inventory_coordinator/semantics.rs",
            "unrouted_gap_reasons",
        ),
        (
            "src/discovery/inventory_coordinator/semantics.rs",
            "unrouted_gap_calls",
        ),
        (
            "src/discovery/inventory_coordinator/semantics.rs",
            "unrouted_subject_calls",
        ),
        (
            "src/inventory/joint_stop_races_privileged_tests.rs",
            "sum_unrouted_disclosed",
        ),
        (
            "src/inventory/joint_stop_races_privileged_tests.rs",
            "count_callerless_gap_entries",
        ),
        (
            "src/inventory/privileged_tests.rs",
            "count_callerless_gap_entries",
        ),
        (
            "src/inventory/privileged_tests.rs",
            "joint_gaps_fingerprint",
        ),
        (
            "src/inventory/privileged_tests.rs",
            "checked_callerless_gap_exemptions",
        ),
        (
            "src/semantic_capture/tests/custody_chain_tests/sem1_feed.rs",
            "semantic_gap_subjects",
        ),
        (
            "src/semantic_capture/tests/custody_chain_tests/sem5_feed.rs",
            "unrouted_reasons",
        ),
    ];
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&root, &mut files);
    let mut bad = Vec::new();
    for (want_file, want_fn) in SETTLED_READERS {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(want_file);
        let text = std::fs::read_to_string(&path).unwrap();
        let (found, bodies) = unsettled_reader_bodies(&text, want_fn);
        for _ in &bodies {
            bad.push(format!(
                "{want_file}::{want_fn} does not read through settled_gaps_for_test"
            ));
        }
        if !found {
            bad.push(format!("{want_file}::{want_fn} not found"));
        }
    }
    for path in &files {
        let text = std::fs::read_to_string(path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            let body = code(line);
            let is_scan = body.contains("== \"semantic calls unrouted")
                || body.contains("!= \"semantic calls unrouted")
                || body.contains("starts_with(\"semantic calls unrouted\")");
            if !is_scan {
                continue;
            }
            // The guard's own subject dispatch routes to the
            // fail-closed call below it; it scans no rows.
            if body.contains("if subject.starts_with(\"semantic calls unrouted\")") {
                continue;
            }
            let (name, start) = enclosing_fn(&lines, index);
            if SLICE_SCANNERS.contains(&name.as_str())
                || ROUTING.contains(&name.as_str())
                || JSON_PRINTERS.contains(&name.as_str())
            {
                continue;
            }
            let rel = path
                .strip_prefix(env!("CARGO_MANIFEST_DIR"))
                .unwrap_or(path)
                .to_string_lossy()
                .trim_start_matches('/')
                .to_string();
            if TRANSITIVE.contains(&(rel.as_str(), name.as_str())) {
                continue;
            }
            let window = lines[start..=index].join("\n");
            let settled = [
                "assert_no_pending_unrouted_for_test",
                "settled_gaps_for_test",
                "stage_settled_aggregates",
                "settle_aggregates",
                "disclose_settled_aggregates",
                "unrouted_pending_entries_for_test",
                "pending_aggregate_loss",
                "commit_terminal_disclosures_for_final",
            ]
            .iter()
            .any(|token| window.contains(token));
            if !settled {
                bad.push(format!(
                    "{}:{} in {name}: {body}",
                    path.display(),
                    index + 1
                ));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "unsettled unrouted row scans:\n{}",
        bad.join("\n")
    );
}

/// Bodies of `want_fn` in `text` that never read through the settled
/// view, with whether the definition exists at all. Bodies end at the
/// next `fn` definition (the F2-3 site); the caller formats one
/// violation per body.
fn unsettled_reader_bodies(text: &str, want_fn: &str) -> (bool, Vec<String>) {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = false;
    let mut bodies = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let is_wanted =
            crate::test_support::fn_prefix::fn_def_name(line).is_some_and(|name| name == want_fn);
        if !is_wanted {
            continue;
        }
        found = true;
        let end = lines
            .iter()
            .enumerate()
            .skip(index + 1)
            .find_map(|(next, candidate)| {
                crate::test_support::fn_prefix::fn_def_name(candidate).map(|_| next)
            })
            .unwrap_or(lines.len());
        let body = lines[index..end].join("\n");
        if !body.contains("settled_gaps_for_test") {
            bodies.push(body);
        }
    }
    (found, bodies)
}

/// Killing fixture for the body-end finder (F2-3): a reader whose body
/// never touches the settled view flags even when settled text follows
/// its body; a blind finder extends the body to EOF and misses it.
#[test]
pub(super) fn unsettled_reader_body_flags_marker_past_body_end() {
    let text = "fn unrouted_gap_reasons(&self) -> u32 {\n    0\n}\nfn settled_gaps_for_test() {}\n";
    let (found, bodies) = unsettled_reader_bodies(text, "unrouted_gap_reasons");
    assert!(found, "the planted reader is found");
    assert_eq!(bodies.len(), 1, "the marker-less body flags");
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
