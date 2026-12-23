//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

/// Split-closure source for the lint below: the registry root plus
/// every split child, so moved code is scanned exactly as before the
/// split. A guard reading only the residual root would pass while a
/// forbidden primitive hides in a child (a false green).
fn registry_sources() -> &'static str {
    crate::test_support::split_sources::read("src/discovery/caller_registry.rs")
}

/// The published-gap-row lint as a pure check over source text: no
/// forbidden mutation primitive anywhere, and exactly one retention
/// site inside `retain_row`. Spelling halves keep this
/// function's own literals from matching themselves.
fn check_published_gap_rows(source: &str) -> Result<(), String> {
    // Each forbidden primitive is spelled in two halves so this
    // test's own literals never match themselves.
    for (left, right) in [
        ("mem::replace(&mut retain", "ed"),
        ("mem::replace(&mut self.ga", "ps"),
        ("mem::take(&mut self.ga", "ps"),
        ("&mut self.ga", "ps"),
        ("&mut self.gap_log.ga", "ps"),
        ("mem::take(&mut self.gap_log.ga", "ps"),
        (".gaps.get", "_mut("),
        (".gaps.iter", "_mut("),
        (".gaps.first", "_mut("),
        (".gaps.last", "_mut("),
        ("gap_index.rem", "ove("),
        (".gaps.rem", "ove("),
        (".gaps.ins", "ert("),
        (".gaps.app", "end("),
        (".gaps.ext", "end("),
        (".gaps.sw", "ap("),
        (".gaps.swap_rem", "ove("),
        (".gaps.ret", "ain("),
        (".gaps.cl", "ear("),
        (".gaps.trun", "cate("),
        (".gaps.so", "rt("),
        (".gaps.sort", "_by("),
        (".gaps.sort_uns", "table("),
        (".gaps.de", "dup("),
        (".gaps.de", "dup_by("),
        (".gaps.po", "p("),
        (".gaps.dra", "in("),
        (".gaps.res", "ize("),
        (".gaps.split", "_off("),
        (".gaps.as_mut", "_ptr("),
        (".gaps.spare_capacity", "_mut("),
        ("mem::sw", "ap("),
        ("self.ga", "ps["),
        ("gap_log.ga", "ps["),
    ] {
        let forbidden = format!("{left}{right}");
        if source.contains(&forbidden) {
            return Err(format!(
                "retained-row mutation primitive present: {forbidden}"
            ));
        }
    }
    let lines: Vec<&str> = source.lines().collect();
    for (left, right) in [("self.gaps.p", "ush"), ("gap_index.ins", "ert")] {
        let retained = format!("{left}{right}");
        let sites: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.contains(&retained))
            .map(|(index, _)| index)
            .collect();
        if sites.len() != 1 {
            return Err(format!("one {retained} site: {sites:?}"));
        }
        let Some(enclosing) = (0..sites[0]).rev().find_map(|index| {
            lines[index]
                .strip_prefix("    fn ")
                .and_then(|rest| rest.split('(').next())
                .map(str::to_string)
        }) else {
            return Err(format!("{retained} has no enclosing function"));
        };
        if enclosing != "retain_row" {
            return Err(format!("{retained} lives outside the one retention point"));
        }
    }
    Ok(())
}

/// MECHANICAL: no code path mutates a published gap row, so
/// a `gap_recorded` identity can never go stale. Two layers:
/// the `gaps` field is private with a shared-only accessor
/// (`gaps(&self)`), so no `&mut` escapes the module; inside
/// the module this lint forbids every direct-receiver mutation
/// spelling plus any direct `&mut` borrow of the field (which
/// closes aliased receivers at the borrow site), and rows are
/// retained at exactly one site. Allowed constructors (the
/// documented funnel — every gap row is born here, never edited
/// after): `push_gap` / `push_gap_as` / `push_gap_classified`,
/// which alone calls `retain_row`,
/// with the settle disclosure the one emitter for every
/// aggregated gap. (`gap_repeats` bumps and `gap_classes`
/// updates are parallel-vector state, not row identity: the
/// stream's `gap_repeated` channel carries repeats by design.
/// Residual: a source-text lint, not a type proof — interior
/// `unsafe` or a new `&mut` accessor would need review.)
#[test]
pub(super) fn no_code_path_mutates_a_published_gap_row() {
    check_published_gap_rows(registry_sources()).expect("gap rows unmutated")
}

/// Routing pin: the lint input covers moved code, not just the
/// residual root. The marker names a method that lives in a split
/// production child; if the read ever reverts to the root alone, this
/// fails instead of the lint passing on a partial scan. Spelled in
/// halves so this file itself never contains the joined marker.
#[test]
fn gap_lint_reads_split_children() {
    let marker = ["fn apply_bound_wit", "ness"].concat();
    assert!(registry_sources().contains(&marker));
}

/// Killing test (F1/F5): a forbidden primitive physically located in
/// a split child file must fail the check through the closure read.
/// The probe is spelled in halves so this file itself stays clean
/// under the lint; the failure is pinned to the probe spelling so a
/// merely structureless fixture cannot pass vacuously.
#[test]
fn gap_lint_catches_mutation_planted_in_a_child() {
    let probe = [".gaps.iter", "_mut()"].concat();
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("root.rs"), "// ROOT\nmod child;\n").expect("write");
    std::fs::create_dir(dir.path().join("root")).expect("mkdir");
    std::fs::write(
        dir.path().join("root/child.rs"),
        format!("//! split-from: root.rs\nfn evil() {{\n    let _ = self{probe};\n}}\n"),
    )
    .expect("write");
    let chunks = crate::test_support::split_sources::read_chunks_at(dir.path(), "root.rs")
        .expect("fixture graph validates");
    let closure = crate::test_support::split_sources::join_chunk_texts(&chunks);
    assert!(closure.contains(&probe), "closure carries the child bytes");
    let error = check_published_gap_rows(&closure).expect_err("probe must fail the lint");
    assert!(
        error.contains("retained-row mutation primitive"),
        "failure names the probe, not the fixture shape: {error}"
    );
}

#[test]
pub(super) fn pool_exhaustion_aggregate_discloses_once_at_settle() {
    // Under a one-entry gap cap filled by an unrelated gap, the
    // exhaustion filings accumulate silently and the settle
    // disclosure retains the condition exactly once through the
    // stop-time reserve — never one suppression per filing.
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
    registry.record_aggregated_exhaustion(1, 66_000, 65_536);
    registry.publish();
    registry.record_aggregated_exhaustion(2, 66_560, 65_536);
    registry.publish();
    registry.record_aggregated_exhaustion(1, 66_000, 65_536);
    registry.publish();
    assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
    assert_eq!(registry.gaps()[0].subject, "unrelated");
    registry.stage_settled_aggregates();
    registry.publish();
    assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
    assert_eq!(registry.gaps()[1].subject, "holder scan pool exhausted");
    assert!(
        registry.gaps()[1].reason.contains("4 scans deferred"),
        "summed filings: {}",
        registry.gaps()[1].reason
    );
    assert_eq!(registry.gaps_suppressed(), 0);
}

#[test]
pub(super) fn aggregated_unrouted_gaps_separate_pre_binding_from_bound_drains() {
    // Pre-binding sheds ("with 0 bindings") forgive against the
    // pre-binding note; post-binding sheds stay loss. Merging
    // across the 0/N boundary would erase that distinction, so
    // each bindings count aggregates separately. Drains
    // accumulate silently; the settle disclosure retains one
    // row per key.
    let mut registry = registry();
    registry.record_aggregated_unrouted(
        "semantic calls unrouted".into(),
        4,
        vec![("NoFile".into(), 4)],
        0,
    );
    registry.publish();
    registry.record_aggregated_unrouted(
        "semantic calls unrouted".into(),
        6,
        vec![("NoFile".into(), 6)],
        3,
    );
    registry.publish();
    registry.record_aggregated_unrouted(
        "semantic calls unrouted".into(),
        2,
        vec![("NoFile".into(), 2)],
        0,
    );
    registry.publish();
    assert!(registry.gaps().is_empty(), "{:?}", registry.gaps());
    registry.stage_settled_aggregates();
    registry.publish();
    assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
    let zero = registry
        .gaps()
        .iter()
        .find(|gap| gap.reason.ends_with("with 0 bindings"))
        .expect("the 0-bindings row survives");
    assert!(
        zero.reason.starts_with("6 calls shed without a route ("),
        "0-bindings sum: {}",
        zero.reason
    );
    let bound = registry
        .gaps()
        .iter()
        .find(|gap| gap.reason.ends_with("with 3 bindings"))
        .expect("the bound row survives");
    assert!(
        bound.reason.starts_with("6 calls shed without a route ("),
        "bound sum: {}",
        bound.reason
    );
}

#[test]
pub(super) fn terminal_gaps_survive_a_per_drain_flood() {
    // Terminal/stop-time gaps stage last and must never be
    // crowded out by a per-drain flood: in-run gaps keep the full
    // bound, and terminal gaps use headroom above it.
    let mut registry = registry();
    for n in 0..DEFAULT_MAX_GAPS + 76 {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("flood-{n}"),
            reason: "x".into(),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    assert_eq!(
        registry.gaps().len(),
        DEFAULT_MAX_GAPS,
        "per-drain keeps the full bound"
    );
    assert_eq!(
        registry.gaps_suppressed(),
        76,
        "the 76 flood rows past the bound suppress exactly"
    );
    registry.enter_terminal_phase();
    for n in 0..TERMINAL_GAP_RESERVE {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("terminal-{n}"),
            reason: "y".into(),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    assert_eq!(
        registry.gaps().len(),
        DEFAULT_MAX_GAPS + TERMINAL_GAP_RESERVE
    );
    assert_eq!(
        registry.gaps_suppressed(),
        76,
        "terminal disclosures add headroom rows, never suppressions"
    );
    assert!(
        registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "terminal-0"),
        "first terminal gap retained"
    );
    assert!(
        registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == format!("terminal-{}", TERMINAL_GAP_RESERVE - 1)),
        "last terminal gap retained"
    );
}

#[test]
pub(super) fn terminal_gaps_survive_a_staged_flood_in_a_single_publish() {
    // The staged interaction the split-publish twin hides: a flood
    // staged before the phase flip applies in the same publication
    // as terminal gaps staged after it. The per-staged-gap flag
    // holds the flood to the bound, so the headroom stays whole
    // for the terminal disclosures.
    let mut registry = registry();
    for n in 0..DEFAULT_MAX_GAPS + 76 {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("flood-{n}"),
            reason: "x".into(),
            budget: None,
            units: None,
        });
    }
    registry.enter_terminal_phase();
    for n in 0..TERMINAL_GAP_RESERVE {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("terminal-{n}"),
            reason: "y".into(),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    assert_eq!(
        registry.gaps().len(),
        DEFAULT_MAX_GAPS + TERMINAL_GAP_RESERVE,
        "the flood keeps the bound, the terminal gaps the headroom"
    );
    assert_eq!(
        registry.gaps_suppressed(),
        76,
        "only the flood rows past the bound suppress"
    );
    for n in 0..TERMINAL_GAP_RESERVE {
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == format!("terminal-{n}")),
            "terminal gap {n} survives the staged flood"
        );
    }
}

#[test]
pub(super) fn settled_aggregates_past_a_full_shared_reserve_suppress_honestly() {
    // The saturated-reserve shape: bound plus shared reserve
    // filled with ordinary rows, then one aggregate of each
    // kind settles. The three shared-reserve rows (unrouted,
    // exhaustion, demoted) suppress into the counted total —
    // named loss becomes counted loss, never silent loss — while
    // the INFO row still retains through its own headroom.
    let mut registry = registry();
    for n in 0..DEFAULT_MAX_GAPS {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("flood-{n}"),
            reason: "x".into(),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    registry.enter_terminal_phase();
    for n in 0..TERMINAL_GAP_RESERVE {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("terminal-{n}"),
            reason: "y".into(),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    assert_eq!(
        registry.gaps().len(),
        DEFAULT_MAX_GAPS + TERMINAL_GAP_RESERVE
    );
    assert_eq!(registry.gaps_suppressed(), 0);
    let info = module_info("/lib/sat.so", 21, AdmissionState::Admitted);
    let key = info.key.clone();
    registry.note_mapping(CallerId(0), 60, info, 100);
    registry.publish();
    registry.record_aggregated_unrouted(
        "semantic calls unrouted".into(),
        5,
        vec![("NoFile".into(), 5)],
        0,
    );
    registry.record_aggregated_exhaustion(2, 66_000, 65_536);
    registry.note_counted_use(CallerId(0), &key, 5, 110, 120, 3);
    registry.note_info_lane_receipt(Some("injected".into()), 3);
    registry.publish();
    assert_eq!(
        registry.pending_aggregate_loss(),
        4,
        "one pending entry per kind"
    );
    let retained_before = registry.gaps().len();
    let suppressed_before = registry.gaps_suppressed();
    registry.stage_settled_aggregates();
    registry.publish();
    assert_eq!(
        registry.gaps_suppressed() - suppressed_before,
        3,
        "the three shared-reserve rows suppress counted"
    );
    assert_eq!(
        registry.gaps().len() - retained_before,
        1,
        "only the INFO row retains past the full reserve"
    );
    assert!(
        registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "provider info"),
        "the INFO row rides its own headroom"
    );
    assert_eq!(
        registry.pending_aggregate_loss(),
        0,
        "settle drains every accumulator even past the reserve"
    );
}

#[test]
pub(super) fn terminal_info_aggregates_keep_dedicated_headroom_above_the_shared_reserve() {
    // The six terminal INFO aggregates (cut, four run totals, the
    // deferred fold) retain above a filled shared reserve, while
    // a 65th ordinary terminal gap still suppresses.
    let mut registry = registry();
    for n in 0..DEFAULT_MAX_GAPS {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("flood-{n}"),
            reason: "x".into(),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    registry.enter_terminal_phase();
    for n in 0..TERMINAL_GAP_RESERVE {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("terminal-{n}"),
            reason: "y".into(),
            budget: None,
            units: None,
        });
    }
    for n in 0..TERMINAL_AGGREGATE_HEADROOM {
        registry.record_terminal_aggregate(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("aggregate-{n}"),
            reason: "z".into(),
            budget: None,
            units: None,
        });
    }
    registry.record_gap(RegistryGap {
        caller: None,
        module: None,
        pid: None,
        subject: "terminal-overflow".into(),
        reason: "y".into(),
        budget: None,
        units: None,
    });
    registry.publish();
    assert_eq!(
        registry.gaps().len(),
        DEFAULT_MAX_GAPS + TERMINAL_GAP_RESERVE + TERMINAL_AGGREGATE_HEADROOM
    );
    for n in 0..TERMINAL_AGGREGATE_HEADROOM {
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == format!("aggregate-{n}")),
            "aggregate {n} retains above the filled shared reserve"
        );
    }
    assert_eq!(
        registry.gaps_suppressed(),
        1,
        "only the ordinary overflow past the shared reserve suppresses"
    );
}

#[test]
pub(super) fn terminal_aggregates_staged_before_the_phase_flip_still_retain() {
    // The retained cooperative lane stages its final INFO cut and
    // Finish before `on_lane_stopped` flips the retention phase;
    // aggregates carry explicit terminal retention, so they retain
    // even when staged before the flip and applied after it.
    let mut registry = registry();
    for n in 0..DEFAULT_MAX_GAPS {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("flood-{n}"),
            reason: "x".into(),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    for n in 0..TERMINAL_AGGREGATE_HEADROOM {
        registry.record_terminal_aggregate(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("aggregate-{n}"),
            reason: "z".into(),
            budget: None,
            units: None,
        });
    }
    registry.enter_terminal_phase();
    registry.publish();
    assert_eq!(
        registry.gaps().len(),
        DEFAULT_MAX_GAPS + TERMINAL_AGGREGATE_HEADROOM,
        "staged-before-phase aggregates retain through the flip"
    );
    for n in 0..TERMINAL_AGGREGATE_HEADROOM {
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == format!("aggregate-{n}")),
            "aggregate {n} retains despite staging before the phase"
        );
    }
    assert_eq!(
        registry.gaps_suppressed(),
        0,
        "no suppression when only aggregates ride the headroom"
    );
}

#[test]
pub(super) fn early_aggregates_leave_the_shared_reserve_for_late_diagnostics() {
    // Either stage order preserves both budgets: six aggregates
    // staged first must not consume the shared 64-slot reserve a
    // late ordinary stop diagnostic needs.
    let mut registry = registry();
    for n in 0..DEFAULT_MAX_GAPS {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("flood-{n}"),
            reason: "x".into(),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    registry.enter_terminal_phase();
    for n in 0..TERMINAL_AGGREGATE_HEADROOM {
        registry.record_terminal_aggregate(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("aggregate-{n}"),
            reason: "z".into(),
            budget: None,
            units: None,
        });
    }
    for n in 0..TERMINAL_GAP_RESERVE {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("terminal-{n}"),
            reason: "y".into(),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    assert_eq!(
        registry.gaps().len(),
        DEFAULT_MAX_GAPS + TERMINAL_GAP_RESERVE + TERMINAL_AGGREGATE_HEADROOM,
        "early aggregates plus a full shared reserve all retain"
    );
    for n in 0..TERMINAL_GAP_RESERVE {
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == format!("terminal-{n}")),
            "ordinary terminal gap {n} retains beside early aggregates"
        );
    }
    assert_eq!(
        registry.gaps_suppressed(),
        0,
        "a full shared reserve beside aggregates suppresses nothing"
    );
}

#[test]
pub(super) fn tiny_gap_limits_keep_every_slot_for_per_drain_gaps() {
    // No reservation when the bound itself fits inside it:
    // small-limit twins keep their exact per-drain behavior.
    let mut registry =
        CallerRegistry::new(RegistryLimits::new(64, 64, 64, 3, 1 << 20, 64).unwrap());
    for n in 0..3 {
        registry.record_gap(RegistryGap {
            pid: Some(100 + n),
            subject: format!("subject-{n}"),
            ..collapse_gap()
        });
    }
    registry.publish();
    assert_eq!(registry.gaps().len(), 3);
    assert_eq!(registry.gaps_suppressed(), 0);
}

/// Very many processes lose calls: a few rows name one process each, one
/// row for each cause has the rest, and the rows of the stop find room.
#[test]
pub(super) fn lost_calls_of_many_processes_leave_room_for_the_stop_rows() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    for caller in 0..5_000 {
        for (why, calls) in [
            (CallLoss::HistoryEnded, 2),
            (CallLoss::ReceiptCut, 1),
            (CallLoss::Unrouted, 3),
        ] {
            registry.count_lost_calls(CallerId(caller), None, calls, why);
        }
    }
    registry.enter_terminal_phase();
    registry.stage_settled_aggregates();
    for n in 0..TERMINAL_GAP_RESERVE {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("terminal-{n}"),
            reason: "y".into(),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    assert_eq!(registry.gaps_suppressed(), 0);
    let reasons = |why: CallLoss| -> Vec<&str> {
        let rows = registry.gaps().iter();
        rows.filter(|gap| gap.reason.ends_with(why.reason()))
            .map(|gap| gap.reason.as_str())
            .collect()
    };
    for (why, each) in [
        (CallLoss::HistoryEnded, 2),
        (CallLoss::ReceiptCut, 1),
        (CallLoss::Unrouted, 3),
    ] {
        let rows = reasons(why);
        assert_eq!(rows.len(), 65, "{why:?}");
        assert_eq!(
            rows[64],
            format!(
                "{} calls of further processes: {}",
                (5_000 - 64) * each,
                why.reason()
            )
        );
    }
}
