//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

#[test]
pub(super) fn tiny_gap_bound_keeps_first_n_and_counts_the_rest_exactly() {
    // The `--max-gaps 3` shape: retention is first-N-wins and the
    // suppression counter accounts every gap past the bound, so
    // retained + suppressed always equals total evidence.
    let mut registry =
        CallerRegistry::new(RegistryLimits::new(64, 64, 64, 3, 1 << 20, 64).unwrap());
    for n in 0..10 {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(100 + n),
            subject: format!("subject-{n}"),
            reason: format!("reason-{n}"),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    assert_eq!(registry.gaps().len(), 3);
    assert_eq!(registry.gaps_suppressed(), 7);
    assert_eq!(
        registry
            .gaps()
            .iter()
            .map(|gap| gap.pid)
            .collect::<Vec<_>>(),
        vec![Some(100), Some(101), Some(102)]
    );
}

#[test]
pub(super) fn default_gap_bound_retains_8192_distinct_gaps() {
    // The default `--max-gaps` bound: 8,192 distinct gaps retain
    // with nothing suppressed, and the 8,193rd counts suppressed
    // exactly. First-N-wins, like the tiny-bound twin above.
    let mut registry = registry();
    for n in 0..8192 {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(n),
            subject: format!("subject-{n}"),
            reason: format!("reason-{n}"),
            budget: None,
            units: None,
        });
    }
    registry.publish();
    assert_eq!(registry.gaps().len(), 8192);
    assert_eq!(registry.gaps_suppressed(), 0);
    registry.record_gap(RegistryGap {
        caller: None,
        module: None,
        pid: Some(8192),
        subject: "subject-8192".into(),
        reason: "reason-8192".into(),
        budget: None,
        units: None,
    });
    registry.publish();
    assert_eq!(registry.gaps().len(), 8192);
    assert_eq!(registry.gaps_suppressed(), 1);
}

/// Verdict classes of retained rows (v0.7.2 I1/I4/I5): a pending
/// loss row resolves to a typed note by exact identity, a later loss
/// recording returns it to `Loss`, a note never lowers a loss row,
/// a cleared note re-raises on recurrence, and a classification of
/// a non-retained row changes nothing. The record compared is the
/// typed `(gap, repeats, class)` table, exactly.
#[test]
pub(super) fn gap_classes_resolve_recur_and_never_lower_a_loss() {
    use super::{GapClass, NoteKind};
    let table = |registry: &CallerRegistry| -> Vec<(String, u64, GapClass)> {
        registry
            .gaps()
            .iter()
            .zip(registry.gap_repeats())
            .zip(registry.gap_classes())
            .map(|((gap, repeats), class)| (gap.subject.clone(), *repeats, *class))
            .collect()
    };
    let row = |subject: &str| RegistryGap {
        caller: Some(CallerId(3)),
        module: None,
        pid: Some(30),
        subject: subject.into(),
        reason: "r".into(),
        budget: None,
        units: None,
    };
    let mut registry = registry();
    registry.record_gap(row("delay"));
    registry.classify_gap(
        row("never-recorded"),
        GapClass::Note(NoteKind::ActivationDeferred),
    );
    registry.publish();
    assert_eq!(table(&registry), vec![("delay".into(), 1, GapClass::Loss)]);
    registry.classify_gap(row("delay"), GapClass::Note(NoteKind::ActivationDeferred));
    registry.publish();
    assert_eq!(
        table(&registry),
        vec![(
            "delay".into(),
            1,
            GapClass::Note(NoteKind::ActivationDeferred)
        )],
        "a resolved delay is a note"
    );
    registry.record_gap(row("delay"));
    registry.publish();
    assert_eq!(
        table(&registry),
        vec![("delay".into(), 2, GapClass::Loss)],
        "a recurring delay is pending again"
    );
    registry.record_note(row("delay"), NoteKind::ActivationDeferred);
    registry.publish();
    assert_eq!(
        table(&registry),
        vec![("delay".into(), 3, GapClass::Loss)],
        "a note recording never lowers a loss row"
    );
    registry.record_note(row("demoted"), NoteKind::MemberDemoted);
    registry.classify_gap(row("demoted"), GapClass::Cleared);
    registry.publish();
    assert_eq!(
        table(&registry)[1],
        ("demoted".into(), 1, GapClass::Cleared)
    );
    registry.record_note(row("demoted"), NoteKind::MemberDemoted);
    registry.publish();
    assert_eq!(
        table(&registry)[1],
        ("demoted".into(), 2, GapClass::Note(NoteKind::MemberDemoted)),
        "a cleared note re-raises when it recurs"
    );
    assert_eq!(
        (registry.gaps_suppressed(), registry.notes_suppressed()),
        (0, 0)
    );
}

/// A distinct note past the gap bound counts in `notes_suppressed`,
/// never in `gaps_suppressed` (it records no loss); a distinct loss
/// past the bound still counts in `gaps_suppressed`.
#[test]
pub(super) fn suppressed_notes_count_apart_from_suppressed_gaps() {
    use super::NoteKind;
    let mut registry =
        CallerRegistry::new(RegistryLimits::new(64, 64, 64, 1, 1 << 20, 64).unwrap());
    let row = |n: u32| RegistryGap {
        caller: None,
        module: None,
        pid: Some(n),
        subject: format!("s{n}"),
        reason: "r".into(),
        budget: None,
        units: None,
    };
    registry.record_gap(row(0));
    registry.record_note(row(1), NoteKind::FoldDeferredOversized);
    registry.record_note(row(1), NoteKind::FoldDeferredOversized);
    registry.record_gap(row(2));
    registry.publish();
    assert_eq!(registry.gaps().len(), 1);
    assert_eq!(
        (registry.gaps_suppressed(), registry.notes_suppressed()),
        (1, 1)
    );
}

/// No identity is ever suppressed as both a note and a loss: the
/// suppression memory is keyed by identity alone, so a repeat with
/// the other class would count in neither counter. Debug builds
/// assert against it (no production identity is recorded both
/// ways).
#[test]
#[should_panic(expected = "suppressed as both")]
pub(super) fn same_identity_suppressed_as_note_and_loss_trips_the_debug_assert() {
    use super::NoteKind;
    let mut registry =
        CallerRegistry::new(RegistryLimits::new(64, 64, 64, 1, 1 << 20, 64).unwrap());
    registry.record_gap(RegistryGap {
        caller: None,
        module: None,
        pid: Some(0),
        subject: "filler".into(),
        reason: "r".into(),
        budget: None,
        units: None,
    });
    let row = RegistryGap {
        caller: None,
        module: None,
        pid: Some(7),
        subject: "s".into(),
        reason: "r".into(),
        budget: None,
        units: None,
    };
    registry.record_note(row.clone(), NoteKind::FoldDeferredOversized);
    registry.record_gap(row);
    registry.publish();
}

#[test]
pub(super) fn a_twenty_pass_run_publishes_one_collapse_gap_with_twenty_repeats() {
    let mut registry = registry();
    for _ in 0..20 {
        registry.record_gap(collapse_gap());
        registry.publish();
    }
    assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
    assert_eq!(registry.gap_repeats(), &[20]);
    assert_eq!(registry.gaps_suppressed(), 0);
}

#[test]
pub(super) fn duplicates_within_one_pass_count_too() {
    let mut registry = registry();
    registry.record_gap(collapse_gap());
    registry.record_gap(collapse_gap());
    registry.publish();
    assert_eq!(registry.gaps().len(), 1);
    assert_eq!(registry.gap_repeats(), &[2]);
}

#[test]
pub(super) fn demoted_placements_fold_into_one_counted_gap_per_module() {
    // Round 4, window anchor, folded: three demoted placements (two
    // callers on a.so, one on b.so) retain one counted row per
    // module instead of one row per caller. Each row keeps
    // `repeats` 1: the count lives in the reason. Placements
    // accumulate silently; the settle disclosure retains the rows.
    let mut registry = registry();
    let info_a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key_a = info_a.key.clone();
    let info_b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    let key_b = info_b.key.clone();
    registry.note_mapping(CallerId(0), 50, info_a.clone(), 100);
    registry.note_mapping(CallerId(1), 51, info_a, 100);
    registry.note_mapping(CallerId(2), 52, info_b, 100);
    registry.publish();
    registry.note_counted_use(CallerId(0), &key_a, 5, 110, 120, 3);
    registry.note_counted_use(CallerId(1), &key_a, 7, 130, 140, 4);
    registry.note_counted_use(CallerId(2), &key_b, 9, 150, 160, 2);
    registry.publish();
    assert!(
        !registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == DEMOTED_COUNT_PLACED),
        "placements stay silent until settle: {:?}",
        registry.gaps()
    );
    registry.stage_settled_aggregates();
    registry.publish();
    let markers: Vec<_> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == DEMOTED_COUNT_PLACED)
        .collect();
    assert_eq!(markers.len(), 2, "{:?}", registry.gaps());
    assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
    let id_a = registry.module_id_for(&key_a).unwrap();
    let id_b = registry.module_id_for(&key_b).unwrap();
    for marker in &markers {
        assert_eq!(marker.caller, None, "{marker:?}");
    }
    assert_eq!(registry.gap_repeats(), &[1, 1]);
    let row_a = markers.iter().find(|gap| gap.module == Some(id_a)).unwrap();
    let row_b = markers.iter().find(|gap| gap.module == Some(id_b)).unwrap();
    assert!(
        row_a.reason.contains("(2 placements)"),
        "two placements on a.so: {}",
        row_a.reason
    );
    assert!(
        row_b.reason.contains("(1 placement)"),
        "one placement on b.so: {}",
        row_b.reason
    );
}

#[test]
pub(super) fn distinct_gaps_each_appear_and_count_their_own_repeats() {
    // Every published field is identity: a gap differing in any one
    // field is a different gap.
    let base = collapse_gap();
    let variants = [
        RegistryGap {
            caller: Some(CallerId(1)),
            ..base.clone()
        },
        RegistryGap {
            module: Some(ModuleId(1)),
            ..base.clone()
        },
        RegistryGap {
            pid: Some(7),
            ..base.clone()
        },
        RegistryGap {
            subject: "other".into(),
            ..base.clone()
        },
        RegistryGap {
            reason: "other".into(),
            ..base.clone()
        },
        RegistryGap {
            budget: Some(BudgetRefusal {
                resource: "callers",
                limit: 1,
                requested: 2,
            }),
            ..base.clone()
        },
        RegistryGap {
            budget: Some(BudgetRefusal {
                resource: "callers",
                limit: 1,
                requested: 3,
            }),
            ..base.clone()
        },
    ];
    let mut registry = registry();
    for pass in 0..3 {
        registry.record_gap(base.clone());
        for variant in &variants {
            registry.record_gap(variant.clone());
        }
        registry.publish();
        assert_eq!(registry.gaps().len(), 1 + variants.len(), "pass {pass}");
    }
    assert_eq!(registry.gap_repeats(), &[3; 8]);
    assert_eq!(registry.gaps()[0], base, "first occurrence keeps its place");
}

#[test]
pub(super) fn duplicates_never_consume_the_gap_budget() {
    let mut registry =
        CallerRegistry::new(RegistryLimits::new(64, 64, 64, 3, 1 << 20, 64).unwrap());
    for pass in 0..10 {
        for n in 0..3 {
            registry.record_gap(RegistryGap {
                pid: Some(100 + n),
                subject: format!("subject-{n}"),
                ..collapse_gap()
            });
        }
        registry.publish();
        assert_eq!(registry.gaps().len(), 3, "pass {pass}");
        assert_eq!(registry.gaps_suppressed(), 0, "pass {pass}: duplicates");
    }
    assert_eq!(registry.gap_repeats(), &[10, 10, 10]);
    // A genuinely new gap past the full budget is the only thing
    // that suppresses.
    registry.record_gap(RegistryGap {
        subject: "late".into(),
        ..collapse_gap()
    });
    registry.publish();
    assert_eq!(registry.gaps().len(), 3);
    assert_eq!(registry.gaps_suppressed(), 1);
}

#[test]
pub(super) fn a_suppressed_gap_that_recurs_is_counted_once() {
    let mut registry =
        CallerRegistry::new(RegistryLimits::new(64, 64, 64, 2, 1 << 20, 64).unwrap());
    for n in 0..2 {
        registry.record_gap(RegistryGap {
            pid: Some(n),
            ..collapse_gap()
        });
    }
    registry.publish();
    for _ in 0..10 {
        registry.record_gap(collapse_gap());
        registry.publish();
    }
    assert_eq!(registry.gaps().len(), 2);
    assert_eq!(registry.gaps_suppressed(), 1, "one distinct suppressed gap");
    registry.record_gap(RegistryGap {
        subject: "second".into(),
        ..collapse_gap()
    });
    registry.record_gap(collapse_gap());
    registry.publish();
    assert_eq!(registry.gaps_suppressed(), 2);
}

#[test]
pub(super) fn suppressed_gap_memory_is_bounded_and_overflow_over_counts() {
    let mut registry =
        CallerRegistry::new(RegistryLimits::new(64, 64, 64, 1, 1 << 20, 64).unwrap());
    registry.record_gap(collapse_gap());
    let extra = 10;
    let distinct = MAX_SUPPRESSED_GAP_MEMORY + extra;
    for round in 0..2 {
        for n in 0..distinct {
            registry.record_gap(RegistryGap {
                pid: Some(n as u32 + 1),
                ..collapse_gap()
            });
        }
        registry.publish();
        let expect = distinct + if round == 1 { extra } else { 0 };
        assert_eq!(registry.gaps_suppressed(), expect as u64, "round {round}");
    }
    assert!(registry.gap_log.suppressed_seen.len() <= MAX_SUPPRESSED_GAP_MEMORY);
}

#[test]
pub(super) fn a_late_distinct_gap_is_retained_after_many_duplicate_passes() {
    let mut registry =
        CallerRegistry::new(RegistryLimits::new(64, 64, 64, 4, 1 << 20, 64).unwrap());
    for _ in 0..100 {
        registry.record_gap(collapse_gap());
        registry.publish();
    }
    registry.record_gap(RegistryGap {
        subject: "late".into(),
        ..collapse_gap()
    });
    registry.publish();
    assert_eq!(registry.gaps().len(), 2);
    assert_eq!(registry.gaps()[1].subject, "late");
    assert_eq!(registry.gap_repeats(), &[100, 1]);
    assert_eq!(registry.gaps_suppressed(), 0);
}

#[test]
pub(super) fn unproven_seed_shared_endpoint_attributes_to_the_mapped_sharer_not_the_first() {
    // Two admitted recorders, caller maps only the second-sorting one:
    // the exclusion must aggregate under the mapped sharer (the
    // placement winner the count takes), never under modules.first().
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    let (ka, kb) = (a.key.clone(), b.key.clone());
    assert!(ka < kb, "premise: first() would pick a.so");
    registry.note_mapping(CallerId(0), 50, b.clone(), 100);
    registry.publish();
    registry.note_bound_witness(CallerId(0), vec![ka.clone(), kb.clone()], 200);
    registry.publish();
    registry.note_unproven_seed_excluded(CallerId(0), vec![ka.clone(), kb.clone()]);
    registry.publish();
    registry.stage_settled_aggregates();
    registry.publish();
    let rows: Vec<_> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == UNPROVEN_SETUP_SEED_EXCLUDED)
        .collect();
    assert_eq!(rows.len(), 1, "{:?}", registry.gaps());
    let id_b = registry.module_id_for(&kb).unwrap();
    assert_eq!(rows[0].module, Some(id_b), "{:?}", rows[0]);
    assert!(
        rows[0].reason.contains("(1 exclusion)"),
        "single exclusion: {}",
        rows[0].reason
    );
}

#[test]
pub(super) fn unproven_seed_shared_endpoint_with_two_mapped_sharers_discloses_module_less() {
    // Caller maps both sharers: genuinely ambiguous, so the filing
    // takes the immediate module-less row instead of guessing
    // modules.first(). (Neither-mapped shares the same arm.)
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    let (ka, kb) = (a.key.clone(), b.key.clone());
    registry.note_mapping(CallerId(0), 50, a.clone(), 100);
    registry.note_mapping(CallerId(0), 50, b.clone(), 100);
    registry.publish();
    registry.note_bound_witness(CallerId(0), vec![ka.clone(), kb.clone()], 200);
    registry.publish();
    registry.note_unproven_seed_excluded(CallerId(0), vec![ka.clone(), kb.clone()]);
    registry.publish();
    let rows: Vec<_> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == UNPROVEN_SETUP_SEED_EXCLUDED)
        .collect();
    assert_eq!(rows.len(), 1, "{:?}", registry.gaps());
    assert_eq!(rows[0].module, None, "{:?}", rows[0]);
    assert!(
        rows[0].reason.contains(
            "excluded with no single module resolved (1 exclusion, 2 candidate recorders)"
        ),
        "module-less reason names the candidate count: {}",
        rows[0].reason
    );
    assert!(
        !rows[0].reason.contains("this module's count"),
        "module-less reason never claims a module: {}",
        rows[0].reason
    );
}

#[test]
pub(super) fn unproven_seed_two_exclusions_fold_into_one_counted_gap() {
    // Mirror of the demoted twin: two exclusions on one module
    // accumulate silently and settle into exactly one row whose
    // reason carries (2 exclusions) under that module.
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key_a = a.key.clone();
    registry.note_mapping(CallerId(0), 50, a.clone(), 100);
    registry.publish();
    let module = registry.module_id_for(&key_a);
    registry.push_unproven_seed_excluded(&key_a, module);
    registry.push_unproven_seed_excluded(&key_a, module);
    assert!(
        !registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == UNPROVEN_SETUP_SEED_EXCLUDED),
        "exclusions stay silent until settle: {:?}",
        registry.gaps()
    );
    registry.stage_settled_aggregates();
    registry.publish();
    let rows: Vec<_> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == UNPROVEN_SETUP_SEED_EXCLUDED)
        .collect();
    assert_eq!(rows.len(), 1, "{:?}", registry.gaps());
    assert_eq!(rows[0].module, module, "{:?}", rows[0]);
    assert!(
        rows[0].reason.contains("(2 exclusions)"),
        "two exclusions: {}",
        rows[0].reason
    );
}

#[test]
fn unproven_seed_staged_mapping_wins_over_the_pre_publish_snapshot() {
    // Production ordering (scan/stage/publish): B's mapping is
    // staged but unpublished when the exclusion stages, in the same
    // publication. The disclosure must aggregate under B (the edge
    // the witness takes at publication) — never module-less from
    // the pre-publish snapshot (no edge yet), and never first().
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    let (ka, kb) = (a.key.clone(), b.key.clone());
    assert!(ka < kb, "premise: first() would pick a.so");
    registry.note_mapping(CallerId(0), 50, b.clone(), 100);
    registry.note_unproven_seed_excluded(CallerId(0), vec![ka.clone(), kb.clone()]);
    registry.note_bound_witness(CallerId(0), vec![ka.clone(), kb.clone()], 200);
    registry.publish();
    registry.stage_settled_aggregates();
    registry.publish();
    let rows: Vec<_> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == UNPROVEN_SETUP_SEED_EXCLUDED)
        .collect();
    assert_eq!(rows.len(), 1, "{:?}", registry.gaps());
    let id_b = registry.module_id_for(&kb).unwrap();
    assert_eq!(rows[0].module, Some(id_b), "{:?}", rows[0]);
}

#[test]
fn unproven_seed_staged_second_mapping_forces_ambiguity_not_first_module() {
    // A committed, B staged in the same publication: at publication
    // the witness goes Shared, so the disclosure must be the
    // module-less row — never the pre-publish aggregate on A. The
    // settle makes the wrong pin visible (aggregates stay silent
    // until settle).
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    let (ka, kb) = (a.key.clone(), b.key.clone());
    registry.note_mapping(CallerId(0), 50, a.clone(), 100);
    registry.publish();
    registry.note_mapping(CallerId(0), 50, b.clone(), 100);
    registry.note_unproven_seed_excluded(CallerId(0), vec![ka.clone(), kb.clone()]);
    registry.note_bound_witness(CallerId(0), vec![ka.clone(), kb.clone()], 200);
    registry.publish();
    registry.stage_settled_aggregates();
    registry.publish();
    let rows: Vec<_> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == UNPROVEN_SETUP_SEED_EXCLUDED)
        .collect();
    assert_eq!(rows.len(), 1, "{:?}", registry.gaps());
    assert_eq!(rows[0].module, None, "{:?}", rows[0]);
}

#[test]
fn unproven_seed_single_staged_module_resolves_its_id_at_publication() {
    // First-discovered single module: no committed ID at staging,
    // mapping in the same publication. The aggregate must resolve
    // the ID at publication (like RecordKeyedGap), never file None.
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key_a = a.key.clone();
    registry.note_mapping(CallerId(0), 50, a.clone(), 100);
    registry.note_unproven_seed_excluded(CallerId(0), vec![key_a.clone()]);
    registry.note_bound_witness(CallerId(0), vec![key_a.clone()], 200);
    registry.publish();
    registry.stage_settled_aggregates();
    registry.publish();
    let rows: Vec<_> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == UNPROVEN_SETUP_SEED_EXCLUDED)
        .collect();
    assert_eq!(rows.len(), 1, "{:?}", registry.gaps());
    let id_a = registry.module_id_for(&key_a).unwrap();
    assert_eq!(rows[0].module, Some(id_a), "{:?}", rows[0]);
    assert!(
        rows[0].reason.contains("(1 exclusion)"),
        "single exclusion: {}",
        rows[0].reason
    );
}

#[test]
fn unproven_seed_aggregate_without_a_committed_mapping_names_no_module() {
    // Mirror of the single-staged test without any mapping: the
    // admitted module's mapping never commits (discovery/attach
    // lag), so the settled aggregate row is module-less. It must
    // name the candidate count (never "this module's count") and
    // keep the exact key suffix.
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key_a = a.key.clone();
    registry.note_unproven_seed_excluded(CallerId(0), vec![key_a.clone()]);
    registry.note_bound_witness(CallerId(0), vec![key_a.clone()], 200);
    registry.publish();
    registry.stage_settled_aggregates();
    registry.publish();
    let rows: Vec<_> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == UNPROVEN_SETUP_SEED_EXCLUDED)
        .collect();
    assert_eq!(rows.len(), 1, "{:?}", registry.gaps());
    assert_eq!(rows[0].module, None, "{:?}", rows[0]);
    assert!(
        rows[0]
            .reason
            .contains("(1 exclusion, 1 candidate recorder)"),
        "names the candidate: {}",
        rows[0].reason
    );
    assert!(
        !rows[0].reason.contains("this module's count"),
        "module-less aggregate never claims a module: {}",
        rows[0].reason
    );
    assert!(
        rows[0].reason.contains("[module key:"),
        "keeps the exact key suffix: {}",
        rows[0].reason
    );
}

#[test]
fn unproven_seed_two_exclusions_without_a_committed_mapping_count_and_name_no_module() {
    // Two-exclusion variant: the count stays exact on the
    // module-less aggregate row with the candidate wording.
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key_a = a.key.clone();
    registry.note_unproven_seed_excluded(CallerId(0), vec![key_a.clone()]);
    registry.note_unproven_seed_excluded(CallerId(1), vec![key_a.clone()]);
    registry.note_bound_witness(CallerId(0), vec![key_a.clone()], 200);
    registry.publish();
    registry.stage_settled_aggregates();
    registry.publish();
    let rows: Vec<_> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == UNPROVEN_SETUP_SEED_EXCLUDED)
        .collect();
    assert_eq!(rows.len(), 1, "{:?}", registry.gaps());
    assert_eq!(rows[0].module, None, "{:?}", rows[0]);
    assert!(
        rows[0]
            .reason
            .contains("(2 exclusions, 1 candidate recorder)"),
        "exact count with the candidate: {}",
        rows[0].reason
    );
    assert!(
        !rows[0].reason.contains("this module's count"),
        "module-less aggregate never claims a module: {}",
        rows[0].reason
    );
}

#[test]
fn unproven_seed_pending_count_between_exclusion_and_witness_shares_their_edges() {
    // Production interleaving: the bind stages E, a same-batch
    // refresh stages a pending count (`counts.rs` when merged held
    // exceeds staged), then the witness stages — mapping, E,
    // pending count, W in one publication. The pending count's
    // counted/coverage writes never touch the edge set, so E and W
    // still see identical edges: the disclosure and the count's
    // own decision agree on B.
    let mut registry = registry();
    let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    let (ka, kb) = (a.key.clone(), b.key.clone());
    registry.note_mapping(CallerId(0), 50, b.clone(), 100);
    registry.note_unproven_seed_excluded(CallerId(0), vec![ka.clone(), kb.clone()]);
    registry.note_pending_count(
        7,
        CallerId(0),
        vec![ka.clone(), kb.clone()],
        9,
        120,
        130,
        120,
        0,
    );
    registry.note_bound_witness(CallerId(0), vec![ka.clone(), kb.clone()], 200);
    registry.publish();
    let decisions = registry.take_pending_count_decisions();
    assert_eq!(decisions.len(), 1, "{decisions:?}");
    assert!(
        matches!(
            decisions[0].outcome,
            PendingCountOutcome::Placed { ref module } if module == &kb
        ),
        "{decisions:?}"
    );
    registry.stage_settled_aggregates();
    registry.publish();
    let rows: Vec<_> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == UNPROVEN_SETUP_SEED_EXCLUDED)
        .collect();
    assert_eq!(rows.len(), 1, "{:?}", registry.gaps());
    let id_b = registry.module_id_for(&kb).unwrap();
    assert_eq!(rows[0].module, Some(id_b), "{:?}", rows[0]);
}

/// The loss of run-wide events decides what a quiet module's init verdict
/// reads, so a full gap list must not lose the fact with the row.
#[test]
fn a_full_gap_list_still_reads_the_event_loss() {
    use crate::discovery::caller_registry::module_init::{
        NATIVE_EVENTS_LOSS_UNKNOWN, NATIVE_EVENTS_LOST,
    };
    for subject in [NATIVE_EVENTS_LOST, NATIVE_EVENTS_LOSS_UNKNOWN] {
        let mut registry = CallerRegistry::new(RegistryLimits {
            max_gaps: 1,
            ..RegistryLimits::default_limits()
        });
        for subject in ["something else", subject] {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: subject.into(),
                reason: "test".into(),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        assert_eq!(
            registry.gaps_suppressed(),
            1,
            "{subject}: the row is refused"
        );
        assert!(registry.semantic_events_lossy(), "{subject}");
    }
}
