
#[test]
fn fold_oversized_mixed_members_defer_around_fitting_sibling() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    // 70,000 sequences + 3 targets + 2 recoveries + 4 edges +
    // 3 instances + 2 summaries = 70,014 members: no window
    // reserves it with or without the identity charge.
    let heavy = stage_cutoff_caller(&mut native, 5030, 70_000, 3, 2, 4, 3, 2);
    // The fitting sibling sorts after the oversized row: it
    // folds only when the deferral falls through to it.
    let sibling = stage_exited_caller(&mut native, 5031, 100);
    for sequence in 0..2u64 {
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            200_000 + sequence,
            sequence,
            Some(sibling),
        );
    }
    native
        .scene
        .coordinator
        .registry_mut()
        .scripted_module_edge(
            ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 9000), None),
            sibling,
        );
    assert!(
        sibling > heavy,
        "the fitting sibling sorts after the oversized row"
    );
    native.scene.coordinator.registry_mut().publish();
    native
        .scene
        .coordinator
        .note_rendered_callers(&[heavy, sibling]);
    // The staged pair keys before the first pass: the deferral
    // must keep every target bound and every recovery owned.
    let staged_targets: Vec<PairKey> = native
        .scene
        .coordinator
        .pairs.pair_targets
        .keys()
        .copied()
        .collect();
    let staged_recoveries: Vec<PairKey> = native
        .scene
        .coordinator
        .recovery.recoveries
        .keys()
        .copied()
        .collect();
    // Pass 1: the sibling folds around the deferral.
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        1,
        "the fitting sibling folds past the oversized deferral"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy).is_some(),
        "the oversized row stays carried past the deferral"
    );
    assert!(
        native.scene.coordinator.adapter.record(sibling).is_none(),
        "the sibling leaves when it folds"
    );
    // The deferral folds nothing of the oversized row.
    let bound = native.scene.coordinator.binder_bound_owners_for_test();
    assert_eq!(bound.len(), 70_000, "every deferred sequence stays bound");
    assert!(
        bound.iter().all(|owner| *owner == heavy),
        "no other row loses evidence to the deferral"
    );
    assert_eq!(
        native.scene.coordinator.registry().edges_of(heavy).count(),
        4,
        "every deferred edge stays live"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .registry()
            .instances()
            .filter(|record| record.caller == heavy)
            .count(),
        3,
        "every deferred instance stays live"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .pairs.count_ownership
            .summary_count_for_test(heavy),
        2,
        "every deferred summary waits"
    );
    assert_eq!(
        native.scene.coordinator.pairs.pair_targets.len(),
        3,
        "every deferred pair target waits"
    );
    for key in &staged_targets {
        assert!(
            matches!(
                native.scene.coordinator.pairs.pair_targets.get(key),
                Some(PairTarget::Bound {
                    caller,
                    base: 10,
                    staged: 10,
                    ..
                }) if *caller == heavy
            ),
            "the deferred target {key:?} stays bound to the oversized caller with its staged counts"
        );
    }
    assert_eq!(
        native.scene.coordinator.recovery.recovery_order.len(),
        5,
        "every deferred pair key keeps its service order"
    );
    assert_eq!(
        native.scene.coordinator.recovery.recoveries.len(),
        2,
        "every deferred recovery waits"
    );
    for key in &staged_recoveries {
        assert_eq!(
            native
                .scene
                .coordinator
                .recovery.recoveries
                .get(key)
                .map(|recovery| recovery.caller()),
            Some(heavy),
            "the deferred recovery {key:?} stays owned by the oversized caller"
        );
    }
    assert_eq!(
        native.scene.coordinator.fold_pair_drop_visits_for_test(),
        0,
        "the deferral drops no pair target early"
    );
    let totals = native.scene.coordinator.registry().departed_totals();
    assert_eq!(
        (totals.edges, totals.instances_folded),
        (1, 0),
        "the pass aggregates only the sibling's edge"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_commit_identity_inserts_for_test(),
        1,
        "only the sibling's identity lands"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_identity_insert_marks_for_test(),
        &[(1, 0)],
        "the sibling's identity lands while its edge folds"
    );
    native.scene.coordinator.registry_mut().publish();
    let registry = &native.scene.coordinator.registry;
    let found = registry.gaps().iter().enumerate().find(|(_, gap)| {
        gap.subject == FOLD_DEFERRED_OVERSIZED_SUBJECT && gap.caller == Some(heavy)
    });
    let Some((index, gap)) = found else {
        panic!(
            "the deferred caller gaps under its counted row: {:?}",
            native.gap_subjects()
        );
    };
    assert_eq!(
        gap.reason,
        "the retired caller and its evidence remain in inventory as unfolded rows; the fold retries next pass",
        "the deferral names the retained rows without a lifecycle claim"
    );
    assert_eq!(
        registry.gap_repeats()[index],
        1,
        "one deferral recorded after pass 1"
    );
    // Pass 2 without a re-note: the carried row retries on its
    // kept carry, gaps again, and still folds nothing.
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        0,
        "pass 2 folds nothing: the oversized row defers again"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy).is_some(),
        "the oversized row stays carried past two passes"
    );
    native.scene.coordinator.registry_mut().publish();
    let registry = &native.scene.coordinator.registry;
    let found = registry.gaps().iter().enumerate().find(|(_, gap)| {
        gap.subject == FOLD_DEFERRED_OVERSIZED_SUBJECT && gap.caller == Some(heavy)
    });
    let Some((index, _)) = found else {
        panic!(
            "the deferred row keeps its counted gap: {:?}",
            native.gap_subjects()
        );
    };
    assert_eq!(
        registry.gap_repeats()[index],
        2,
        "repeats count the run's deferrals"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .binder_bound_owners_for_test()
            .len(),
        70_000,
        "every deferred sequence stays bound past two passes"
    );
    assert_eq!(
        native.scene.coordinator.registry().edges_of(heavy).count(),
        4,
        "every deferred edge stays live past two passes"
    );
    assert_eq!(
        native.scene.coordinator.pairs.pair_targets.len(),
        3,
        "every deferred pair target waits past two passes"
    );
    for key in &staged_targets {
        assert!(
            matches!(
                native.scene.coordinator.pairs.pair_targets.get(key),
                Some(PairTarget::Bound {
                    caller,
                    base: 10,
                    staged: 10,
                    ..
                }) if *caller == heavy
            ),
            "the deferred target {key:?} stays bound past two passes"
        );
    }
    assert_eq!(
        native.scene.coordinator.recovery.recoveries.len(),
        2,
        "every deferred recovery waits past two passes"
    );
    for key in &staged_recoveries {
        assert_eq!(
            native
                .scene
                .coordinator
                .recovery.recoveries
                .get(key)
                .map(|recovery| recovery.caller()),
            Some(heavy),
            "the deferred recovery {key:?} stays owned past two passes"
        );
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .pairs.count_ownership
            .summary_count_for_test(heavy),
        2,
        "every deferred summary waits past two passes"
    );
    assert_eq!(
        native.scene.coordinator.fold_pair_drop_visits_for_test(),
        0,
        "no pass drops a pair target early"
    );
    let totals = native.scene.coordinator.registry().departed_totals();
    assert_eq!(
        (totals.edges, totals.instances_folded),
        (1, 0),
        "the deferral folds nothing across both passes"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_commit_identity_inserts_for_test(),
        1,
        "no pass inserts identities outside the sibling's fold"
    );
}

/// Oversized-identity twin: 65,534 sequences plus one edge name
/// 65,535 member units — a fitting 1,024-credit caller — but the
/// edge's departed identity charges one more unit, so the caller
/// totals 65,536 charged units and no window reserves it. The
/// oversized gate reads the charged cost: the row defers under
/// its counted gap with every row kept while a fitting sibling
/// sorted after it folds the same pass.
#[test]
fn fold_oversized_identity_charge_defers_past_fitting_sibling() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    // 65,534 sequences + 1 edge = 65,535 members + 1 identity =
    // 65,536 charged units: oversized only through the charge.
    let heavy = stage_cutoff_caller(&mut native, 5030, 65_534, 0, 0, 1, 0, 0);
    // The fitting sibling sorts after the oversized row: it
    // folds only when the deferral falls through to it.
    let sibling = stage_exited_caller(&mut native, 5031, 100);
    for sequence in 0..2u64 {
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            200_000 + sequence,
            sequence,
            Some(sibling),
        );
    }
    native
        .scene
        .coordinator
        .registry_mut()
        .scripted_module_edge(
            ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 9000), None),
            sibling,
        );
    assert!(
        sibling > heavy,
        "the fitting sibling sorts after the oversized row"
    );
    native.scene.coordinator.registry_mut().publish();
    native
        .scene
        .coordinator
        .note_rendered_callers(&[heavy, sibling]);
    // Pass 1: the sibling folds around the identity-tipped
    // deferral.
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        1,
        "the fitting sibling folds past the identity-tipped deferral"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy).is_some(),
        "the oversized row stays carried past the deferral"
    );
    assert!(
        native.scene.coordinator.adapter.record(sibling).is_none(),
        "the sibling leaves when it folds"
    );
    // The deferral folds nothing of the oversized row.
    let bound = native.scene.coordinator.binder_bound_owners_for_test();
    assert_eq!(bound.len(), 65_534, "every deferred sequence stays bound");
    assert!(
        bound.iter().all(|owner| *owner == heavy),
        "no other row loses evidence to the deferral"
    );
    assert_eq!(
        native.scene.coordinator.registry().edges_of(heavy).count(),
        1,
        "the deferred edge stays live"
    );
    let totals = native.scene.coordinator.registry().departed_totals();
    assert_eq!(
        (totals.edges, totals.instances_folded),
        (1, 0),
        "the pass aggregates only the sibling's edge"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_commit_identity_inserts_for_test(),
        1,
        "only the sibling's identity lands"
    );
    native.scene.coordinator.registry_mut().publish();
    let registry = &native.scene.coordinator.registry;
    let found = registry.gaps().iter().enumerate().find(|(_, gap)| {
        gap.subject == FOLD_DEFERRED_OVERSIZED_SUBJECT && gap.caller == Some(heavy)
    });
    let Some((index, gap)) = found else {
        panic!(
            "the deferred caller gaps under its counted row: {:?}",
            native.gap_subjects()
        );
    };
    assert_eq!(
        gap.reason, FOLD_DEFERRED_OVERSIZED_REASON,
        "the deferral names the retained rows"
    );
    assert_eq!(
        registry.gap_repeats()[index],
        1,
        "one deferral recorded after pass 1"
    );
    // Pass 2 without a re-note: the carried row retries on its
    // kept carry, gaps again, and still folds nothing.
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        0,
        "pass 2 folds nothing: the oversized row defers again"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy).is_some(),
        "the oversized row stays carried past two passes"
    );
    native.scene.coordinator.registry_mut().publish();
    let registry = &native.scene.coordinator.registry;
    let found = registry.gaps().iter().enumerate().find(|(_, gap)| {
        gap.subject == FOLD_DEFERRED_OVERSIZED_SUBJECT && gap.caller == Some(heavy)
    });
    let Some((index, _)) = found else {
        panic!(
            "the deferred row keeps its counted gap: {:?}",
            native.gap_subjects()
        );
    };
    assert_eq!(
        registry.gap_repeats()[index],
        2,
        "repeats count the run's deferrals"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .binder_bound_owners_for_test()
            .len(),
        65_534,
        "every deferred sequence stays bound past two passes"
    );
    assert_eq!(
        native.scene.coordinator.registry().edges_of(heavy).count(),
        1,
        "the deferred edge stays live past two passes"
    );
    let totals = native.scene.coordinator.registry().departed_totals();
    assert_eq!(
        (totals.edges, totals.instances_folded),
        (1, 0),
        "the deferral folds nothing across both passes"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_commit_identity_inserts_for_test(),
        1,
        "no pass inserts an identity outside the sibling's fold"
    );
}

/// Module-attribution twin: an ordinary fold names the caller once
/// per touched module inside the charged member traversal — each
/// identity lands while its module's first member folds, not in a
/// separate pass after the traversal.
#[test]
fn fold_ordinary_commit_names_modules_inside_member_traversal() {
    let (mut native, _live) = NativeScene::new();
    // 2 sequences + 1 target + 1 recovery + 3 edges + 2 instances +
    // 1 summary = 10 units = 1 credit; the 3 edges name distinct
    // modules and both instances share the first edge's module.
    let heavy = stage_cutoff_caller(&mut native, 5043, 2, 1, 1, 3, 2, 1);
    native.scene.coordinator.registry_mut().publish();
    native.scene.coordinator.note_rendered_callers(&[heavy]);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        1,
        "the one-credit caller folds"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_commit_identity_inserts_for_test(),
        3,
        "one identity per touched module"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_identity_insert_marks_for_test(),
        &[(1, 0), (2, 0), (3, 0)],
        "each identity lands while its module's first edge folds"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy).is_none(),
        "the heavy row folds"
    );
    let totals = native.scene.coordinator.registry().departed_totals();
    assert_eq!(
        (totals.edges, totals.instances_folded),
        (3, 2),
        "the fold aggregates every edge and instance"
    );
}

/// Identity-planning stride twin: 65 background callers each name
/// one edge module while a single two-module candidate triggers
/// planning — 67 touched callers with the fixture's live row,
/// past one stop stride. The
/// per-caller identity counts derive inside the stop-paced edge
/// and instance scans: no count map rebuilds outside the shared
/// stride, and the pass folds the candidate with an exact
/// receipt while every background edge stays live.
#[test]
fn fold_identity_planning_derives_counts_inside_the_shared_stride() {
    const BACKGROUND: u32 = 65;
    let (mut native, _live) = NativeScene::new();
    let mut background = Vec::new();
    for caller in 0..BACKGROUND {
        let id = stage_exited_caller(&mut native, 5100 + caller, 100);
        native
            .scene
            .coordinator
            .registry_mut()
            .scripted_module_edge(
                ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 8000 + u64::from(caller)), None),
                id,
            );
        background.push(id);
    }
    // 1 sequence + 2 edges on distinct modules = 3 members + 2
    // identities = 5 units = 1 credit.
    let candidate = stage_cutoff_caller(&mut native, 6000, 1, 0, 0, 2, 0, 0);
    native.scene.coordinator.registry_mut().publish();
    native.scene.coordinator.note_rendered_callers(&[candidate]);
    let before = native
        .scene
        .coordinator
        .fold_identity_unpaced_writes_for_test();
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        1,
        "the one-credit candidate folds past 65 background callers"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_identity_unpaced_writes_for_test()
            - before,
        0,
        "67 touched callers rebuild no count map outside the shared stride"
    );
    assert!(
        native.scene.coordinator.adapter.record(candidate).is_none(),
        "the candidate leaves when it folds"
    );
    for id in &background {
        assert!(
            native.scene.coordinator.adapter.record(*id).is_some(),
            "no background row folds behind the candidate"
        );
        assert_eq!(
            native.scene.coordinator.registry().edges_of(*id).count(),
            1,
            "every background edge stays live"
        );
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_commit_identity_inserts_for_test(),
        2,
        "the candidate names one identity per touched module"
    );
    let totals = native.scene.coordinator.registry().departed_totals();
    assert_eq!(
        (totals.edges, totals.instances_folded),
        (2, 0),
        "the pass aggregates only the candidate's edges"
    );
    assert_eq!(
        native.scene.coordinator.retired_callers(),
        1,
        "exactly one row publishes"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        0,
        "pass 2 folds nothing: only the candidate was noted"
    );
}

/// Admission table: every fold entry point through the real
/// retire. A fitting caller folds atomically; a caller past the
/// remaining credits waits carried without a gap and folds next
/// pass; a caller costlier than a whole window (65,536 member
/// units and up — no window can reserve it) stays live and
/// unfolded with its data kept under a counted named gap. The
/// boundary rows pin both sides of the 65,536-unit edge, and the
/// tiny row pins the module-identity charge inside the member
/// traversal.
#[test]
fn fold_admission_table_folds_waits_and_defers_oversized() {
    struct AdmissionRow {
        name: &'static str,
        members: (u64, u64, u64, u64, u64, u32),
        fillers: u32,
        folds_pass1: bool,
        gaps_pass2: u64,
        marks: &'static [(u64, u64)],
    }
    const ROWS: &[AdmissionRow] = &[
        // 2 + 1 + 1 + 3 + 2 + 1 = 10 units = 1 credit; the 3
        // edges name distinct modules and both instances share
        // the first edge's module.
        AdmissionRow {
            name: "tiny folds",
            members: (2, 1, 1, 3, 2, 1),
            fillers: 0,
            folds_pass1: true,
            gaps_pass2: 0,
            marks: &[(1, 0), (2, 0), (3, 0)],
        },
        // 65,535 units = exactly 1,024 credits: the costliest
        // fitting caller.
        AdmissionRow {
            name: "boundary fits",
            members: (65_535, 0, 0, 0, 0, 0),
            fillers: 0,
            folds_pass1: true,
            gaps_pass2: 0,
            marks: &[],
        },
        // 65,536 units = 1,025 credits: no window reserves it.
        AdmissionRow {
            name: "boundary defers",
            members: (65_536, 0, 0, 0, 0, 0),
            fillers: 0,
            folds_pass1: false,
            gaps_pass2: 2,
            marks: &[],
        },
        // Strictly above 65,536 units.
        AdmissionRow {
            name: "oversized defers",
            members: (70_000, 0, 0, 0, 0, 0),
            fillers: 0,
            folds_pass1: false,
            gaps_pass2: 2,
            marks: &[],
        },
        // 200 + 1 + 1 = 202 units = 4 credits against the 3 the
        // fillers leave: waits carried, then folds.
        AdmissionRow {
            name: "credit waits",
            members: (200, 1, 1, 0, 0, 0),
            fillers: 1021,
            folds_pass1: false,
            gaps_pass2: 0,
            marks: &[],
        },
    ];
    for row in ROWS {
        let (mut native, _live) = NativeScene::new();
        let domain = native.domain;
        let mut ids = Vec::new();
        for filler in 0..row.fillers {
            let id = stage_exited_caller(&mut native, 4000 + filler, 100);
            native.scene.coordinator.binder.stage_cookie_for_test(
                domain,
                10_000 + u64::from(filler),
                0,
                Some(id),
            );
            ids.push(id);
        }
        let (binder, targets, recoveries, edges, instances, summaries) = row.members;
        let heavy = stage_cutoff_caller(
            &mut native,
            5030,
            binder,
            targets,
            recoveries,
            edges,
            instances,
            summaries,
        );
        ids.push(heavy);
        assert_eq!(
            ids.iter().max(),
            Some(&heavy),
            "{}: the heavy caller sorts last",
            row.name
        );
        native.scene.coordinator.registry_mut().publish();
        native.scene.coordinator.note_rendered_callers(&ids);
        // Pass 1: the fillers fold and the heavy caller folds
        // exactly when it fits.
        let retired = native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired;
        assert_eq!(
            retired,
            u64::from(row.fillers) + if row.folds_pass1 { 1 } else { 0 },
            "{}: pass 1 retires the fillers plus the heavy caller iff it fits",
            row.name
        );
        assert_eq!(
            native.scene.coordinator.adapter.record(heavy).is_none(),
            row.folds_pass1,
            "{}: the heavy row leaves exactly when it folds",
            row.name
        );
        native.scene.coordinator.registry_mut().publish();
        if row.folds_pass1 {
            assert_eq!(
                native
                    .scene
                    .coordinator
                    .fold_identity_insert_marks_for_test(),
                row.marks,
                "{}: the module identities land inside the member traversal",
                row.name
            );
        } else if row.gaps_pass2 > 0 {
            // Data kept: every member waits live behind the
            // deferral and nothing folds partially.
            let bound = native.scene.coordinator.binder_bound_owners_for_test();
            assert_eq!(
                bound.len(),
                binder as usize,
                "{}: every deferred sequence stays bound",
                row.name
            );
            assert!(
                bound.iter().all(|owner| *owner == heavy),
                "{}: no other row loses evidence to the deferral",
                row.name
            );
            assert_eq!(
                native.scene.coordinator.registry().edges_of(heavy).count(),
                edges as usize,
                "{}: every deferred edge stays live",
                row.name
            );
            assert_eq!(
                native
                    .scene
                    .coordinator
                    .pairs.count_ownership
                    .summary_count_for_test(heavy),
                summaries as usize,
                "{}: every deferred summary waits",
                row.name
            );
            let totals = native.scene.coordinator.registry().departed_totals();
            assert_eq!(
                (totals.edges, totals.instances_folded),
                (0, 0),
                "{}: the deferral folds nothing",
                row.name
            );
        }
        // Pass 2 without a re-note: a carried row retries on its
        // kept carry. Deferred rows gap again (repeats count the
        // run's deferrals); the credit waiter folds; folded rows
        // stay folded.
        let retired = native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired;
        let expect_pass2 = if !row.folds_pass1 && row.gaps_pass2 == 0 {
            1
        } else {
            0
        };
        assert_eq!(
            retired, expect_pass2,
            "{}: pass 2 folds only the credit waiter",
            row.name
        );
        native.scene.coordinator.registry_mut().publish();
        let registry = &native.scene.coordinator.registry;
        let found = registry.gaps().iter().enumerate().find(|(_, gap)| {
            gap.subject == FOLD_DEFERRED_OVERSIZED_SUBJECT && gap.caller == Some(heavy)
        });
        if row.gaps_pass2 > 0 {
            let Some((index, gap)) = found else {
                panic!(
                    "{}: the deferred caller gaps under its counted row: {:?}",
                    row.name,
                    native.gap_subjects()
                );
            };
            assert_eq!(
                gap.reason, FOLD_DEFERRED_OVERSIZED_REASON,
                "{}: the deferral names the kept data",
                row.name
            );
            assert_eq!(
                registry.gap_repeats()[index],
                row.gaps_pass2,
                "{}: repeats count the run's deferrals",
                row.name
            );
            assert!(
                native.scene.coordinator.adapter.record(heavy).is_some(),
                "{}: the deferred row stays live past two passes",
                row.name
            );
            assert_eq!(
                native
                    .scene
                    .coordinator
                    .binder_bound_owners_for_test()
                    .len(),
                binder as usize,
                "{}: every deferred sequence stays bound past two passes",
                row.name
            );
        } else {
            assert!(
                found.is_none(),
                "{}: fitting and waiting callers gap nothing",
                row.name
            );
            if !row.folds_pass1 {
                assert!(
                    native.scene.coordinator.adapter.record(heavy).is_none(),
                    "{}: the credit waiter folds on pass 2",
                    row.name
                );
            }
        }
        assert_eq!(
            native
                .scene
                .coordinator
                .fold_identity_insert_marks_for_test(),
            row.marks,
            "{}: no pass inserts identities outside the traversal",
            row.name
        );
    }
}
