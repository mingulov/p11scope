
/// v0.7.2 B2(a): a complete collection with fewer units left than
/// the prune costs stays Complete end to end. The plain scene keeps
/// collection and commit cheap, so the pass drains to 200 units —
/// below the 251-unit prune cost of 8000 unfinished cursors, above
/// the ~85 units the reconcile and commit behind the prune need.
/// The refused prune waits for the next pass (its cursors stay and
/// still name their continuation), no fence or transaction row is
/// filed, and the R1 counter stays down. RED before the fix: the
/// refused charge latched WorkLimit and the pass translated.
#[test]
fn complete_collection_below_the_prune_cost_stays_complete() {
    let (_dir, _child, mut coordinator) = cgroup_plain_scene();
    let _ = one_cgroup_pass(&mut coordinator, false);
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    for inode in 1000..9000u64 {
        assert!(budget.record_decode_cursor(
            departed_test_key(DEPARTED_TEST_PID, 9, inode),
            departed_test_cursor(false)
        ));
    }
    coordinator.cgroup_pass.cgroup_file_facts = budget.take_retained_file_facts();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
    let work = collection.work();
    let left = work.remaining_work_for_test();
    assert!(left > 200, "setup: the walk leaves room to drain, {left}");
    assert!(work.charge(left - 200), "setup: drain to 200 units");
    coordinator
        .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
        .unwrap();
    // Guard: the refused prune changed nothing, so the post-apply
    // extent is the post-collect one; its cost still exceeds the
    // 200 units left, so the refusal is genuine.
    let cost = coordinator
        .cgroup_pass.cgroup_file_facts
        .decode_prune_extent()
        .div_ceil(64)
        + 1;
    assert!(200 < cost, "setup: prune cost {cost} exceeds 200 units");
    coordinator.commit_batch(false).unwrap();
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert!(
        coordinator.live_walk_incomplete_gap().is_none(),
        "no translated R1 row"
    );
    assert!(
        coordinator.live_scan_progress_gap().is_some(),
        "the kept cursors still name their continuation"
    );
    assert_eq!(
        carried_cursor_table(&coordinator, &[DEPARTED_TEST_PID]).len(),
        8000,
        "the refused prune keeps every cursor for the next pass"
    );
    let presentation =
        crate::inventory_present::Presentation::capture(&coordinator, "cgroup", 0, 1, 1);
    assert!(
        presentation
            .gaps
            .iter()
            .all(|gap| gap.subject != "cgroup scope transaction incomplete"
                && gap.subject != ACTIVATION_REFUSED_SUBJECT),
        "no transaction or fence row: {:?}",
        presentation.gaps
    );
}

/// v0.7.2 B2(b): a refused prune charge on an incomplete pass never
/// rewrites the pass's own stop. The pass stays incomplete for its
/// real (non-work) reason with its permanent transaction row —
/// never the resettable R1 counter — and the row survives the next
/// complete walk, which prunes the departed cursors and names their
/// unfinished scan. RED before the fix: the charge latched
/// WorkLimit, the pass translated, and the complete walk reset the
/// counter away.
#[test]
fn incomplete_collections_own_stop_survives_a_refused_prune_charge() {
    let (_dir, _child, mut coordinator) = cgroup_plain_scene();
    let _ = one_cgroup_pass(&mut coordinator, false);
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    for inode in 1000..9000u64 {
        assert!(budget.record_decode_cursor(
            departed_test_key(DEPARTED_TEST_PID, 9, inode),
            departed_test_cursor(false)
        ));
    }
    coordinator.cgroup_pass.cgroup_file_facts = budget.take_retained_file_facts();
    let mut collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    collection.preparation_incomplete();
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Incomplete(
            crate::inspect_system::inventory_cgroup::ScopedCollectionGap::ScanIncomplete
        )
    );
    let work = collection.work();
    let left = work.remaining_work_for_test();
    assert!(left > 200, "setup: the walk leaves room to drain, {left}");
    assert!(work.charge(left - 200), "setup: drain to 200 units");
    coordinator
        .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
        .unwrap();
    // Guard: the extent charge comes first (the probe runs inside
    // the charged pass), so it faces all 200 units against a
    // 251-unit cost — a genuine refusal (199 bounds it either way).
    let cost = coordinator
        .cgroup_pass.cgroup_file_facts
        .decode_prune_extent()
        .div_ceil(64)
        + 1;
    assert!(199 < cost, "setup: prune cost {cost} exceeds 199 units");
    coordinator.commit_batch(false).unwrap();
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(
        completion.outcome,
        ScopedCollectionOutcome::Incomplete(
            crate::inspect_system::inventory_cgroup::ScopedCollectionGap::ScanIncomplete
        ),
        "the pass keeps its own non-work stop"
    );
    assert!(
        coordinator.live_walk_incomplete_gap().is_none(),
        "never translated: no R1 row"
    );
    assert_eq!(
        carried_cursor_table(&coordinator, &[DEPARTED_TEST_PID]).len(),
        8000,
        "the refused prune keeps every cursor for the next pass"
    );
    let presentation =
        crate::inventory_present::Presentation::capture(&coordinator, "cgroup", 0, 1, 1);
    assert!(
        presentation
            .gaps
            .iter()
            .any(|gap| gap.subject == "cgroup scope transaction incomplete"),
        "the permanent transaction row is filed: {:?}",
        presentation.gaps
    );
    // The next complete walk prunes at full budget and names the
    // unfinished scan, while the transaction row survives it.
    let completion = one_cgroup_pass(&mut coordinator, false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert!(
        coordinator.live_scan_progress_gap().is_none(),
        "the prune converged every cursor"
    );
    let presentation =
        crate::inventory_present::Presentation::capture(&coordinator, "cgroup", 0, 1, 1);
    assert!(
        presentation
            .gaps
            .iter()
            .any(|gap| gap.subject == "cgroup scope transaction incomplete"),
        "the loss row survives the complete walk: {:?}",
        presentation.gaps
    );
    let exited = presentation
        .gaps
        .iter()
        .find(|gap| gap.subject == MEMBER_EXITED_MID_SCAN_SUBJECT)
        .expect("the prune names the unfinished scan it dropped");
    assert_eq!(exited.pid, Some(DEPARTED_TEST_PID));
    assert_eq!(
        exited.reason,
        member_exited_mid_scan_reason(DEPARTED_TEST_PID, 0, 8000)
    );
}

/// A cgroup collection over the provider scene whose carried bundle
/// holds exactly `cursors` (`(pid, start_time, inode, complete)`),
/// ready for a direct prune call (apply's bundle handoff mimicked).
fn direct_prune_fixture(
    cursors: &[(u32, u64, u64, bool)],
    incomplete: bool,
) -> (
    tempfile::TempDir,
    crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild,
    InventoryCoordinator<OsProcessSource>,
    CgroupCollection,
    crate::inspect_system::inventory_cgroup::SharedCollectionWork,
) {
    let (dir, child, mut coordinator) = cgroup_provider_scene();
    let _ = one_cgroup_pass(&mut coordinator, false);
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    for &(pid, start_time, inode, complete) in cursors {
        assert!(budget.record_decode_cursor(
            departed_test_key(pid, start_time, inode),
            departed_test_cursor(complete)
        ));
    }
    coordinator.cgroup_pass.cgroup_file_facts = budget.take_retained_file_facts();
    let mut collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    if incomplete {
        collection.preparation_incomplete();
    }
    let work = collection.work();
    coordinator.cgroup_pass.cgroup_file_facts = collection.take_retained_file_facts();
    (dir, child, coordinator, collection, work)
}

/// The pruned-scan rows the prune staged, as `(pid, reason)`, read
/// from the presentation once the staged rows commit.
fn exit_rows(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
) -> Vec<(Option<u32>, String)> {
    coordinator.commit_batch(false).unwrap();
    crate::inventory_present::Presentation::capture(coordinator, "cgroup", 0, 1, 1)
        .gaps
        .iter()
        .filter(|gap| gap.subject == MEMBER_EXITED_MID_SCAN_SUBJECT)
        .map(|gap| (gap.pid, gap.reason.clone()))
        .collect()
}

/// v0.7.2 r3 INV-2, Complete arm: a successful prune consumes
/// exactly its one up-front charge (one unit per 64 entries visited
/// plus one) and nothing else, while its single cursor pass names
/// two departed generations with exact counts each. Two departed
/// generations with interleaved inodes, one live member's
/// generation untouched. RED for the mutants that charge nothing,
/// skip a generation's row, or miscount across generations.
#[test]
fn successful_complete_prune_consumes_exactly_its_charge_and_counts_each_generation() {
    const OTHER: u32 = DEPARTED_TEST_PID + 1;
    let (_dir, _child, mut coordinator, collection, work) = direct_prune_fixture(
        &[
            (DEPARTED_TEST_PID, 9, 11, false),
            (DEPARTED_TEST_PID, 9, 13, true),
            (DEPARTED_TEST_PID, 9, 15, true),
            (OTHER, 4, 12, false),
            (OTHER, 4, 14, false),
            (OTHER, 4, 16, true),
        ],
        false,
    );
    assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
    let extent = coordinator.cgroup_pass.cgroup_file_facts.decode_prune_extent();
    assert!(
        extent >= 6,
        "setup: six cursors plus their history, {extent}"
    );
    let before = work.remaining_work_for_test();
    coordinator.drop_departed_decode_generations(&collection, &work);
    assert_eq!(
        before - work.remaining_work_for_test(),
        extent.div_ceil(64) + 1,
        "the prune spends exactly its up-front charge"
    );
    assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
    assert_eq!(
        carried_cursor_table(&coordinator, &[DEPARTED_TEST_PID, OTHER]),
        vec![
            (DEPARTED_TEST_PID, 9, 13, true),
            (DEPARTED_TEST_PID, 9, 15, true),
            (OTHER, 4, 16, true),
        ],
        "every unfinished cursor of both departed generations drops"
    );
    assert_eq!(
        exit_rows(&mut coordinator),
        vec![
            (
                Some(DEPARTED_TEST_PID),
                member_exited_mid_scan_reason(DEPARTED_TEST_PID, 2, 3)
            ),
            (Some(OTHER), member_exited_mid_scan_reason(OTHER, 1, 3)),
        ],
        "one row per departed generation, each with its own exact counts"
    );
}

/// v0.7.2 r3 INV-2, Incomplete arm: a successful prune consumes
/// exactly its up-front charge plus the one generation proof it
/// runs inside its cursor pass (that proof's own metered units,
/// measured on the same pid), and probes each unseen generation
/// once however many unfinished cursors it holds. An unseen
/// generation with only completed work is never probed and keeps
/// its cursor and history: an incomplete walk forgets only what it
/// dropped. RED for the mutants that probe per cursor, probe
/// history-only generations, or forget unprobed history.
#[test]
fn successful_incomplete_prune_consumes_its_charge_plus_one_proof() {
    const OTHER: u32 = DEPARTED_TEST_PID + 1;
    let (_dir, _child, mut coordinator, collection, work) = direct_prune_fixture(
        &[
            (DEPARTED_TEST_PID, 9, 11, false),
            (DEPARTED_TEST_PID, 9, 12, false),
            (DEPARTED_TEST_PID, 9, 13, false),
            (OTHER, 4, 20, true),
        ],
        true,
    );
    assert_ne!(collection.outcome(), ScopedCollectionOutcome::Complete);
    let mut proof_units = 0usize;
    let life = crate::process::life_by_start_metered(DEPARTED_TEST_PID, 9, &mut || {
        proof_units += 1;
        true
    });
    assert!(
        matches!(life, Some(crate::process::Life::Ended(_))),
        "setup: the fixture pid is provably gone"
    );
    let extent = coordinator.cgroup_pass.cgroup_file_facts.decode_prune_extent();
    let before = work.remaining_work_for_test();
    coordinator.drop_departed_decode_generations(&collection, &work);
    assert_eq!(
        before - work.remaining_work_for_test(),
        extent.div_ceil(64) + 1 + proof_units,
        "the prune spends its up-front charge and exactly one proof"
    );
    assert_eq!(
        carried_cursor_table(&coordinator, &[DEPARTED_TEST_PID, OTHER]),
        vec![(OTHER, 4, 20, true)],
        "only the probed generation's unfinished cursors drop"
    );
    let mut history = coordinator
        .cgroup_pass.cgroup_file_facts
        .resume_history_pairs_for_test();
    history.retain(|(pid, _)| [DEPARTED_TEST_PID, OTHER].contains(pid));
    history.dedup();
    assert_eq!(
        history,
        vec![(OTHER, 4)],
        "only the dropped generation's history goes"
    );
    assert_eq!(
        exit_rows(&mut coordinator),
        vec![(
            Some(DEPARTED_TEST_PID),
            member_exited_mid_scan_reason(DEPARTED_TEST_PID, 0, 3)
        )]
    );
}

/// v0.7.2 r3: an incomplete pass whose prune charge is paid but whose
/// first proof unit is refused drops nothing, forgets no history,
/// names nothing and keeps the pass's own stop: a refused proof
/// never reads as a departure. RED for the mutant that treats a
/// refused proof as gone.
#[test]
fn refused_proof_after_a_paid_incomplete_prune_drops_nothing() {
    let (_dir, _child, mut coordinator, collection, work) =
        direct_prune_fixture(&[(DEPARTED_TEST_PID, 9, 11, false)], true);
    let history = coordinator
        .cgroup_pass.cgroup_file_facts
        .resume_history_pairs_for_test();
    let extent = coordinator.cgroup_pass.cgroup_file_facts.decode_prune_extent();
    let cost = extent.div_ceil(64) + 1;
    let left = work.remaining_work_for_test();
    assert!(
        work.charge(left - cost),
        "setup: leave exactly the prune charge"
    );
    coordinator.drop_departed_decode_generations(&collection, &work);
    assert_eq!(
        work.remaining_work_for_test(),
        0,
        "the prune charge was paid"
    );
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Incomplete(
            crate::inspect_system::inventory_cgroup::ScopedCollectionGap::ScanIncomplete
        ),
        "the refused proof latches no stop"
    );
    assert_eq!(
        carried_cursor_table(&coordinator, &[DEPARTED_TEST_PID]),
        vec![(DEPARTED_TEST_PID, 9, 11, false)]
    );
    assert_eq!(
        coordinator
            .cgroup_pass.cgroup_file_facts
            .resume_history_pairs_for_test(),
        history,
        "no history pair is forgotten"
    );
    assert!(exit_rows(&mut coordinator).is_empty());
}

/// v0.7.2 r3: an incomplete pass with no unfinished cursor has
/// nothing to probe or drop, so its prune charges nothing (an
/// `O(1)` check, not a walk), even with completed cursors and
/// history carried.
#[test]
fn incomplete_prune_without_unfinished_cursors_charges_nothing() {
    let (_dir, _child, mut coordinator, collection, work) =
        direct_prune_fixture(&[(DEPARTED_TEST_PID, 9, 11, true)], true);
    assert!(coordinator.cgroup_pass.cgroup_file_facts.decode_prune_extent() > 0);
    let before = work.remaining_work_for_test();
    coordinator.drop_departed_decode_generations(&collection, &work);
    assert_eq!(work.remaining_work_for_test(), before);
    assert_eq!(
        carried_cursor_table(&coordinator, &[DEPARTED_TEST_PID]),
        vec![(DEPARTED_TEST_PID, 9, 11, true)]
    );
}

/// v0.7.2 r4: the pruned-scan reason, pinned as literal text (every
/// other twin builds its expectation through the same function, so
/// only this pin catches a wording drift back to "objects decoded").
#[test]
fn member_exited_mid_scan_reason_says_it_counts_held_cursors() {
    assert_eq!(
        member_exited_mid_scan_reason(4_250_000, 2, 3),
        "pid 4250000 exited with 2 of its 3 held decode cursors complete; objects whose \
             cursors were not held are not counted; a provider only its undecoded objects \
             reach may be missing"
    );
    assert_eq!(
        MEMBER_EXITED_MID_SCAN_SUBJECT,
        "member exited before its scan finished"
    );
}

/// v0.7.2 N6: a cancelled walk drops nothing — no cursor moves and
/// no exit row is minted. RED for the mutant that prunes the
/// cancelled arm like a complete walk.
#[test]
fn cancelled_walk_prunes_no_cursors() {
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    let _ = one_cgroup_pass(&mut coordinator, false);
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    assert!(budget.record_decode_cursor(
        departed_test_key(DEPARTED_TEST_PID, 9, 11),
        departed_test_cursor(false)
    ));
    coordinator.cgroup_pass.cgroup_file_facts = budget.take_retained_file_facts();
    let control = CollectionControl::new(None);
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            control.clone(),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    control.cancel();
    assert!(
        matches!(collection.outcome(), ScopedCollectionOutcome::Cancelled(_)),
        "setup: cancelled"
    );
    coordinator
        .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert!(
        matches!(completion.outcome, ScopedCollectionOutcome::Cancelled(_)),
        "the pass stays cancelled, got {:?}",
        completion.outcome
    );
    assert_eq!(
        carried_cursor_table(&coordinator, &[DEPARTED_TEST_PID]),
        vec![(DEPARTED_TEST_PID, 9, 11, false)],
        "a cancelled walk drops nothing"
    );
    let presentation =
        crate::inventory_present::Presentation::capture(&coordinator, "cgroup", 0, 1, 1);
    assert!(
        presentation
            .gaps
            .iter()
            .all(|gap| gap.subject != MEMBER_EXITED_MID_SCAN_SUBJECT),
        "no exit row without a drop: {:?}",
        presentation.gaps
    );
}

/// v0.7.2 I2: the walk-generation rule, as a typed table. A
/// generation the walk saw at the same start time is live; at a
/// different start time, or a pid the walk never saw, it departed;
/// a pid whose start time the walk could not read proves nothing.
#[test]
fn walk_generation_departure_table() {
    let seen = BTreeMap::from([(10u32, Some(100u64)), (11, None)]);
    let table: Vec<(u32, u64, bool)> = [(10, 100), (10, 101), (11, 7), (12, 100)]
        .into_iter()
        .map(|(pid, start)| {
            (
                pid,
                start,
                walk_generation_departed(seen.get(&pid).copied(), start),
            )
        })
        .collect();
    assert_eq!(
        table,
        vec![
            (10, 100, false),
            (10, 101, true),
            (11, 7, false),
            (12, 100, true)
        ]
    );
}

/// v0.7.2 I3 wiring: an accepted pass with a complete walk forgets
/// the resume-history pairs of generations it no longer sees (the
/// saturated bundle's fake members), so dead pairs never hold the
/// bounded record full. RED before the fix: the pairs stayed.
#[test]
fn complete_walk_forgets_departed_resume_history_pairs() {
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    coordinator.cgroup_pass.cgroup_file_facts =
        crate::discovery::scan::RetainedFileFacts::saturated_resume_history_for_test();
    let before = coordinator.cgroup_pass.cgroup_file_facts.decode_prune_extent();
    assert!(
        before > crate::discovery::scan_pass::MAX_DECODE_CURSORS,
        "setup: {before}"
    );
    let completion = one_cgroup_pass(&mut coordinator, false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let fake: Vec<_> = coordinator
        .cgroup_pass.cgroup_file_facts
        .decode_cursors_for_test()
        .into_iter()
        // The fixture's fake generations all start at 9; a real
        // member (the scene's child, any pid) never does.
        .filter(|(key, _)| key.pid >= crate::discovery::engine::FAKE_PID_FLOOR && key.start_time == 9)
        .collect();
    assert!(
        fake.is_empty(),
        "no dead unfinished cursor stays: {}",
        fake.len()
    );
    assert!(
        coordinator
            .cgroup_pass.cgroup_file_facts
            .resume_history_pairs_for_test()
            .iter()
            .all(|(pid, start_time)| *pid < crate::discovery::engine::FAKE_PID_FLOOR || *start_time != 9),
        "no dead generation's history pair stays"
    );
}

/// v0.7.2 R1: a walk that stops on the shared work limit while
/// decode cursors resume records no per-pass transaction row, so
/// the run counts it in one live row until a complete walk
/// follows; the complete walk clears it. RED before the fix: the
/// cut-short walk left no row at all. A pass that walked everything
/// and then ran out of work has no such row.
#[test]
fn walk_cut_short_while_resuming_is_counted_until_a_complete_walk() {
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    let limits = CgroupWalkLimits {
        work_units: 8000,
        ..CgroupWalkLimits::default()
    };
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            limits,
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    coordinator
        .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert!(
        completion.progress.is_some(),
        "setup: the pass stopped with resumable progress"
    );
    assert_eq!(
        completion.outcome,
        ScopedCollectionOutcome::Incomplete(
            crate::inspect_system::inventory_cgroup::ScopedCollectionGap::Membership(
                scopekit_cgroup::walk::CgroupIncomplete::WorkLimit
            )
        ),
        "setup: the translated walk-limit shape"
    );
    assert!(
        coordinator.live_walk_incomplete_gap().is_none(),
        "the walk was whole, only the scan after it was cut"
    );
    let collection = coordinator
        .cgroup_collector(
            completion.state,
            CgroupWalkLimits {
                work_units: 2,
                ..CgroupWalkLimits::default()
            },
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(!collection.whole_scope(), "setup: the walk was cut");
    coordinator
        .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert!(completion.progress.is_some(), "setup: still to resume");
    let row = coordinator
        .live_walk_incomplete_gap()
        .map(|gap| (gap.subject, gap.reason, gap.caller, gap.pid));
    assert_eq!(
        row,
        Some((
            CGROUP_WALK_INCOMPLETE_SUBJECT.to_string(),
            cgroup_walk_incomplete_reason(1),
            None,
            None
        )),
    );
    let presentation =
        crate::inventory_present::Presentation::capture(&coordinator, "cgroup", 0, 1, 1);
    assert_eq!(
        presentation
            .gaps
            .iter()
            .filter(|gap| gap.subject == CGROUP_WALK_INCOMPLETE_SUBJECT)
            .count(),
        1,
        "the presentation counts the cut-short walk"
    );
    let mut state = completion.state;
    let mut complete = false;
    for _ in 0..12 {
        let collection = coordinator
            .cgroup_collector(
                std::mem::take(&mut state),
                CgroupWalkLimits::default(),
                CollectionControl::new(None),
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()();
        coordinator
            .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
            .unwrap();
        coordinator.commit_batch(false).unwrap();
        let completion = coordinator.take_cgroup_completion().unwrap();
        state = completion.state;
        if completion.outcome == ScopedCollectionOutcome::Complete {
            complete = true;
            break;
        }
    }
    assert!(complete, "a default-allowance walk completes");
    assert!(
        coordinator.live_walk_incomplete_gap().is_none(),
        "a complete walk covers the earlier cut-short walk"
    );
}

/// v0.7.2 C1: a row's caller names a `callers[]` row or nothing. A
/// caller id the inventory no longer lists (a folded caller) is
/// nulled in both the gap and the note projection, with its pid
/// kept; a listed caller keeps its id.
#[test]
fn rows_never_name_a_caller_outside_callers() {
    let (_dir, child, mut coordinator) = cgroup_provider_scene();
    let completion = one_cgroup_pass(&mut coordinator, false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let listed = coordinator
        .adapter()
        .live_id(child.id())
        .expect("the member is a caller");
    let folded = CallerId(999_999);
    for (caller, subject) in [(listed, "listed row"), (folded, "folded row")] {
        coordinator.registry.record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: Some(77),
            subject: subject.into(),
            reason: "r".into(),
            budget: None,
            units: None,
        });
        coordinator.registry.record_note(
            RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(77),
                subject: format!("{subject} note"),
                reason: "r".into(),
                budget: None,
                units: None,
            },
            crate::discovery::caller_registry::NoteKind::FoldDeferredOversized,
        );
    }
    coordinator.registry.publish();
    let presentation =
        crate::inventory_present::Presentation::capture(&coordinator, "cgroup", 0, 1, 1);
    assert!(
        presentation
            .callers
            .iter()
            .any(|caller| caller.id == listed)
    );
    assert!(
        presentation
            .callers
            .iter()
            .all(|caller| caller.id != folded)
    );
    // The public document is the contract: a row's caller resolves
    // to a `callers[]` row or is null, its pid kept.
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let rows = |key: &str| -> Vec<(String, serde_json::Value, serde_json::Value)> {
        document[key]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["subject"].as_str().unwrap().contains(" row"))
            .map(|row| {
                (
                    row["subject"].as_str().unwrap().to_string(),
                    row["caller"].clone(),
                    row["pid"].clone(),
                )
            })
            .collect()
    };
    let label = serde_json::Value::from(listed.label());
    assert_eq!(
        rows("gaps"),
        vec![
            ("listed row".into(), label.clone(), 77.into()),
            ("folded row".into(), serde_json::Value::Null, 77.into())
        ]
    );
    assert_eq!(
        rows("notes"),
        vec![
            ("listed row note".into(), label, 77.into()),
            ("folded row note".into(), serde_json::Value::Null, 77.into())
        ]
    );
}

/// A counted resume-history refusal survives every custody path: it
/// names while the bundle is home, while the next worker owns the
/// bundle, after that worker's collection is discarded, and after an
/// accepted return (never counted twice). The reason names tracked
/// pairs and refused records, never promising an in-progress gap.
#[test]
fn cgroup_history_refusal_survives_worker_custody_and_discard() {
    let refused = |coordinator: &InventoryCoordinator<OsProcessSource>| {
        coordinator.live_scan_history_gap().map(|gap| gap.reason)
    };
    let expect = |reason: Option<String>, stage: &str| {
        let reason = reason.unwrap_or_else(|| panic!("{stage}: the refusal row vanished"));
        assert!(
            reason.starts_with("1 resume record(s) of unfinished work were refused"),
            "{stage}: {reason}"
        );
        assert!(
            !reason.contains("in-progress gap"),
            "{stage}: the reason never promises another row: {reason}"
        );
    };
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    coordinator.cgroup_pass.cgroup_file_facts =
        crate::discovery::scan::RetainedFileFacts::saturated_resume_history_for_test();
    expect(refused(&coordinator), "home");
    // Worker custody, then a discarded return.
    let job = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap();
    expect(refused(&coordinator), "custody");
    drop(job);
    expect(refused(&coordinator), "discarded");
    // Accepted return: the bundle comes home with its total; the
    // stashed count is not added again.
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    coordinator.cgroup_pass.cgroup_file_facts =
        crate::discovery::scan::RetainedFileFacts::saturated_resume_history_for_test();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    coordinator
        .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    let _ = coordinator.take_cgroup_completion();
    expect(refused(&coordinator), "accepted");
}

/// Publication summarizes resume progress without revisiting the
/// carried cursors: with more than 64 completed cursors carried, the
/// foreground commit and completion hand-off compute no per-cursor
/// progress summary (no fingerprint hash, no map rebuild). Committed
/// progress is accounted where each cursor is recorded, inside the
/// credited scan; publication reads O(1) totals. The fake pids are
/// outside the cgroup, so the pass leaves them untouched.
#[test]
fn cgroup_publication_summarizes_resume_progress_without_visiting_cursors() {
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    let file = std::fs::File::open("/bin/sh").unwrap();
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    for index in 0..65u32 {
        let key = crate::discovery::scan_pass::DecodeCursorKey {
            pid: crate::discovery::engine::FAKE_PID_FLOOR + index,
            start_time: 9,
            file: crate::discovery::scan::InspectedFileKey {
                device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
                inode: 11,
                stamp: scopekit_identity::Stamp::joined(7, scopekit_identity::file::change::pin_of(&file).unwrap(), None),
            },
            exec: None,
        };
        let cursor = crate::discovery::scan_pass::DecodeCursor {
            fingerprint: (0..4u64)
                .map(
                    |slot| crate::discovery::scan_pass::MappingFingerprintEntry {
                        start: slot << 12,
                        end: (slot + 1) << 12,
                        file_offset: 0,
                        permissions: *b"r--p",
                    },
                )
                .collect(),
            tables: crate::discovery::scan_pass::SweepFrontier {
                snapshot: 4,
                word: 0,
            },
            interfaces: crate::discovery::scan_pass::SweepFrontier {
                snapshot: 4,
                word: 0,
            },
            tables_reprove_below: None,
            relocations_refused: false,
            anchors: None,
            cached_tables: Vec::new(),
            cached_interfaces: Vec::new(),
            unlinked: Vec::new(),
            targets: Vec::new(),
            complete: true,
            validated: true,
            seq: u64::from(index),
        };
        assert!(budget.record_decode_cursor(key, cursor));
    }
    coordinator.cgroup_pass.cgroup_file_facts = budget.take_retained_file_facts();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    coordinator
        .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
        .unwrap();
    let before = crate::discovery::scan_pass::PROGRESS_SUMMARIES.with(std::cell::Cell::get);
    coordinator.commit_batch(false).unwrap();
    let _completion = coordinator.take_cgroup_completion().unwrap();
    let after = crate::discovery::scan_pass::PROGRESS_SUMMARIES.with(std::cell::Cell::get);
    assert_eq!(
        after - before,
        0,
        "publication must not re-summarize the {} carried cursors",
        coordinator
            .cgroup_pass.cgroup_file_facts
            .decode_cursors_for_test()
            .len()
    );
    assert!(
        coordinator
            .cgroup_pass.cgroup_file_facts
            .decode_cursors_for_test()
            .len()
            >= 65,
        "the completed cursors stay carried"
    );
}
