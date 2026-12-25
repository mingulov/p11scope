
/// Fix round 6, fold gate: a caller with a pending adjudication keeps
/// its facts until the tail adjudicates, then folds with exact totals.
#[test]
fn demotion_retirement_round6_fold_gate_pending_adjudication_blocks_fold() {
    let mut scene = Scene::shared();
    let caller = scene.caller;
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        "test adjudication exit",
        1000,
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    let before = scene.native.scene.coordinator.registry.departed_totals();
    scene
        .native
        .scene
        .coordinator
        .reference_stage_adjudication(caller, 7);
    scene
        .native
        .scene
        .coordinator
        .note_rendered_callers(&[caller]);
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .retire_rendered_callers(1001, None)
            .retired,
        0,
        "a caller with a pending adjudication keeps its facts"
    );
    scene
        .native
        .scene
        .coordinator
        .semantic_tail.pending_adjudication
        .remove(&caller);
    scene
        .native
        .scene
        .coordinator
        .note_rendered_callers(&[caller]);
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .retire_rendered_callers(1002, None)
            .retired,
        1,
        "the caller folds after the adjudication releases"
    );
    let after = scene.native.scene.coordinator.registry.departed_totals();
    assert!(
        after.edges > before.edges,
        "the folded edges land in the departed aggregate"
    );
}

/// Recovery-path staging consults the fold-loss latch exactly like
/// every other producer: the evicted key gaps through recovery with
/// no growth staged, the arm advances the watermark past the
/// disclosed read, and the next advance stages normally with no
/// second gap.
#[test]
fn recovery_staging_gaps_latched_revival_then_stages_growth() {
    let mut scene = Scene::shared();
    scene.observe(false, true, 300);
    scene.count(8);
    scene.horizons();
    scene.count(10);
    scene.horizons();
    let key = *scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .keys()
        .next()
        .expect("the ceremony leaves a recovery");
    assert_eq!(key.exec, 1, "the recovery keys the ceremony pair");
    let watermark = scene.native.scene.coordinator.recovery.recoveries[&key].watermark();
    let fence_anchor = scene.native.scene.coordinator.recovery.recoveries[&key]
        .fence()
        .expect("ceremony leaves a fence")
        .anchor_ns;
    // Evict the ceremony key's fold so only its own revival trips the
    // latch; fillers keep the tiny cap honest.
    scene
        .native
        .scene
        .coordinator
        .set_pair_prune_cap_for_test(2);
    for ticket in [90u64, 91] {
        scene
            .native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .insert(
                PairKey {
                    image: DomainCookie::scripted(scene.native.domain, ticket),
                    exec: 1,
                    object: 0,
                },
                PrunedPairBase {
                    base: 9,
                    base_since: 100,
                    pruned_since: 100,
                    pid: 7,
                    owner_start: None,
                },
            );
    }
    for (pass, exec) in [1u64, 2, 3].iter().enumerate() {
        scene.native.scene.coordinator.pairs.pair_targets.insert(
            PairKey {
                image: key.image,
                exec: *exec,
                object: key.object,
            },
            PairTarget::Dropped {
                base: watermark,
                base_since: 100,
                pid: 7,
                owner_start: None,
            },
        );
        scene
            .native
            .scene
            .coordinator
            .prune_departed_native_state(100 + EXEC_STATE_GRACE_NS + pass as u64);
    }
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        1,
        "the ceremony key's fold drops with a counted overflow"
    );
    assert!(
        scene.native.scene.coordinator.folded_pairs.pair_fold_lost.contains(&key),
        "the evicted ceremony key latches"
    );
    // Suspend the evicted key with a fresh held read, then reconcile:
    // no Pending or Bound target exists, so only the recovery site
    // can stage it.
    scene.native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Suspended {
            caller: scene.caller,
            endpoint: scene.native.scene.delta.endpoints[0].id,
            base: watermark,
            base_since: fence_anchor,
        },
    );
    let edge_before = edge_count(&scene.native, scene.caller, "a.so")
        + edge_count(&scene.native, scene.caller, "b.so");
    let gaps_before = scene
        .native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .count();
    // A Suspended target is neither Pending nor Bound, so retry and
    // re-root cannot stage this key and no bind runs: only the
    // recovery site below can.
    assert!(
        matches!(
            scene.native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Suspended { .. })
        ),
        "only a suspended target exists at staging time"
    );
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 12)]);
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    let gaps: Vec<String> = scene
        .native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(
        gaps.len(),
        gaps_before + 1,
        "exactly one new latch gap via recovery: {gaps:?}"
    );
    assert_eq!(
        gaps[gaps.len() - 1],
        "the pair revived past a counted fold for absolute count range (0, 12] (12 unattributed calls); the folded base stays in the class aggregate and no pre-revival use is recorded",
        "the recovery gap names the outer-bound window"
    );
    assert!(
        !scene.native.scene.coordinator.folded_pairs.pair_fold_lost.contains(&key),
        "the fired latch leaves the exact set"
    );
    assert_eq!(
        edge_count(&scene.native, scene.caller, "a.so")
            + edge_count(&scene.native, scene.caller, "b.so"),
        edge_before,
        "a refused revival stages no growth onto any edge"
    );
    assert_eq!(
        scene.native.scene.coordinator.recovery.recoveries[&key].watermark(), 12,
        "the arm advances the watermark past the disclosed read"
    );
    // Advance past the consumed latch: normal growth stages through
    // the same site with no further gap.
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 15)]);
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        edge_count(&scene.native, scene.caller, "a.so")
            + edge_count(&scene.native, scene.caller, "b.so"),
        edge_before + 3,
        "growth past the rebase stages exactly once"
    );
    let gaps_after: Vec<String> = scene
        .native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(
        gaps_after.len(),
        gaps.len(),
        "the advance files no second gap"
    );
}

/// 106-H1 twin helper: the `-v` ownership memory row sums its four
/// components exactly — caller headers, charged associations
/// (pending cleanup stays charged until the bounded drain releases
/// it), summaries, and live plus stale index cells — with no second
/// cleanup row and no missing index.
fn assert_count_ownership_memory_row_sums(
    ownership: &super::count_eligibility::CountOwnership,
    context: &str,
) {
    use crate::memory_counters::{HEAP_MAP_ENTRY, counter_row};
    use std::mem::size_of;
    let headers = ownership.caller_headers();
    let summaries = ownership.summary_rows();
    let (associations, index, pairs) = ownership.retained_cells();
    assert_eq!(
        pairs, summaries,
        "{context}: the pair census names the summary table"
    );
    let (cells, cursor, stale_cells, stale_cursor) = ownership.index_census();
    assert_eq!(
        cells + cursor + stale_cells + stale_cursor,
        index,
        "{context}: the split index census matches retained cells"
    );
    // Independent oracle: the cursor key counts recomputed from
    // per-option reads, never from the shared helper, so a mutant
    // counting only one option fails here.
    let ((live_after, live_modules), (stale_after, stale_modules)) =
        ownership.index_cursor_options();
    assert_eq!(
        cursor,
        usize::from(live_after) + usize::from(live_modules),
        "{context}: the live cursor keys match the independent option reads"
    );
    assert_eq!(
        stale_cursor,
        usize::from(stale_after) + usize::from(stale_modules),
        "{context}: the stale cursor keys match the independent option reads"
    );
    let layouts = super::count_eligibility::CountOwnership::state_layouts();
    let expected_len = (headers + associations + summaries + index) as u64;
    let expected_bytes = counter_row(headers, size_of::<CallerId>(), HEAP_MAP_ENTRY).bytes
        + counter_row(associations, size_of::<ModuleKey>(), HEAP_MAP_ENTRY).bytes
        + counter_row(
            summaries,
            size_of::<(CallerId, u32)>() + layouts.0,
            HEAP_MAP_ENTRY,
        )
        .bytes
        + counter_row(index, size_of::<ModuleKey>(), HEAP_MAP_ENTRY).bytes;
    let row = ownership.memory_row();
    assert_eq!(
        row.len, expected_len,
        "{context}: len sums headers, associations, summaries and index cells"
    );
    assert_eq!(row.bytes, expected_bytes, "{context}: bytes sum exactly");
}

/// 106-H1 twin (cleanup leg): a replaced waiting observation waits
/// in cleanup while staying charged in `associations`, so the row
/// counts those cells once.
#[test]
fn count_ownership_memory_row_counts_charged_cleanup_once() {
    use super::count_eligibility::CountOwnership;
    let scene = Scene::shared();
    let coordinator = &scene.native.scene.coordinator;
    let object = coordinator
        .attach_set
        .endpoints()
        .next()
        .unwrap()
        .object
        .index();
    let b = coordinator
        .registry
        .modules()
        .find(|module| module.paths.iter().any(|path| path.ends_with("b.so")))
        .unwrap()
        .key
        .clone();
    let mut ownership = CountOwnership::new(coordinator.registry.limits());
    ownership.register_pair(scene.caller, object, 0);
    ownership.invalidate_memberships(coordinator.attach_set.count_revision());
    ownership.begin_catalog_pass();
    let scan = |at| {
        Some(crate::inspect_system::CompleteMemberScan::scripted(
            scene.generation.clone(),
            at,
            at + 1,
        ))
    };
    assert!(ownership.queue_observation(scene.caller, vec![b.clone(); 3], scan(300)));
    assert!(ownership.queue_observation(scene.caller, vec![b.clone(); 2], scan(301)));
    assert!(ownership.queue_observation(scene.caller, vec![b.clone(); 4], scan(302)));
    // No advance: nothing drains and the index stays unbuilt.
    assert_eq!(ownership.caller_headers(), 1);
    assert_eq!(ownership.summary_rows(), 1);
    assert_eq!(ownership.retained_cells(), (9, 0, 1));
    assert_eq!(
        ownership.cleanup_cells(),
        2,
        "the replaced waiting observation waits in cleanup"
    );
    assert_eq!(ownership.index_census(), (0, 0, 0, 0));
    assert_count_ownership_memory_row_sums(&ownership, "charged cleanup");
}

/// 106-H1 twin (index leg): a paced build, a live index with pending
/// cleanup, and a retired stale index all sum exactly, including a
/// mid-build cursor's retained keys.
#[test]
fn count_ownership_memory_row_counts_index_and_stale_cells() {
    use super::count_eligibility::{CountOwnership, RecoveryWorkBudget};
    let mut scene = Scene::shared();
    let coordinator = &scene.native.scene.coordinator;
    let object = coordinator
        .attach_set
        .endpoints()
        .next()
        .unwrap()
        .object
        .index();
    let b = coordinator
        .registry
        .modules()
        .find(|module| module.paths.iter().any(|path| path.ends_with("b.so")))
        .unwrap()
        .key
        .clone();
    let mut ownership = CountOwnership::new(coordinator.registry.limits());
    ownership.register_pair(scene.caller, object, 0);
    ownership.invalidate_memberships(coordinator.attach_set.count_revision());
    ownership.begin_catalog_pass();
    let scan = |at| {
        Some(crate::inspect_system::CompleteMemberScan::scripted(
            scene.generation.clone(),
            at,
            at + 1,
        ))
    };
    assert!(ownership.queue_observation(scene.caller, vec![b.clone(); 3], scan(300)));
    // One membership item per advance: every mid-build state holds
    // the cursor until the last page lands.
    let mut saw_cursor_keys = false;
    let mut saw_after = false;
    let mut saw_modules_after = false;
    let mut saw_both_options = false;
    for _ in 0..256 {
        let mut budget = RecoveryWorkBudget::new();
        assert!(budget.spend(126));
        ownership.advance(&coordinator.attach_set, &coordinator.registry, &mut budget);
        let (_, cursor, _, stale_cursor) = ownership.index_census();
        saw_cursor_keys |= cursor + stale_cursor > 0;
        let ((live_after, live_modules), (stale_after, stale_modules)) =
            ownership.index_cursor_options();
        saw_after |= live_after || stale_after;
        saw_modules_after |= live_modules || stale_modules;
        saw_both_options |= (live_after && live_modules) || (stale_after && stale_modules);
        assert_count_ownership_memory_row_sums(&ownership, "mid-build index");
    }
    assert!(saw_cursor_keys, "the paced build held cursor keys behind");
    assert!(
        saw_after && saw_modules_after,
        "the paced build paginated both endpoints and modules"
    );
    assert!(
        saw_both_options,
        "the paced build held both cursor options at once"
    );
    let (built_cells, built_cursor, built_stale, built_stale_cursor) = ownership.index_census();
    assert!(built_cells > 0, "the paced build indexed cells");
    assert_eq!(
        (built_cursor, built_stale, built_stale_cursor),
        (0, 0, 0),
        "the paced build completed"
    );
    // Pending cleanup joins the live index without another advance.
    assert!(ownership.queue_observation(scene.caller, vec![b.clone(); 2], scan(301)));
    assert!(ownership.queue_observation(scene.caller, vec![b.clone(); 4], scan(302)));
    assert_eq!(ownership.retained_cells().0, 9);
    assert_eq!(ownership.cleanup_cells(), 2);
    assert_count_ownership_memory_row_sums(&ownership, "live index with cleanup");
    // A second membership revision retires the built index to stale.
    let revision_before = scene.native.scene.coordinator.attach_set.count_revision();
    let plan = fx::lower_named(
        &[fx::module(&scene.pins, &scene.a, &fx::offsets(300))],
        &scene.pins,
        crate::plan::AdmissionPolicy::Inventory(scene.native.scene.coordinator.attach_set.budget()),
    );
    scene
        .native
        .scene
        .coordinator
        .attach_set
        .absorb(&plan, &scene.pins);
    let revision_after = scene.native.scene.coordinator.attach_set.count_revision();
    assert_ne!(
        revision_before.sequence(),
        revision_after.sequence(),
        "the second plan advances the membership revision"
    );
    ownership.invalidate_memberships(revision_after);
    assert_eq!(
        ownership.index_census(),
        (0, 0, built_cells, 0),
        "the built index retires to stale untouched"
    );
    assert_count_ownership_memory_row_sums(&ownership, "stale index with cleanup");
}
