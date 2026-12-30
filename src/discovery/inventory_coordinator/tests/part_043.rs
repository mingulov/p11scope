
/// The fold-victim sweep probes at most one window per pass no
/// matter how many rows fold (2 x (cap / 4096) rows here), and
/// the cursor resumes across passes. Fails while the sweep runs
/// once per folded row (one window of probes per call). The
/// per-pass ceiling is two windows: the tombstone sweep's plus
/// the fold sweep's (the drain probes nothing: no tombstone is
/// expired).
#[test]
fn fold_victim_sweep_probes_one_window_per_pass() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    const ROWS: usize = 4;
    let cap = 2 * PAIR_PRUNE_SWEEP;
    assert_eq!(ROWS, 2 * (cap / PAIR_PRUNE_SWEEP));
    native.scene.coordinator.set_pair_prune_cap_for_test(cap);
    // Tombstones full and live: every due row folds.
    for i in 0..cap {
        let pid = 700_000 + i as u32;
        native.scene.source.spawn(pid, 500);
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 90),
                exec: 1,
                object: i as u32,
            },
            PrunedPairBase {
                base: 1,
                base_since: at,
                pruned_since: at,
                pid,
                owner_start: None,
            },
        );
    }
    // Folds full and all live: every window probes fully, so a
    // per-row sweep cannot hide behind early exits.
    for i in 0..cap {
        let pid = 800_000 + i as u32;
        native.scene.source.spawn(pid, 500);
        native.scene.coordinator.folded_pairs.pair_folded.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object: i as u32,
            },
            FoldedPair {
                pid,
                owner_start: None,
                folded_since: at + i as u64,
                base: 1,
            },
        );
    }
    for (pass, ticket_base) in [0u64, 1].iter().map(|p| (*p, 100 + p * 10)) {
        for t in 0..ROWS {
            native.scene.coordinator.pairs.pair_targets.insert(
                PairKey {
                    image: DomainCookie::scripted(native.domain, ticket_base + t as u64),
                    exec: 1,
                    object: 0,
                },
                PairTarget::Dropped {
                    base: 3,
                    base_since: at,
                    pid: 7,
                    owner_start: None,
                },
            );
        }
        let before = native.scene.source.gone_calls();
        native
            .scene
            .coordinator
            .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + pass);
        let probes = native.scene.source.gone_calls() - before;
        assert!(
            probes <= 2 * PAIR_PRUNE_SWEEP as u64,
            "pass {pass}: one window per sweep, not one per folded row: {probes}"
        );
        assert_eq!(
            native
                .scene
                .coordinator
                .pair_fold_memory_overflow_for_test(),
            (pass + 1) * ROWS as u64,
            "pass {pass}: every fold evicts oldest-live counted"
        );
        assert!(
            native.scene.coordinator.folded_pairs.pair_fold_evict_cursor.is_some(),
            "pass {pass}: the sweep is mid-rotation, resuming next pass"
        );
    }
    // Rotation order: pass 1 evicted its window's oldest, pass 2
    // resumed at the next window and evicted its oldest; the
    // unvisited entries between them wait for the wrap.
    for object in [0u32, 1, 2, 3] {
        assert!(
            !native.scene.coordinator.folded_pairs.pair_folded.contains_key(&PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object,
            }),
            "pass 1 evicted window-1 oldest {object}"
        );
    }
    for object in 0u32..ROWS as u32 {
        let object = PAIR_PRUNE_SWEEP as u32 + object;
        assert!(
            !native.scene.coordinator.folded_pairs.pair_folded.contains_key(&PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object,
            }),
            "pass 2 evicted window-2 oldest {object}"
        );
    }
    for object in [4u32, 8, PAIR_PRUNE_SWEEP as u32 + ROWS as u32] {
        assert!(
            native.scene.coordinator.folded_pairs.pair_folded.contains_key(&PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object,
            }),
            "fold object {object} stays until its window comes round"
        );
    }
}

/// A gone task's tombstone still keeps its full window: a pass
/// before the keep window ends drains nothing and counts nothing.
#[test]
fn gone_task_tombstone_keeps_its_full_window() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Dropped {
            base: 5,
            base_since: at,
            pid: 9,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1
    );
    // One grace short of the keep window: the tombstone stays.
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + 2 * EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1,
        "a young tombstone survives even for a gone task"
    );
    assert_eq!(
        native.scene.coordinator.pair_prune_overflow_for_test(),
        0,
        "no age fold before the window ends"
    );
}

/// A live pid with another start time is a successor: its
/// tombstone-owning generation is gone even though the pid lives.
/// Unknown starts keep the pid verdict (fail-closed); pid 0 reads
/// gone without a source read.
#[test]
fn tombstone_owner_gone_binds_the_pid_to_its_start_time() {
    use crate::discovery::caller_registry::tests::ScriptedSource;

    type Coord = InventoryCoordinator<ScriptedSource>;
    let source = ScriptedSource::default();
    source.spawn(7, 500);
    let mut memo = HashMap::new();
    let mut starts = HashMap::new();
    assert!(
        Coord::tombstone_owner_gone(&mut memo, &mut starts, &source, 0, None),
        "pid 0 reads gone without a source read"
    );
    assert!(
        !Coord::tombstone_owner_gone(&mut memo, &mut starts, &source, 7, Some(500)),
        "a live pid with its owner's start reads live"
    );
    assert!(
        Coord::tombstone_owner_gone(&mut memo, &mut starts, &source, 7, Some(499)),
        "a live pid with another start is a successor: the owner is gone"
    );
    assert!(
        !Coord::tombstone_owner_gone(&mut memo, &mut starts, &source, 7, None),
        "an unknown owner start keeps the pid verdict"
    );
    source.blind(7);
    assert!(
        !Coord::tombstone_owner_gone(&mut memo, &mut starts, &source, 7, Some(500)),
        "an unreadable current start keeps the pid verdict"
    );
    source.unblind(7);
    source.kill(7);
    assert!(
        !Coord::tombstone_owner_gone(&mut memo, &mut starts, &source, 7, Some(500)),
        "a pid that died after its pass cached it live waits for the next pass"
    );
    // A new pass re-reads liveness: the dead pid drains at once.
    let mut next_pass = HashMap::new();
    let mut next_starts = HashMap::new();
    assert!(
        Coord::tombstone_owner_gone(&mut next_pass, &mut next_starts, &source, 7, Some(500)),
        "a dead pid reads gone whatever the start"
    );
}

/// The reuse verdict stays out of the pid-keyed memo: after an old
/// generation's tombstone reads gone, the successor's own tombstone
/// for the same pid still reads live.
#[test]
fn tombstone_owner_gone_keeps_reuse_out_of_the_pid_memo() {
    use crate::discovery::caller_registry::tests::ScriptedSource;

    type Coord = InventoryCoordinator<ScriptedSource>;
    let source = ScriptedSource::default();
    source.spawn(7, 999);
    let mut memo = HashMap::new();
    let mut starts = HashMap::new();
    assert!(
        Coord::tombstone_owner_gone(&mut memo, &mut starts, &source, 7, Some(500)),
        "the old owner's tombstone reads gone"
    );
    assert!(
        !Coord::tombstone_owner_gone(&mut memo, &mut starts, &source, 7, Some(999)),
        "the successor's own tombstone still reads live"
    );
    assert_eq!(memo.get(&7), Some(&false), "the pid memo stays live");
}

/// F3: tombstone reuse checks read each live pid's start time once
/// per pass, shared across that pid's tombstones; rows without an
/// expected start and gone pids read nothing at all.
#[test]
fn tombstone_start_reads_are_memoized_once_per_pid_per_pass() {
    use crate::discovery::caller_registry::tests::ScriptedSource;

    type Coord = InventoryCoordinator<ScriptedSource>;
    let source = ScriptedSource::default();
    source.spawn(7, 500);
    source.spawn(8, 600);
    source.spawn(9, 700);
    source.kill(9);
    let mut memo = HashMap::new();
    let mut starts = HashMap::new();
    assert!(!Coord::tombstone_owner_gone(
        &mut memo,
        &mut starts,
        &source,
        7,
        Some(500)
    ));
    assert!(!Coord::tombstone_owner_gone(
        &mut memo,
        &mut starts,
        &source,
        7,
        Some(500)
    ));
    assert!(!Coord::tombstone_owner_gone(
        &mut memo,
        &mut starts,
        &source,
        7,
        None
    ));
    assert!(!Coord::tombstone_owner_gone(
        &mut memo,
        &mut starts,
        &source,
        8,
        None
    ));
    assert!(Coord::tombstone_owner_gone(
        &mut memo,
        &mut starts,
        &source,
        9,
        Some(100)
    ));
    assert_eq!(
        source.start_calls(),
        1,
        "one start read for pid 7 serves all three rows; the None rows and the gone pid read nothing"
    );
}

/// Drops capture the owning generation with the pid: an admitted
/// caller resolves both, an unknown caller resolves neither.
#[test]
fn record_pid_and_start_or_unknown_names_pid_and_generation() {
    let (native, caller) = NativeScene::new();
    assert_eq!(
        native
            .scene
            .coordinator
            .record_pid_and_start_or_unknown(caller),
        (7, Some(500))
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .record_pid_and_start_or_unknown(CallerId(999)),
        (0, None)
    );
}

/// A settled recovery captures the live caller's generation with
/// its pid, through the prune tombstone.
#[test]
fn settled_recovery_captures_the_live_caller_generation() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    let endpoint = native.scene.delta.endpoints[0].id;
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Bound {
            caller,
            module: ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 7000), None),
            endpoint,
            base: 5,
            staged: 5,
            staged_ns: at,
            base_since: at,
        },
    );
    let recovery = PairRecovery::scripted(caller, 0, ModuleId(3));
    native.scene.coordinator.recovery.recovery_order.push(key);
    native
        .scene
        .coordinator
        .settle_pair_recovery(key, recovery, None, None);
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Dropped {
                base: 5,
                pid: 7,
                owner_start: Some(500),
                ..
            })
        ),
        "the settle captures the live caller's generation"
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    assert_eq!(
        native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .get(&key)
            .map(|tomb| tomb.owner_start),
        Some(Some(500)),
        "the tombstone keeps the settled generation"
    );
}

/// A caller fold captures the folded record's generation with its
/// pid, through the prune tombstone.
#[test]
fn caller_fold_captures_the_record_generation() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    let endpoint = native.scene.delta.endpoints[0].id;
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Bound {
            caller,
            module: ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 7001), None),
            endpoint,
            base: 5,
            staged: 5,
            staged_ns: at,
            base_since: at,
        },
    );
    let mut work = PairFoldWork {
        targets: HashMap::from([(caller, vec![key])]),
        recoveries: HashMap::new(),
        order_pos: HashMap::new(),
    };
    native
        .scene
        .coordinator
        .drop_caller_pairs_for_fold(caller, &mut work);
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Dropped {
                base: 5,
                pid: 7,
                owner_start: Some(500),
                ..
            })
        ),
        "the fold captures the record generation"
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    assert_eq!(
        native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .get(&key)
            .map(|tomb| tomb.owner_start),
        Some(Some(500)),
        "the tombstone keeps the folded generation"
    );
}

/// A rejected pending count captures the pending caller's
/// generation with its pid.
#[test]
fn rejected_pending_count_captures_the_caller_generation() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    let endpoint = native.scene.delta.endpoints[0].id;
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Pending {
            caller,
            modules: Vec::new(),
            staged: 5,
            staged_ns: at,
            endpoint,
            base: 5,
            base_since: at,
        },
    );
    native
        .scene
        .coordinator
        .placement.placement_generations
        .insert(key, Some(0));
    native.scene.coordinator.placement.pending_ids.insert(
        41,
        PendingCountObservation {
            key,
            caller,
            endpoint,
            observation: PairCount {
                count: 7,
                first_ns: at,
                anchor_ns: at,
                last_ns: at,
                retirement_usable: false,
                diagnostic_observation: 0,
                diagnostic_transition: 0,
            },
            base: 0,
            generation: Some(0),
            origin: PendingCountOrigin::Untracked,
            diagnostic: None,
        },
    );
    crate::discovery::caller_registry::tests::deliver_pending_decisions(
        &mut native.scene.coordinator.registry,
        &[crate::discovery::caller_registry::PendingCountDecision {
            pending_id: 41,
            outcome: PendingCountOutcome::Rejected {
                reason: PendingRejection::Ambiguous,
            },
        }],
    );
    native.scene.coordinator.finalize_pending_counts();
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Dropped {
                base: 7,
                pid: 7,
                owner_start: Some(500),
                ..
            })
        ),
        "the rejection captures the pending caller's generation"
    );
}

/// Pruning carries the owning generation from the dropped row into
/// the tombstone — and into the fold when the bound is full — so
/// later sweeps judge the owner, never the bare pid.
#[test]
fn pruned_tombstone_and_fold_carry_the_owner_start() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(1);
    for object in [0u32, 1] {
        native.scene.coordinator.pairs.pair_targets.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object,
            },
            PairTarget::Dropped {
                base: 5,
                base_since: at,
                pid: 7,
                owner_start: Some(500),
            },
        );
    }
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    let tomb_starts: Vec<_> = native
        .scene
        .coordinator
        .pruned_pairs.pair_dropped_tombstones
        .values()
        .map(|tomb| tomb.owner_start)
        .collect();
    assert_eq!(
        tomb_starts,
        vec![Some(500)],
        "the tombstone keeps its owner"
    );
    let fold_starts: Vec<_> = native
        .scene
        .coordinator
        .folded_pairs.pair_folded
        .values()
        .map(|fold| fold.owner_start)
        .collect();
    assert_eq!(fold_starts, vec![Some(500)], "the fold keeps its owner");
}

/// A reused pid evicts only its own gone tombstone: the old
/// owner's tombstone leaves while the successor's own tombstone
/// and an unknown-owner tombstone for the same pid stay.
#[test]
fn reused_pid_evicts_only_its_own_gone_tombstone() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(3);
    let key = |object| PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object,
    };
    let (old_key, new_key, unknown_key) = (key(0), key(1), key(2));
    for (moved, start) in [
        (old_key, Some(500u64)),
        (new_key, Some(999u64)),
        (unknown_key, None),
    ] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            moved,
            PrunedPairBase {
                base: 5,
                base_since: at,
                pruned_since: at,
                pid: 7,
                owner_start: start,
            },
        );
    }
    // pid 7's owner (start 500) died; a successor (start 999) lives.
    native.scene.source.kill(7);
    native.scene.source.spawn(7, 999);
    native.scene.coordinator.prune_departed_native_state(at + 1);
    let coordinator = &native.scene.coordinator;
    assert!(
        !coordinator.pruned_pairs.pair_dropped_tombstones.contains_key(&old_key),
        "the dead owner's tombstone evicts"
    );
    assert!(
        coordinator.pruned_pairs.pair_dropped_tombstones.contains_key(&new_key),
        "the successor's own tombstone stays"
    );
    assert!(
        coordinator
            .pruned_pairs.pair_dropped_tombstones
            .contains_key(&unknown_key),
        "an unknown owner keeps its tombstone"
    );
    assert_eq!(
        coordinator.pair_prune_overflow_for_test(),
        1,
        "the eviction counts once"
    );
}

/// An expired tombstone drains for a reused pid: the owner is gone
/// even though the pid lives; the live owner's tombstone stays.
#[test]
fn expired_tombstone_of_a_reused_pid_drains() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = |object| PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object,
    };
    let (old_key, live_key) = (key(0), key(1));
    for (moved, start) in [(old_key, Some(500u64)), (live_key, Some(999u64))] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            moved,
            PrunedPairBase {
                base: 5,
                base_since: at,
                pruned_since: at,
                pid: 7,
                owner_start: start,
            },
        );
    }
    native.scene.source.kill(7);
    native.scene.source.spawn(7, 999);
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + PAIR_TOMBSTONE_KEEP_NS + 1);
    let coordinator = &native.scene.coordinator;
    assert!(
        !coordinator.pruned_pairs.pair_dropped_tombstones.contains_key(&old_key),
        "the dead owner's expired tombstone drains"
    );
    assert!(
        coordinator.pruned_pairs.pair_dropped_tombstones.contains_key(&live_key),
        "the live owner's expired tombstone stays"
    );
    assert_eq!(
        coordinator.pair_prune_overflow_for_test(),
        1,
        "the age fold counts once"
    );
}

/// Folded-memory eviction shares the rule: a reused pid's dead
/// fold leaves silently, while the live owner's fold stays for
/// its counted eviction.
#[test]
fn folded_preevict_reads_reuse_as_gone() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(1);
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.folded_pairs.pair_folded.insert(
        key,
        FoldedPair {
            pid: 7,
            folded_since: at,
            base: 5,
            owner_start: Some(500),
        },
    );
    native.scene.source.kill(7);
    native.scene.source.spawn(7, 999);
    let mut memo = HashMap::new();
    let mut starts = HashMap::new();
    native
        .scene
        .coordinator
        .preevict_folded_room(1, &mut memo, &mut starts);
    assert!(
        native.scene.coordinator.folded_pairs.pair_folded.is_empty(),
        "the dead fold leaves"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        0,
        "a gone fold leaves silently"
    );
}

/// A rejected publication without a recovery drops with the
/// pending caller's pid: the live task's tombstone survives the
/// keep window for its late revival.
#[test]
fn rejected_publication_drops_with_the_pending_caller_pid() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    let endpoint = native.scene.delta.endpoints[0].id;
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Pending {
            caller,
            modules: Vec::new(),
            staged: 5,
            staged_ns: at,
            endpoint,
            base: 5,
            base_since: at,
        },
    );
    native
        .scene
        .coordinator
        .placement.placement_generations
        .insert(key, Some(0));
    native.scene.coordinator.placement.pending_ids.insert(
        41,
        PendingCountObservation {
            key,
            caller,
            endpoint,
            observation: PairCount {
                count: 7,
                first_ns: at,
                anchor_ns: at,
                last_ns: at,
                retirement_usable: false,
                diagnostic_observation: 0,
                diagnostic_transition: 0,
            },
            base: 0,
            generation: Some(0),
            origin: PendingCountOrigin::Untracked,
            diagnostic: None,
        },
    );
    crate::discovery::caller_registry::tests::deliver_pending_decisions(
        &mut native.scene.coordinator.registry,
        &[crate::discovery::caller_registry::PendingCountDecision {
            pending_id: 41,
            outcome: PendingCountOutcome::Rejected {
                reason: PendingRejection::Ambiguous,
            },
        }],
    );
    native.scene.coordinator.finalize_pending_counts();
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Dropped {
                base: 7,
                pid: 7,
                ..
            })
        ),
        "the rejection drops with the pending caller's pid"
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + 2 * EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1,
        "the rejected live caller's tombstone survives the drain"
    );
}

/// A demotion without retirement metadata drops with the bound
/// caller's pid: the live task's tombstone survives the drain.
#[test]
fn demotion_without_metadata_drops_with_the_bound_caller_pid() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    let endpoint = native.scene.delta.endpoints[0].id;
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Bound {
            caller,
            module: ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 7002), None),
            endpoint,
            base: 5,
            staged: 5,
            staged_ns: at,
            base_since: at,
        },
    );
    // No recovery: the demote arm drops instead of re-resolving.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Dropped {
                base: 7,
                pid: 7,
                ..
            })
        ),
        "the demotion drops with the bound caller's pid"
    );
    let since = match native.scene.coordinator.pairs.pair_targets.get(&key) {
        Some(PairTarget::Dropped { base_since, .. }) => *base_since,
        _ => unreachable!("the demotion just dropped"),
    };
    native
        .scene
        .coordinator
        .prune_departed_native_state(since + EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(since + EXEC_STATE_GRACE_NS + 2 * EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1,
        "the demoted live caller's tombstone survives the drain"
    );
}
