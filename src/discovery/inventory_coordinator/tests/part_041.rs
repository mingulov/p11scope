
/// N2: folded-key memory evicts a gone task's fold first and
/// silently: only a live eviction counts, and remembered folds
/// still gap on revival.
#[test]
fn folded_key_memory_evicts_a_gone_task_first() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    for ticket in [90u64, 91] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, ticket),
                exec: 1,
                object: 0,
            },
            PrunedPairBase {
                base: 9,
                base_since: at,
                pruned_since: at,
                pid: 7,
                owner_start: None,
            },
        );
    }
    for (pass, (ticket, pid)) in [(41u64, 401_001u32), (42, 401_002)].iter().enumerate() {
        native.scene.source.spawn(*pid, 500);
        let key = PairKey {
            image: DomainCookie::scripted(native.domain, *ticket),
            exec: 1,
            object: 0,
        };
        native.scene.coordinator.pairs.pair_targets.insert(
            key,
            PairTarget::Dropped {
                base: 3,
                base_since: at,
                pid: *pid,
                owner_start: None,
            },
        );
        native
            .scene
            .coordinator
            .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + pass as u64);
    }
    native.scene.source.kill(401_002);
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 43),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Dropped {
            base: 3,
            base_since: at,
            pid: 401_001,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + 2);
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        0,
        "evicting the gone fold counts nothing"
    );
    for (ticket, absolute) in [(41u64, 7u64), (43, 9)] {
        let row = native.row(ticket, 1, 7, at, 0);
        native.scene.coordinator.bind_pair_count(&row, caller, &[]);
        native.counts_read(Vec::new(), vec![(ticket, 1, 0, absolute)]);
        native.scene.coordinator.registry.publish();
    }
    let gaps: Vec<String> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(
        gaps,
        vec![
            "the pair revived past a counted fold for absolute count range (3, 7] (4 unattributed calls); the folded base stays in the class aggregate and no pre-revival use is recorded"
                .to_string(),
            "the pair revived past a counted fold for absolute count range (3, 9] (6 unattributed calls); the folded base stays in the class aggregate and no pre-revival use is recorded"
                .to_string(),
        ],
        "both remembered folds gap exactly on revival"
    );
}

/// N2: a re-drop after a fold-and-bind clears the stale fold
/// memory at rebind: the refresh rebases past the exact live
/// base with no spurious gap.
#[test]
fn stale_fold_memory_clears_on_rebind_to_a_live_base() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(1);
    native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
        PairKey {
            image: DomainCookie::scripted(native.domain, 99),
            exec: 1,
            object: 0,
        },
        PrunedPairBase {
            base: 9,
            base_since: at,
            pruned_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Dropped {
            base: 3,
            base_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    let row = native.row(41, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Dropped {
            base: 5,
            base_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "one exact staging: {staged:?}");
    assert_eq!(staged[0].1, 2, "refresh 7 past base 5 stages +2");
    assert_eq!(staged[0].2, 5, "the staging rebases past 5");
    native.scene.coordinator.registry.publish();
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| gap.subject != "revived folded count"),
        "no spurious fold gap: {:?}",
        native.scene.coordinator.registry.gaps()
    );
}

/// N2: a re-drop pruned to an exact tombstone clears the stale
/// fold memory at insert: the revival rebases past the tombstone
/// with no spurious gap.
#[test]
fn stale_fold_memory_clears_on_tombstone_insert() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
        PairKey {
            image: DomainCookie::scripted(native.domain, 99),
            exec: 1,
            object: 0,
        },
        PrunedPairBase {
            base: 9,
            base_since: at,
            pruned_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Dropped {
            base: 3,
            base_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    // Two tombstones fill the bound; the due row folds.
    let other = PairKey {
        image: DomainCookie::scripted(native.domain, 98),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
        other,
        PrunedPairBase {
            base: 8,
            base_since: at,
            pruned_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    let row = native.row(41, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Dropped {
            base: 5,
            base_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .pruned_pairs.pair_dropped_tombstones
        .remove(&other);
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + 1);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "one exact staging: {staged:?}");
    assert_eq!(staged[0].1, 2, "refresh 7 past base 5 stages +2");
    native.scene.coordinator.registry.publish();
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| gap.subject != "revived folded count"),
        "no spurious fold gap: {:?}",
        native.scene.coordinator.registry.gaps()
    );
}

/// Devin #1: a revival of the exact key whose fold memory was
/// evicted for a live task still gaps instead of re-crediting:
/// the eviction latches the key's class, and the latched revival
/// discloses the outer-bound window with no base to rebase past.
#[test]
fn revival_past_an_evicted_fold_files_a_gap_and_never_recredits() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    for ticket in [90u64, 91] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, ticket),
                exec: 1,
                object: 0,
            },
            PrunedPairBase {
                base: 9,
                base_since: at,
                pruned_since: at,
                pid: 7,
                owner_start: None,
            },
        );
    }
    for (pass, ticket) in [41u64, 42, 43].iter().enumerate() {
        let key = PairKey {
            image: DomainCookie::scripted(native.domain, *ticket),
            exec: 1,
            object: 0,
        };
        native.scene.coordinator.pairs.pair_targets.insert(
            key,
            PairTarget::Dropped {
                base: 3,
                base_since: at,
                pid: 7,
                owner_start: None,
            },
        );
        native
            .scene
            .coordinator
            .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + pass as u64);
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        1,
        "the oldest live fold drops with a counted overflow"
    );
    // The evicted key (ticket 41, folded first) revives: no
    // tombstone, no memory — the class latch must still gap it.
    let row = native.row(41, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert!(
        staged.is_empty(),
        "revival past the evicted fold stages nothing: {staged:?}"
    );
    native.scene.coordinator.registry.publish();
    let gaps: Vec<String> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(
        gaps,
        vec![
            "the pair revived past a counted fold for absolute count range (0, 7] (7 unattributed calls); the folded base stays in the class aggregate and no pre-revival use is recorded"
                .to_string()
        ],
        "the latched revival discloses the outer-bound window"
    );
}

/// A fresh key in a latched class is not a revival — its full
/// count stages with no gap. Fails while the latch spans the
/// whole (domain, object) class.
#[test]
fn fresh_key_in_a_latched_class_stages_its_full_count() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    for ticket in [90u64, 91] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, ticket),
                exec: 1,
                object: 0,
            },
            PrunedPairBase {
                base: 9,
                base_since: at,
                pruned_since: at,
                pid: 7,
                owner_start: None,
            },
        );
    }
    for (pass, ticket) in [41u64, 42, 43].iter().enumerate() {
        let key = PairKey {
            image: DomainCookie::scripted(native.domain, *ticket),
            exec: 1,
            object: 0,
        };
        native.scene.coordinator.pairs.pair_targets.insert(
            key,
            PairTarget::Dropped {
                base: 3,
                base_since: at,
                pid: 7,
                owner_start: None,
            },
        );
        native
            .scene
            .coordinator
            .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + pass as u64);
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        1,
        "the oldest live fold drops with a counted overflow"
    );
    // Fresh ticket 44: never dropped, never folded, same class.
    let row = native.row(44, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(44, 1, 0, 7)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "fresh 44 stages once: {staged:?}");
    assert_eq!(staged[0].1, 7, "fresh 44 stages its full count: {staged:?}");
    assert_eq!(staged[0].2, 0, "fresh 44 rebases past 0: {staged:?}");
    native.scene.coordinator.registry.publish();
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| gap.subject != "revived folded count"),
        "no fold-revival gap for a key that never folded"
    );
}

/// The latched gap fires once — the next advance stages its
/// growth with no new gap. Fails while the latch persists past
/// its gap.
#[test]
fn advance_past_a_latched_gap_stages_its_growth() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    for ticket in [90u64, 91] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, ticket),
                exec: 1,
                object: 0,
            },
            PrunedPairBase {
                base: 9,
                base_since: at,
                pruned_since: at,
                pid: 7,
                owner_start: None,
            },
        );
    }
    for (pass, ticket) in [41u64, 42, 43].iter().enumerate() {
        let key = PairKey {
            image: DomainCookie::scripted(native.domain, *ticket),
            exec: 1,
            object: 0,
        };
        native.scene.coordinator.pairs.pair_targets.insert(
            key,
            PairTarget::Dropped {
                base: 3,
                base_since: at,
                pid: 7,
                owner_start: None,
            },
        );
        native
            .scene
            .coordinator
            .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + pass as u64);
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        1,
        "the oldest live fold drops with a counted overflow"
    );
    // The evicted key revives at 7: one outer-bound gap, nothing
    // staged.
    let row = native.row(41, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert!(
        staged.is_empty(),
        "revival past the evicted fold stages nothing: {staged:?}"
    );
    native.scene.coordinator.registry.publish();
    let gaps: Vec<String> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(gaps.len(), 1, "exactly the (0, 7] gap: {gaps:?}");
    // Advance to 10: stages +3 past the rebase, no new gap.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "the advance stages once: {staged:?}");
    assert_eq!(staged[0].1, 3, "advance to 10 stages +3: {staged:?}");
    assert_eq!(staged[0].2, 7, "the advance rebases past 7: {staged:?}");
    native.scene.coordinator.registry.publish();
    let gaps = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .count();
    assert_eq!(gaps, 1, "no second fold-revival gap");
}

/// A mid-life advance under a latched key is not a revival —
/// it stages past its base with no gap, and the latch stays set
/// for the evicted key's own revival.
#[test]
fn midlife_advance_under_a_latched_key_stages_and_keeps_the_latch() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    // Key (41, exec 1) advances to 5 while nothing is latched.
    let row = native.row(41, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 5)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "the first advance stages: {staged:?}");
    assert_eq!(staged[0].1, 5, "stages its full count: {staged:?}");
    native.scene.coordinator.registry.publish();
    // Evict a live fold of the same image: the latch keys
    // (domain, image 41, object 0).
    for ticket in [90u64, 91] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, ticket),
                exec: 1,
                object: 0,
            },
            PrunedPairBase {
                base: 9,
                base_since: at,
                pruned_since: at,
                pid: 7,
                owner_start: None,
            },
        );
    }
    for (pass, exec) in [9u64, 10, 11].iter().enumerate() {
        native.scene.coordinator.pairs.pair_targets.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: *exec,
                object: 0,
            },
            PairTarget::Dropped {
                base: 3,
                base_since: at,
                pid: 7,
                owner_start: None,
            },
        );
        native
            .scene
            .coordinator
            .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + pass as u64);
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        1,
        "the oldest live fold drops with a counted overflow"
    );
    // Advance (41, exec 1) to 8: staged progress (5 > 0) makes
    // this a mid-life advance, not a revival — it stages
    // normally (absolute, unrebased base 0), with no gap.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 8)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "the advance stages once: {staged:?}");
    assert_eq!(staged[0].1, 8, "advance to 8 stages 8: {staged:?}");
    assert_eq!(staged[0].2, 0, "the advance keeps base 0: {staged:?}");
    native.scene.coordinator.registry.publish();
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| gap.subject != "revived folded count"),
        "no fold-revival gap for a mid-life advance"
    );
    assert!(
        native.scene.coordinator.folded_pairs.pair_fold_lost.contains(&PairKey {
            image: DomainCookie::scripted(native.domain, 41),
            exec: 9,
            object: 0,
        }),
        "the advance preserves the latch for the evicted key"
    );
}

/// A sibling exec generation with an exact tombstone base stages
/// past it with no fold gap, and the evicted generation still
/// gaps on revival: the latch keys the exact evicted pair, so a
/// neighbor generation can neither take its gap nor burn it.
/// Fails while the latch ignores exec.
#[test]
fn sibling_exec_with_tombstone_base_stages_past_it() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    for ticket in [90u64, 91] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, ticket),
                exec: 1,
                object: 0,
            },
            PrunedPairBase {
                base: 9,
                base_since: at,
                pruned_since: at,
                pid: 7,
                owner_start: None,
            },
        );
    }
    // Evict (41, exec 9): folded first, oldest, live.
    for (pass, exec) in [9u64, 10, 11].iter().enumerate() {
        native.scene.coordinator.pairs.pair_targets.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: *exec,
                object: 0,
            },
            PairTarget::Dropped {
                base: 3,
                base_since: at,
                pid: 7,
                owner_start: None,
            },
        );
        native
            .scene
            .coordinator
            .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + pass as u64);
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        1,
        "the oldest live fold drops with a counted overflow"
    );
    // Sibling (41, exec 1) carries an exact tombstone base 9: it
    // stages +2 at 11 with no fold gap.
    native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
        PairKey {
            image: DomainCookie::scripted(native.domain, 41),
            exec: 1,
            object: 0,
        },
        PrunedPairBase {
            base: 9,
            base_since: at,
            pruned_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    let row = native.row(41, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 11)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "the sibling stages once: {staged:?}");
    assert_eq!(staged[0].1, 2, "11 past base 9 stages +2: {staged:?}");
    assert_eq!(staged[0].2, 9, "the sibling rebases past 9: {staged:?}");
    native.scene.coordinator.registry.publish();
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| gap.subject != "revived folded count"),
        "no fold gap for a key that is not the evicted one"
    );
    // The evicted (41, exec 9) revives: the latch is still its
    // own, so it gaps instead of re-crediting.
    let row = native.row(41, 9, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(41, 9, 0, 7)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert!(
        staged.is_empty(),
        "revival past the evicted fold stages nothing: {staged:?}"
    );
    native.scene.coordinator.registry.publish();
    let gaps: Vec<String> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(
        gaps,
        vec![
            "the pair revived past a counted fold for absolute count range (0, 7] (7 unattributed calls); the folded base stays in the class aggregate and no pre-revival use is recorded"
                .to_string()
        ],
        "the evicted generation gaps exactly once"
    );
}
