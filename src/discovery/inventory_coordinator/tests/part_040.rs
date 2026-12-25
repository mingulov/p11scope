
/// Revival past the tombstone keep window for a gone task (R2
/// twin F4): a pruned dropped pair whose tombstone already
/// age-drained revives from zero — the live Pending target
/// carries base 0 while the class aggregate still holds the
/// pruned base exactly once, and the age-fold overflow does not
/// move. (Pid 9 is never spawned: the drain still expires a gone
/// task's tombstone; a live task's tombstone survives — see the
/// live-task twin below.)
#[test]
fn revived_pair_past_the_tombstone_window_restarts_from_zero_with_aggregate_intact() {
    let (mut native, caller) = NativeScene::new();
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
    assert_eq!(native.scene.coordinator.pruned_pair_totals(), (1, 5));
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1
    );
    // Past the keep window the tombstone drains by age into the
    // counted overflow; the aggregate keeps the base.
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + 2 * EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        0,
        "the tombstone drains by age instead of living until domain stop"
    );
    assert_eq!(native.scene.coordinator.pruned_pair_totals(), (1, 5));
    assert_eq!(
        native.scene.coordinator.pair_prune_overflow_for_test(),
        1,
        "the age fold counts exactly once"
    );
    // A late row revives the pair with no tombstone to rebase
    // past: the Pending target restarts from zero.
    let row = native.row(41, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Pending { base: 0, .. })
        ),
        "revival past expiry restarts from zero"
    );
    assert_eq!(
        native.scene.coordinator.pruned_pair_totals(),
        (1, 5),
        "the aggregate still holds the pruned base exactly once"
    );
    assert_eq!(
        native.scene.coordinator.pair_prune_overflow_for_test(),
        1,
        "revival moves no overflow"
    );
}

/// A live task's tombstone survives the keep window: the age drain
/// only drops tombstones of gone tasks, so a pair dropped early
/// whose caller binds later still revives past its exact base. A
/// refresh of 7 past the kept base 5 stages +2, never +7.
#[test]
fn live_dropped_pair_tombstone_survives_the_keep_window_and_rebases() {
    let (mut native, caller) = NativeScene::new();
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
            pid: 7,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    assert_eq!(native.scene.coordinator.pruned_pair_totals(), (1, 5));
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .get(&key)
            .map(|tomb| tomb.pid),
        Some(7),
        "the prune carries the owning pid into the tombstone"
    );
    // Past the keep window pid 7 is still live: the tombstone
    // stays instead of draining by age.
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + 2 * EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1,
        "a live task's tombstone survives the age drain"
    );
    assert_eq!(
        native.scene.coordinator.pair_prune_overflow_for_test(),
        0,
        "no age fold for a kept tombstone"
    );
    // Admit after expiry: the revival rebases past the kept base.
    let row = native.row(41, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Pending { base: 5, .. })
        ),
        "revival past the kept tombstone rebases past 5"
    );
    // A refresh of 7 stages only the post-drop growth.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "one rebased staging: {staged:?}");
    assert_eq!(
        staged[0].1, 2,
        "refresh 7 past base 5 stages +2, not +7: {staged:?}"
    );
    assert_eq!(staged[0].2, 5, "the staging rebases past 5: {staged:?}");
}

/// A caller that goes quiet past the prune grace and resumes after
/// the keep window loses nothing silently: the drain keeps its
/// live tombstone, the resumed row revives past the base, and the
/// refresh stages only post-drop growth.
#[test]
fn quiet_then_resuming_caller_loses_nothing_across_the_drain() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    // The caller reports 5, then its pair drops through the
    // production absorb-and-drop path.
    let mut row = native.row(41, 1, 7, at, 0);
    row.entry_count = 5;
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.rows = vec![row.clone()];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_anchor_ns = at + 1;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.scene.coordinator.absorb_pair_counts(&batch);
    let dropped = native
        .scene
        .coordinator
        .drop_pair_count(&row, DiagnosticReason::NotAdmitted);
    assert_eq!(dropped, 5, "the drop remembers the held absolute");
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Dropped {
                base: 5,
                pid: 7,
                ..
            })
        ),
        "the quiet pair drops with its base and its row's pid"
    );
    // Quiet past the grace prunes (the absorbed anchor runs one
    // tick past the row stamp); quiet past the keep window must
    // not drain a live task's tombstone.
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + 1 + EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .get(&key)
            .map(|tomb| tomb.pid),
        Some(7),
        "the prune carries the row's pid into the tombstone"
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + 1 + EXEC_STATE_GRACE_NS + 2 * EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1,
        "the quiet-but-live caller's tombstone survives the drain"
    );
    // The caller resumes: revival plus a refresh of 7 stages +2.
    let row = native.row(41, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "one rebased staging: {staged:?}");
    assert_eq!(
        staged[0].1, 2,
        "the resumed refresh stages +2, not +7: {staged:?}"
    );
    assert_eq!(
        native.scene.coordinator.pair_prune_overflow_for_test(),
        0,
        "no fold counted for the kept tombstone"
    );
}

/// A tombstone whose base grew within the keep window never drains,
/// even for a gone task: the drain measures the base's age as well
/// as the tombstone's, so post-prune growth is never shed silently.
#[test]
fn tombstone_grown_within_the_keep_window_never_drains() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    // Pid 9 is never spawned: the task is gone, so only the
    // growth guard keeps this tombstone.
    native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
        key,
        PrunedPairBase {
            base: 5,
            base_since: at,
            pruned_since: 1_000,
            pid: 9,
            owner_start: None,
        },
    );
    // The tombstone is exactly the keep window old, but its base
    // grew ten ticks short of it: the drain keeps it.
    native
        .scene
        .coordinator
        .prune_departed_native_state(1_000 + PAIR_TOMBSTONE_KEEP_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1,
        "a recently grown tombstone survives the age drain"
    );
    assert_eq!(
        native.scene.coordinator.pair_prune_overflow_for_test(),
        0,
        "no age fold for the kept tombstone"
    );
}

/// An unknown owning pid (the record was already gone when the
/// pair dropped) drains like a gone task: the fold settles
/// departed callers, so unknown is gone, and the counted
/// overflow names the fold.
#[test]
fn unknown_pid_tombstone_drains_like_a_gone_task() {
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
            pid: 0,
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
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + 2 * EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        0,
        "an unknown pid drains past the keep window"
    );
    assert_eq!(native.scene.coordinator.pruned_pair_totals(), (1, 5));
    assert_eq!(
        native.scene.coordinator.pair_prune_overflow_for_test(),
        1,
        "the age fold counts exactly once"
    );
}

/// N4: the age drain shares the pass liveness memo: one pid read
/// by the EXEC stash and the drain costs a single source read.
#[test]
fn drain_shares_the_pass_liveness_memo() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    let pid = 777_777u32;
    native.scene.coordinator.exec_stash.exec_exe.insert(
        DomainCookie::new(native.domain, 99),
        StashedExec {
            id: scopekit_identity::KernelExeId::from_record(8, 99),
            hook_ts_ns: at,
            pid_host: pid,
            gone_since: None,
        },
    );
    for object in 0..2u32 {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object,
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
    let before = native.scene.source.gone_calls();
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + PAIR_TOMBSTONE_KEEP_NS + 1);
    assert_eq!(
        native.scene.source.gone_calls() - before,
        1,
        "exec stash plus two drain tombstones read the shared pid once"
    );
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        0,
        "the gone pid drains both tombstones"
    );
}

/// N4: the age drain visits at most one sweep bound of expired
/// tombstones per pass and resumes where it stopped: oldest
/// first, then the remainder on later passes. Four over the
/// bound pins the survivor set exactly, so an unordered visit
/// cannot pass by luck.
#[test]
fn drain_bounds_visits_per_pass_and_resumes() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    const EXTRA: usize = 4;
    let total = EVER_ENUMERATED_SWEEP + EXTRA;
    for i in 0..total {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object: i as u32,
            },
            PrunedPairBase {
                base: 1,
                base_since: at + i as u64,
                pruned_since: at + i as u64,
                pid: 100_000 + i as u32,
                owner_start: None,
            },
        );
    }
    // Unspawned pids are gone by construction; every tombstone is
    // past both window checks at `now`.
    let now = at + total as u64 + PAIR_TOMBSTONE_KEEP_NS + 1;
    native.scene.coordinator.prune_departed_native_state(now);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        EXTRA,
        "one pass drains exactly one sweep bound"
    );
    for object in (total - EXTRA) as u32..total as u32 {
        let survivor = PairKey {
            image: DomainCookie::scripted(native.domain, 41),
            exec: 1,
            object,
        };
        assert!(
            native
                .scene
                .coordinator
                .pruned_pairs.pair_dropped_tombstones
                .contains_key(&survivor),
            "the newest tombstones wait for the resume: object {object}"
        );
    }
    let drained = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    assert!(
        !native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .contains_key(&drained),
        "the oldest tombstone drains first"
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(now + 1);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        0,
        "the resume pass drains the remainder"
    );
}

/// N4: tombstones sharing one drain-order position rotate too: a
/// tie group larger than the sweep bound advances across passes
/// instead of reprocessing its head forever.
#[test]
fn drain_rotates_within_a_tied_drain_position() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    const EXTRA: usize = 904;
    let total = EVER_ENUMERATED_SWEEP + EXTRA;
    let pid = 300_000u32;
    native.scene.source.spawn(pid, 500);
    for i in 0..total {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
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
    let now = at + PAIR_TOMBSTONE_KEEP_NS + 1;
    native.scene.coordinator.prune_departed_native_state(now);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        total,
        "live tombstones are all kept past the first sweep"
    );
    native.scene.source.kill(pid);
    native
        .scene
        .coordinator
        .prune_departed_native_state(now + 1);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        EVER_ENUMERATED_SWEEP,
        "the resume pass drains the tie tail it had not reached"
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(now + 2);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        0,
        "the rotation wraps and drains the tie head"
    );
}

/// N4: the tie skip accumulates across passes: a tie group past
/// two sweep bounds advances every pass instead of reprocessing
/// its head. Killing the shared pid after two live sweeps drains
/// the unvisited tail first.
#[test]
fn drain_accumulates_the_tie_skip_across_passes() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    let total = 2 * EVER_ENUMERATED_SWEEP + 808;
    let pid = 300_001u32;
    native.scene.source.spawn(pid, 500);
    for i in 0..total {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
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
    let now = at + PAIR_TOMBSTONE_KEEP_NS + 1;
    native.scene.coordinator.prune_departed_native_state(now);
    native
        .scene
        .coordinator
        .prune_departed_native_state(now + 1);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        total,
        "two live sweeps keep the whole tie group"
    );
    native.scene.source.kill(pid);
    native
        .scene
        .coordinator
        .prune_departed_native_state(now + 2);
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        total - 808,
        "the third sweep drains the tail it had not reached"
    );
}

/// N2: when the tombstone map is full, a gone-task tombstone
/// evicts first, at any age, so the incoming due row keeps its
/// exact tombstone; the eviction counts like any fold.
#[test]
fn full_tombstone_map_evicts_a_gone_task_first() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    let gone_key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
        gone_key,
        PrunedPairBase {
            base: 5,
            base_since: at,
            pruned_since: at,
            pid: 9,
            owner_start: None,
        },
    );
    let live_key = PairKey {
        image: DomainCookie::scripted(native.domain, 42),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
        live_key,
        PrunedPairBase {
            base: 6,
            base_since: at,
            pruned_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    let due_key = PairKey {
        image: DomainCookie::scripted(native.domain, 43),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pairs.pair_targets.insert(
        due_key,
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
    assert!(
        !native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .contains_key(&gone_key),
        "the gone tombstone evicts first"
    );
    assert!(
        native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .contains_key(&live_key),
        "the live tombstone stays"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .get(&due_key)
            .map(|tomb| tomb.base),
        Some(3),
        "the incoming row keeps its exact tombstone"
    );
    assert_eq!(
        native.scene.coordinator.pair_prune_overflow_for_test(),
        1,
        "the eviction counts once"
    );
}

/// N2: the gone-first eviction scan is bounded per pass: a full
/// map of live tombstones costs at most one sweep bound of
/// liveness reads, then the incoming row folds.
#[test]
fn gone_first_eviction_scan_is_bounded_per_pass() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    const EXTRA: usize = 904;
    let total = EVER_ENUMERATED_SWEEP + EXTRA;
    native
        .scene
        .coordinator
        .set_pair_prune_cap_for_test(EVER_ENUMERATED_SWEEP);
    for i in 0..total {
        let pid = 500_000 + i as u32;
        native.scene.source.spawn(pid, 500);
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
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
    let due_key = PairKey {
        image: DomainCookie::scripted(native.domain, 43),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pairs.pair_targets.insert(
        due_key,
        PairTarget::Dropped {
            base: 3,
            base_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    let before = native.scene.source.gone_calls();
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    assert_eq!(
        native.scene.source.gone_calls() - before,
        EVER_ENUMERATED_SWEEP as u64,
        "the eviction scan stops at the sweep bound"
    );
    assert!(
        !native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .contains_key(&due_key),
        "with no gone tombstone found the incoming row folds"
    );
}

/// N2: a revival past a counted fold files a disclosed gap and
/// never re-credits: the refresh stages nothing now, and only
/// post-revival growth later.
#[test]
fn revival_past_a_counted_fold_files_a_gap_and_never_recredits() {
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
    assert_eq!(
        native.scene.coordinator.pair_prune_overflow_for_test(),
        1,
        "the incoming row folds past the live-blocked bound"
    );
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
        "refresh 7 past the fold stages nothing: {staged:?}"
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
            "the pair revived past a counted fold for absolute count range (3, 7] (4 unattributed calls); the folded base stays in the class aggregate and no pre-revival use is recorded"
                .to_string()
        ],
        "the revival files exactly the folded-base-excluded gap"
    );
    native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "later growth stages: {staged:?}");
    assert_eq!(staged[0].1, 3, "refresh 10 past 7 stages +3: {staged:?}");
    assert_eq!(staged[0].2, 7, "the staging rebases past 7: {staged:?}");
}

/// N2: folded-key memory is bounded: past the bound the oldest
/// live fold drops with a counted overflow, while remembered
/// folds still gap on revival.
#[test]
fn folded_key_memory_bounds_and_counts_its_overflow() {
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
        native.scene.coordinator.pair_prune_overflow_for_test(),
        3,
        "three folds past the live-blocked bound"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        1,
        "the oldest live fold drops with a counted overflow"
    );
    for (ticket, absolute) in [(42u64, 7u64), (43, 9)] {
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
