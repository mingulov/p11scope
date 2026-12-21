
use super::*;
use std::collections::BTreeSet;

/// The reconciliation cadence: ordinary passes serve queued and rotated
/// work; every second over-cap pass runs the bounded maps slice instead,
/// so owned processes waiting on evictions settle within the guard.
#[test]
fn cadence_is_ordinary_until_every_second_over_cap_pass() {
    let mut scheduler = DiscoveryScheduler::new();
    let cadences: Vec<InventoryCadence> = (0..8).map(|_| scheduler.begin_over_cap_pass()).collect();
    assert_eq!(
        cadences,
        [
            InventoryCadence::Ordinary,
            InventoryCadence::Reconcile,
            InventoryCadence::Ordinary,
            InventoryCadence::Reconcile,
            InventoryCadence::Ordinary,
            InventoryCadence::Reconcile,
            InventoryCadence::Ordinary,
            InventoryCadence::Reconcile,
        ]
    );
    assert_eq!(scheduler.over_cap_passes(), 8);
}

/// Ordinary rotation serves the lowest unscanned pids first; admitted
/// pids join the excluded set, so successive passes walk the whole set.
#[test]
fn rotation_window_serves_lowest_unknowns_first() {
    let pids = [1, 2, 3, 4, 5];
    let exclude: BTreeSet<u32> = [2].into_iter().collect();
    assert_eq!(
        DiscoveryScheduler::rotation_window(&pids, &exclude, 2),
        vec![1, 3]
    );
}

/// The rotation window never returns an excluded pid: retained views and
/// pending refresh pids are never displaced by speculative rotation.
#[test]
fn rotation_window_never_returns_excluded_pids() {
    let pids = [1, 2, 3];
    let exclude: BTreeSet<u32> = [1, 2, 3].into_iter().collect();
    assert!(DiscoveryScheduler::rotation_window(&pids, &exclude, 2).is_empty());
    let exclude: BTreeSet<u32> = [2].into_iter().collect();
    let window = DiscoveryScheduler::rotation_window(&pids, &exclude, 10);
    assert_eq!(window, vec![1, 3]);
    assert!(window.iter().all(|pid| !exclude.contains(pid)));
}

/// Zero free slots select nothing, with or without unscanned pids.
#[test]
fn rotation_window_zero_slots_is_empty() {
    let pids = [1, 2, 3];
    let exclude = BTreeSet::new();
    assert!(DiscoveryScheduler::rotation_window(&pids, &exclude, 0).is_empty());
}

/// Lane-A P2a: the admission window serves pending-request newcomers
/// before rotation candidates, with cursor fairness inside each class.
#[test]
fn pending_requests_sort_before_rotation_candidates() {
    let scheduler = DiscoveryScheduler::new();
    let pending: BTreeSet<u32> = [7, 3].into_iter().collect();
    assert_eq!(
        scheduler.new_view_order_pending_first(&[1, 3, 5, 7, 9], &pending),
        vec![3, 7, 1, 5, 9]
    );
    // No pending: identical to the plain rotation order.
    assert_eq!(
        scheduler.new_view_order_pending_first(&[1, 3, 5], &BTreeSet::new()),
        scheduler.new_view_order(&[1, 3, 5])
    );
    // The cursor rotates inside each class independently.
    let mut rotated = DiscoveryScheduler::new();
    rotated.note_new_view_attempt(5);
    assert_eq!(
        rotated.new_view_order_pending_first(&[1, 3, 5, 7, 9], &pending),
        vec![7, 3, 9, 1, 5]
    );
}

/// A mapping first seen this pass admits ahead of backlog: with 2,000
/// backlog processes and one newcomer, one admission tick puts the
/// newcomer first while the backlog keeps backlog-cursor order behind
/// it. Scarce ticks classify pending by request recency instead (see
/// `scarce_window_pending_newcomers_first` and the engine's
/// waiter-settle test).
#[test]
fn newcomer_mapping_admitted_before_backlog() {
    let batch = MAX_NEW_VIEWS_PER_TICK;
    let share = MAX_NEWCOMER_ADMISSIONS_PER_TICK;
    let backlog: Vec<u32> = (1..=2000).collect();
    let newcomer = 1_000_000u32;
    let mut pids = backlog.clone();
    pids.push(newcomer);
    let newcomers: BTreeSet<u32> = BTreeSet::from([newcomer]);

    let mut scheduler = DiscoveryScheduler::new();
    let (admitted, deferred) =
        scheduler.new_view_window_newcomers_first(&pids, &newcomers, batch, share);
    assert_eq!(admitted.len(), batch);
    assert_eq!(
        admitted[0], newcomer,
        "the newcomer joins the first admitted batch"
    );
    let baseline = scheduler.backlog_order(&backlog);
    assert_eq!(
        &admitted[1..],
        &baseline[..batch - 1],
        "backlog order is otherwise unchanged"
    );
    assert_eq!(
        deferred,
        baseline[batch - 1..],
        "deferred backlog keeps rotation order"
    );
}

/// With no backlog, a free tick keeps exactly today's rotation order:
/// the window is the plain newcomer order, admitted plus deferred.
/// Scarce ticks classify pending by request recency instead.
#[test]
fn free_tick_without_backlog_keeps_rotation_order() {
    let batch = MAX_NEW_VIEWS_PER_TICK;
    let share = MAX_NEWCOMER_ADMISSIONS_PER_TICK;
    let pids: Vec<u32> = (1..=100).collect();
    let newcomers: BTreeSet<u32> = pids.iter().copied().collect();
    let mut scheduler = DiscoveryScheduler::new();
    let (admitted, deferred) =
        scheduler.new_view_window_newcomers_first(&pids, &newcomers, batch, share);
    assert_eq!(admitted.len(), batch);
    assert_eq!(admitted[0], 1, "rotation still leads with the lowest pid");
    let window: Vec<u32> = admitted.into_iter().chain(deferred).collect();
    assert_eq!(
        window,
        scheduler.new_view_order(&pids),
        "no backlog means exactly today's order"
    );
}

/// Newcomers cannot starve the backlog: 50 ticks each adding one
/// newcomer still admit every backlog entry within
/// `ceil(2000 / batch) + 50` ticks. Each tick's newcomer set holds only
/// that tick's arrival — a deferred newcomer is marked and rejoins as
/// backlog next tick, exactly as the engine's arrival marks behave.
/// A coarse guard: one newcomer per tick drains even with the share at
/// the full batch; the per-tick share bound itself is pinned by
/// `newcomer_share_bounded_per_tick_under_flood`.
#[test]
fn backlog_not_starved_by_newcomers() {
    let batch = MAX_NEW_VIEWS_PER_TICK;
    let share = MAX_NEWCOMER_ADMISSIONS_PER_TICK;
    let mut scheduler = DiscoveryScheduler::new();
    let mut remaining: BTreeSet<u32> = (1..=2000).collect();
    let bound = 2000usize.div_ceil(batch) + 50;
    let mut tick = 0usize;
    loop {
        tick += 1;
        assert!(
            tick <= bound,
            "backlog still unadmitted after {bound} ticks: {} left",
            remaining.len()
        );
        if tick <= 50 {
            remaining.insert(1_000_000 + tick as u32);
        }
        let pids: Vec<u32> = remaining.iter().copied().collect();
        let newcomers: BTreeSet<u32> = if tick <= 50 {
            BTreeSet::from([1_000_000 + tick as u32])
        } else {
            BTreeSet::new()
        };
        let (admitted, _) =
            scheduler.new_view_window_newcomers_first(&pids, &newcomers, batch, share);
        assert!(
            !admitted.is_empty(),
            "tick {tick}: a non-empty queue admits nothing"
        );
        for pid in &admitted {
            if newcomers.contains(pid) {
                scheduler.note_newcomer_attempt(*pid);
            } else {
                scheduler.note_backlog_attempt(*pid);
            }
            remaining.remove(pid);
        }
        if remaining.iter().all(|pid| *pid > 1_000_000) {
            break;
        }
    }
    assert!(
        tick <= bound,
        "every backlog entry admits within {bound} ticks, took {tick}"
    );
}

/// The newcomer share is bounded per tick under flood: with 100 fresh
/// newcomers per tick, the first tick splits the batch evenly and the
/// backlog still drains at the guaranteed half-batch rate.
#[test]
fn newcomer_share_bounded_per_tick_under_flood() {
    let batch = MAX_NEW_VIEWS_PER_TICK;
    let share = MAX_NEWCOMER_ADMISSIONS_PER_TICK;
    assert_eq!(share * 2, batch, "the share is half the batch");
    let mut scheduler = DiscoveryScheduler::new();
    let mut remaining: BTreeSet<u32> = (1..=2000).collect();
    for fresh in 0..100 {
        remaining.insert(1_000_000 + fresh);
    }
    let pids: Vec<u32> = remaining.iter().copied().collect();
    let newcomers: BTreeSet<u32> = (1_000_000..1_000_100).collect();
    let (admitted, _) = scheduler.new_view_window_newcomers_first(&pids, &newcomers, batch, share);
    let fresh_admitted = admitted
        .iter()
        .filter(|pid| newcomers.contains(pid))
        .count();
    assert_eq!(
        fresh_admitted, share,
        "the first tick splits the batch: {admitted:?}"
    );
    for pid in &admitted {
        if newcomers.contains(pid) {
            scheduler.note_newcomer_attempt(*pid);
        } else {
            scheduler.note_backlog_attempt(*pid);
        }
        remaining.remove(pid);
    }
    // The flood continues; deferred newcomers rejoin as marked backlog.
    let mut tick = 1usize;
    let mut arrival = 1_000_100u32;
    while remaining.iter().any(|pid| *pid <= 2000) {
        tick += 1;
        assert!(
            tick <= 2000,
            "backlog still unadmitted after {tick} ticks under flood"
        );
        let mut fresh_set = BTreeSet::new();
        for _ in 0..100 {
            remaining.insert(arrival);
            fresh_set.insert(arrival);
            arrival += 1;
        }
        let pids: Vec<u32> = remaining.iter().copied().collect();
        let (admitted, _) =
            scheduler.new_view_window_newcomers_first(&pids, &fresh_set, batch, share);
        for pid in &admitted {
            if fresh_set.contains(pid) {
                scheduler.note_newcomer_attempt(*pid);
            } else {
                scheduler.note_backlog_attempt(*pid);
            }
            remaining.remove(pid);
        }
    }
    assert!(
        tick <= 2000usize.div_ceil(share),
        "backlog drains at the guaranteed half-batch rate: {tick} ticks"
    );
}

/// A fairness checkpoint covers every H1 accounting cursor: after
/// polling rounds, reconcile passes, scan attempts and a deep-scan
/// tick, restoring returns each observable cursor and the alternation
/// to its checkpoint, while a real admission fact (cooling cleared)
/// survives the restore.
#[test]
fn fairness_checkpoint_restores_h1_accounting_but_keeps_admission_facts() {
    let mut scheduler = DiscoveryScheduler::new();
    scheduler.note_new_view_attempt(7);
    scheduler.note_retained_view_attempt(3);
    scheduler.advance_poll_cursor(11);
    scheduler.advance_cursor(13);
    scheduler.note_backlog_attempt(5);
    scheduler.note_enumeration(&BTreeSet::from([2, 4, 6]));
    for _ in 0..3 {
        scheduler.begin_under_cap_tick();
    }
    scheduler.begin_over_cap_pass();
    let checkpoint = scheduler.fairness_checkpoint();
    let order_before = scheduler.new_view_order(&[5, 7, 9]);
    let retained_before = scheduler.retained_view_order(&[1, 3, 5]);
    let alternation_before = scheduler.newcomers_first(true, true);
    let backlog_before = scheduler.backlog_order(&[1, 5, 9]);
    let newcomers_before = scheduler.newcomers_in(&[2, 3, 4]);
    scheduler.begin_under_cap_tick();
    scheduler.begin_over_cap_pass();
    scheduler.begin_deep_scan_tick(Some(1_000));
    scheduler.note_new_view_attempt(9);
    scheduler.note_retained_view_attempt(5);
    scheduler.advance_poll_cursor(17);
    scheduler.advance_cursor(19);
    scheduler.note_backlog_attempt(9);
    scheduler.note_enumeration(&BTreeSet::from([8, 10]));
    scheduler.note_evicted(21);
    assert_ne!(scheduler.new_view_order(&[5, 7, 9]), order_before);
    assert_ne!(scheduler.backlog_order(&[1, 5, 9]), backlog_before);
    scheduler.note_admitted(21);
    scheduler.note_evicted(23);
    scheduler.restore_fairness(checkpoint);
    assert_eq!(scheduler.new_view_order(&[5, 7, 9]), order_before);
    assert_eq!(scheduler.retained_view_order(&[1, 3, 5]), retained_before);
    assert_eq!(scheduler.newcomers_first(true, true), alternation_before);
    assert_eq!(scheduler.backlog_order(&[1, 5, 9]), backlog_before);
    assert_eq!(scheduler.newcomers_in(&[2, 3, 4]), newcomers_before);
    assert_eq!(scheduler.under_cap_ticks_for_test(), 3);
    assert_eq!(scheduler.over_cap_passes(), 1);
    assert_eq!(scheduler.cursor_for_test(), Some(13));
    assert!(!scheduler.cooling_down(21));
    assert!(!scheduler.is_stale(21));
    assert!(scheduler.cooling_down(23));
    assert!(scheduler.is_stale(23));
}

/// The backlog-owed debt survives a pressure checkpoint: a tick that
/// attempted a newcomer but no backlog while backlog waited owes the
/// next lead to backlog, and a service pass in between must not consume
/// or clear that debt.
#[test]
fn fairness_checkpoint_restores_the_backlog_debt_ledger() {
    let batch = MAX_NEW_VIEWS_PER_TICK;
    let share = MAX_NEWCOMER_ADMISSIONS_PER_TICK;
    let mut scheduler = DiscoveryScheduler::new();
    let pids = [1, 2, 1_000_000];
    let newcomers = BTreeSet::from([1_000_000]);
    // Tick 1 opens with backlog waiting; only the newcomer is attempted.
    let (admitted, _) = scheduler.new_view_window_newcomers_first(&pids, &newcomers, batch, share);
    assert_eq!(admitted[0], 1_000_000, "the first tick leads newcomer");
    scheduler.note_newcomer_attempt(1_000_000);
    assert!(
        !scheduler.backlog_owed_for_test(),
        "the debt settles at the next window, not at the attempt"
    );
    // A pressure service pass runs its own window and attempts, then the
    // checkpoint puts the ledger back: the debt is still pending.
    let checkpoint = scheduler.fairness_checkpoint();
    let (pressure_admitted, _) =
        scheduler.new_view_window_newcomers_first(&pids, &newcomers, batch, share);
    assert_eq!(
        pressure_admitted[0], 1,
        "the pressure window itself leads backlog (debt honored inside)"
    );
    scheduler.note_backlog_attempt(1);
    scheduler.note_enumeration(&BTreeSet::from([7, 8, 9]));
    scheduler.restore_fairness(checkpoint);
    assert!(
        !scheduler.backlog_owed_for_test(),
        "the restore returns the still-pending debt, not the serviced one"
    );
    // The next ordinary window honors the restored debt.
    let (admitted, _) = scheduler.new_view_window_newcomers_first(&pids, &newcomers, batch, share);
    assert!(
        scheduler.backlog_owed_for_test(),
        "the restored ledger raises the debt at the next window"
    );
    assert_eq!(admitted[0], 1, "the owed tick leads backlog");
    // Servicing the backlog repays it: the tick after leads newcomer.
    scheduler.note_backlog_attempt(1);
    let (admitted, _) = scheduler.new_view_window_newcomers_first(&pids, &newcomers, batch, share);
    assert!(
        !scheduler.backlog_owed_for_test(),
        "a backlog attempt repays the debt"
    );
    assert_eq!(admitted[0], 1_000_000, "the repaid tick leads newcomer");
}

/// Newcomer classification reads the previous enumeration, not arrival
/// marks: long runners deferred by an over-cap pass were enumerated
/// before, so they are backlog even with no mark ever set. Each tick
/// replaces the set, bounding it by the live scope.
#[test]
fn newcomers_are_candidates_absent_from_the_previous_enumeration() {
    let mut scheduler = DiscoveryScheduler::new();
    assert_eq!(
        scheduler.newcomers_in(&[1, 2, 3]),
        BTreeSet::from([1, 2, 3]),
        "before the first enumeration everything is first-observed"
    );
    scheduler.note_enumeration(&BTreeSet::from([1, 2, 3]));
    assert!(
        scheduler.newcomers_in(&[1, 2, 3]).is_empty(),
        "an unchanged enumeration has no newcomers"
    );
    assert_eq!(
        scheduler.newcomers_in(&[2, 3, 4]),
        BTreeSet::from([4]),
        "only the truly absent pid is a newcomer"
    );
    scheduler.note_enumeration(&BTreeSet::from([2, 3, 4]));
    assert!(
        scheduler.newcomers_in(&[2, 3, 4]).is_empty(),
        "replacement (not growth) bounds the set by the live scope"
    );
}

/// The reconcile slice starts after the cursor and wraps past the end,
/// so successive sweeps cover successive slices of the enumerated set.
#[test]
fn slice_rotation_starts_after_the_cursor_and_wraps() {
    let pids = [10, 20, 30, 40];
    assert_eq!(
        DiscoveryScheduler::rotated_after(&pids, None),
        vec![10, 20, 30, 40]
    );
    assert_eq!(
        DiscoveryScheduler::rotated_after(&pids, Some(20)),
        vec![30, 40, 10, 20]
    );
    assert_eq!(
        DiscoveryScheduler::rotated_after(&pids, Some(40)),
        vec![10, 20, 30, 40]
    );
}

/// A cursor for a departed pid still anchors the slice: the sweep
/// resumes after it instead of restarting or stalling.
#[test]
fn slice_rotation_tolerates_a_dead_cursor() {
    let pids = [10, 20, 30];
    assert_eq!(
        DiscoveryScheduler::rotated_after(&pids, Some(99)),
        vec![10, 20, 30]
    );
    assert_eq!(
        DiscoveryScheduler::rotated_after(&pids, Some(15)),
        vec![20, 30, 10]
    );
    assert!(DiscoveryScheduler::rotated_after(&[], Some(15)).is_empty());
}

/// Evicted pids cool down for exactly the configured sweeps: recorded
/// at the current sweep, ineligible until the sequence advances past
/// the cooldown, then eligible again — but still fairness-stale until
/// re-admission, so they sort behind never-evicted pids instead of
/// churning back ahead of them. Ordinary passes never advance the
/// sweep count, so only reconcile passes age the cooldown.
#[test]
fn eviction_cooldown_expires_after_configured_sweeps() {
    let mut scheduler = DiscoveryScheduler::new();
    scheduler.set_cooldown_sweeps_for_test(2);
    for _ in 0..2 {
        scheduler.begin_over_cap_pass();
    }
    assert_eq!(scheduler.reconcile_sweeps_for_test(), 1);
    scheduler.note_evicted(7);
    assert!(scheduler.cooling_down(7));
    assert!(scheduler.is_stale(7));
    assert_eq!(scheduler.cooling_for_test(), vec![7]);
    assert_eq!(scheduler.cooling_len(), 1);
    scheduler.begin_over_cap_pass();
    assert!(scheduler.cooling_down(7), "ordinary passes age nothing");
    for _ in 0..2 {
        scheduler.begin_over_cap_pass();
    }
    assert_eq!(scheduler.reconcile_sweeps_for_test(), 2);
    assert!(
        scheduler.cooling_down(7),
        "one elapsed sweep is still cooling"
    );
    for _ in 0..2 {
        scheduler.begin_over_cap_pass();
    }
    assert_eq!(scheduler.reconcile_sweeps_for_test(), 3);
    assert!(
        !scheduler.cooling_down(7),
        "two elapsed sweeps rejoin selection"
    );
    assert!(
        scheduler.is_stale(7),
        "rejoining selection does not clear fairness staleness"
    );
    assert!(scheduler.cooling_for_test().is_empty());
    scheduler.note_admitted(7);
    assert!(!scheduler.is_stale(7), "re-admission clears staleness");
}

/// The staleness map stays bounded by the live enumerated set: entries
/// for departed pids prune on every tick, so a long churning capture
/// cannot grow it past the live scope — while live evictees stay
/// sticky-stale no matter how many sweeps elapse.
#[test]
fn stale_entries_prune_to_the_live_enumerated_set() {
    let mut scheduler = DiscoveryScheduler::new();
    scheduler.set_cooldown_sweeps_for_test(1);
    for _ in 0..4 {
        scheduler.begin_over_cap_pass();
    }
    for pid in 100..140 {
        scheduler.note_evicted(pid);
    }
    assert_eq!(scheduler.cooling_len(), 40);
    for _ in 0..4 {
        scheduler.begin_over_cap_pass();
    }
    assert!(scheduler.cooling_for_test().is_empty());
    assert_eq!(scheduler.cooling_len(), 0);
    assert!(
        scheduler.is_stale(100),
        "sweeps age the window, never the staleness"
    );
    assert_eq!(scheduler.stale_pids().len(), 40);
    let enumerated: BTreeSet<u32> = [100, 101].into_iter().collect();
    scheduler.prune_stale_to_enumerated(&enumerated);
    assert_eq!(scheduler.stale_pids(), vec![100, 101]);
    assert!(!scheduler.is_stale(102), "departed pids prune away");
}

/// Outside a tick there is no deep-scan deadline; inside one the phase
/// stops exactly at the quantum. A failed clock at either end stops
/// the phase rather than running it unbounded.
#[test]
fn tick_deadline_bounds_only_the_installed_phase() {
    let mut scheduler = DiscoveryScheduler::new();
    assert!(!scheduler.tick_expired(Some(1_000)));
    scheduler.set_tick_quantum_ns_for_test(100);
    scheduler.begin_deep_scan_tick(Some(1_000));
    assert!(!scheduler.tick_expired(Some(1_000)));
    assert!(!scheduler.tick_expired(Some(1_099)));
    assert!(scheduler.tick_expired(Some(1_100)));
    assert!(scheduler.tick_expired(None), "no clock, no unbounded phase");
    scheduler.begin_deep_scan_tick(None);
    assert!(
        scheduler.tick_expired(Some(u64::MAX)),
        "a clock failure at install defers the whole phase"
    );
}

#[test]
fn retained_attempt_cursor_rotates_wraps_and_survives_departure() {
    let mut scheduler = DiscoveryScheduler::new();
    assert_eq!(scheduler.retained_view_order(&[0, 2, 4]), [0, 2, 4]);
    scheduler.note_retained_view_attempt(0);
    assert_eq!(scheduler.retained_view_order(&[0, 2, 4]), [2, 4, 0]);
    scheduler.note_retained_view_attempt(2);
    assert_eq!(scheduler.retained_view_order(&[0, 4]), [4, 0]);
    scheduler.note_retained_view_attempt(4);
    assert_eq!(scheduler.retained_view_order(&[0, 2, 4]), [0, 2, 4]);
    assert!(scheduler.retained_view_order(&[]).is_empty());
}

#[test]
fn ready_scan_classes_alternate_after_the_first_actual_attempt() {
    let mut scheduler = DiscoveryScheduler::new();
    scheduler.begin_deep_scan_tick(Some(0));
    assert!(!scheduler.newcomers_first(true, true));
    scheduler.note_retained_view_attempt(1);
    scheduler.note_new_view_attempt(10);
    scheduler.begin_deep_scan_tick(Some(0));
    assert!(scheduler.newcomers_first(true, true));
    scheduler.note_new_view_attempt(10);
    scheduler.note_retained_view_attempt(2);
    scheduler.begin_deep_scan_tick(Some(0));
    assert!(!scheduler.newcomers_first(true, true));
    assert!(scheduler.newcomers_first(false, true));
    assert!(!scheduler.newcomers_first(true, false));
    assert!(!scheduler.newcomers_first(false, false));
}

#[test]
fn expired_ticks_preserve_attempt_cursor_and_class_turn() {
    let mut scheduler = DiscoveryScheduler::new();
    scheduler.note_retained_view_attempt(1);
    scheduler.set_tick_quantum_ns_for_test(0);
    for now in [Some(0), None] {
        scheduler.begin_deep_scan_tick(now);
        assert!(scheduler.tick_expired(now));
        assert_eq!(scheduler.retained_view_order(&[1, 2]), [2, 1]);
        assert!(scheduler.newcomers_first(true, true));
    }
    scheduler.set_tick_quantum_ns_for_test(1);
    scheduler.begin_deep_scan_tick(Some(0));
    assert!(!scheduler.tick_expired(Some(0)));
    scheduler.note_new_view_attempt(10);
    scheduler.begin_deep_scan_tick(Some(0));
    assert!(!scheduler.newcomers_first(true, true));
}

/// Under-cap ticks poll every fourth, on their own cadence, and the
/// poll cursor round-robins queueing past the last queued pid.
#[test]
fn under_cap_ticks_poll_every_fourth_in_poll_cursor_order() {
    let mut scheduler = DiscoveryScheduler::new();
    assert!(!scheduler.begin_under_cap_tick());
    assert!(!scheduler.begin_under_cap_tick());
    assert!(!scheduler.begin_under_cap_tick());
    assert!(scheduler.begin_under_cap_tick());
    assert!(!scheduler.begin_under_cap_tick());
    assert_eq!(scheduler.poll_order(&[10, 20, 30]), vec![10, 20, 30]);
    scheduler.advance_poll_cursor(20);
    assert_eq!(scheduler.poll_order(&[10, 20, 30]), vec![30, 10, 20]);
}

/// The exploration bound is exact small arithmetic: nothing unscanned
/// needs no frames, no rotation capacity is infinite rather than zero,
/// and anything else rounds up to whole sweeps times the cadence.
#[test]
fn exploration_bound_frames_round_up_whole_sweeps() {
    assert_eq!(DiscoveryScheduler::exploration_bound_frames(0, 8), 0);
    assert_eq!(DiscoveryScheduler::exploration_bound_frames(5, 0), u64::MAX);
    assert_eq!(DiscoveryScheduler::exploration_bound_frames(1, 8), 2);
    assert_eq!(DiscoveryScheduler::exploration_bound_frames(8, 8), 2);
    assert_eq!(DiscoveryScheduler::exploration_bound_frames(9, 8), 4);
    assert_eq!(
        DiscoveryScheduler::exploration_bound_frames(44, 8),
        12,
        "six sweeps at the two-frame cadence"
    );
}

/// M6 killer: with no backlog, 40 unmarked newcomers against the
/// production batch admit all 40, not just the newcomer share. The
/// `.max(batch - backlog.len())` term lets fresh fill slots the
/// backlog cannot use; removing it admits only 32.
#[test]
fn batch_64_no_backlog_40_newcomers_all_admit() {
    let batch = MAX_NEW_VIEWS_PER_TICK;
    let share = MAX_NEWCOMER_ADMISSIONS_PER_TICK;
    assert_eq!(batch, 64);
    assert_eq!(share, 32);
    let pids: Vec<u32> = (1..=40).collect();
    let newcomers: BTreeSet<u32> = pids.iter().copied().collect();
    let mut scheduler = DiscoveryScheduler::new();
    let (admitted, deferred) =
        scheduler.new_view_window_newcomers_first(&pids, &newcomers, batch, share);
    assert_eq!(
        admitted.len(),
        40,
        "all 40 newcomers admit with no backlog: {admitted:?}"
    );
    assert!(deferred.is_empty());
}

/// The newcomer share is literally half the batch under flood: 100 fresh
/// plus 100 backlog against the production batch admit exactly 32 fresh.
/// Pinned literally (not via the share constant) so a constant change
/// fails behaviorally, not just via the constant assertion.
#[test]
fn newcomer_share_bounded_per_tick_literal_32() {
    let batch = MAX_NEW_VIEWS_PER_TICK;
    let share = MAX_NEWCOMER_ADMISSIONS_PER_TICK;
    assert_eq!(batch, 64);
    assert_eq!(share, 32);
    let backlog: Vec<u32> = (1..=100).collect();
    let fresh: Vec<u32> = (1_000_000..1_000_100).collect();
    let mut pids = backlog.clone();
    pids.extend(fresh.iter().copied());
    pids.sort_unstable();
    let newcomers: BTreeSet<u32> = fresh.into_iter().collect();
    let mut scheduler = DiscoveryScheduler::new();
    let (admitted, _) = scheduler.new_view_window_newcomers_first(&pids, &newcomers, batch, share);
    let fresh_admitted = admitted
        .iter()
        .filter(|pid| newcomers.contains(pid))
        .count();
    assert_eq!(
        fresh_admitted, 32,
        "fresh takes literally half the batch: {admitted:?}"
    );
    assert_eq!(admitted.len(), 64);
}

/// A failed newcomer retries behind untried backlog: the next free
/// window sinks the previous tick's newcomer attempts to the end of
/// the backlog rotation (stable inside each part). Without the sink
/// the failed pid — backlog next tick, never seen by the backlog
/// cursor — retries ahead of untried backlog on every bounded tick.
#[test]
fn failed_newcomer_attempts_sink_behind_untried_backlog() {
    let mut scheduler = DiscoveryScheduler::new();
    // Tick 1: both pids are newcomers; the bounded batch admits the
    // lower one and the attempt fails (never recorded as backlog).
    let (admitted, _) = scheduler.new_view_window_newcomers_first(
        &[7, 9],
        &BTreeSet::from([7, 9]),
        1,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![7]);
    scheduler.note_newcomer_attempt(7);
    // Tick 2: both are backlog now; the untried pid admits first.
    let (admitted, deferred) = scheduler.new_view_window_newcomers_first(
        &[7, 9],
        &BTreeSet::new(),
        1,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(
        admitted,
        vec![9],
        "the failed newcomer retries behind untried backlog"
    );
    assert_eq!(deferred, vec![7]);
    scheduler.note_backlog_attempt(9);
    // Tick 3: the sink lasts exactly one tick; the failed pid retries.
    let (admitted, _) = scheduler.new_view_window_newcomers_first(
        &[7],
        &BTreeSet::new(),
        1,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![7], "the failed pid retries third");
}

/// The fairness checkpoint covers the per-tick newcomer-attempt sets:
/// a pressure service pass that opens its own window and attempts a
/// newcomer must not change which pids ordinary backlog rotation
/// sinks afterwards.
#[test]
fn fairness_checkpoint_restores_the_newcomer_attempt_sets() {
    let mut scheduler = DiscoveryScheduler::new();
    let pids = [7, 9];
    let newcomers = BTreeSet::from([7, 9]);
    // Tick 1 admits the lower newcomer and attempts it.
    let (admitted, _) = scheduler.new_view_window_newcomers_first(&pids, &newcomers, 1, 1);
    assert_eq!(admitted, vec![7]);
    scheduler.note_newcomer_attempt(7);
    // A pressure service pass runs its own window — rotating the
    // attempt sets — and attempts the other newcomer.
    let checkpoint = scheduler.fairness_checkpoint();
    let (pressure_admitted, _) = scheduler.new_view_window_newcomers_first(&pids, &newcomers, 1, 1);
    assert_eq!(pressure_admitted, vec![9]);
    scheduler.note_newcomer_attempt(9);
    scheduler.restore_fairness(checkpoint);
    // The next ordinary window sinks the restored tick's attempt (7),
    // not the service pass's (9).
    let (admitted, _) = scheduler.new_view_window_newcomers_first(&pids, &BTreeSet::new(), 1, 1);
    assert_eq!(
        admitted,
        vec![9],
        "the restored ledger sinks the ordinary attempt"
    );
}

/// At a 1-pid batch with both classes waiting, the owed flag chooses
/// the single slot: the newcomer takes it when nothing is owed, the
/// waiting backlog pid takes the owed tick, and the repaid tick
/// returns to the newcomer. Without the choice the flood takes every
/// tick and the owed lead has no backlog slot to lead with.
#[test]
fn batch_1_owed_flag_alternates_the_single_slot() {
    let mut scheduler = DiscoveryScheduler::new();
    let (admitted, _) = scheduler.new_view_window_newcomers_first(
        &[1, 1000],
        &BTreeSet::from([1000]),
        1,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![1000]);
    scheduler.note_newcomer_attempt(1000);
    let (admitted, _) = scheduler.new_view_window_newcomers_first(
        &[1, 1001],
        &BTreeSet::from([1001]),
        1,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![1], "the owed tick serves the backlog pid");
    scheduler.note_backlog_attempt(1);
    let (admitted, _) = scheduler.new_view_window_newcomers_first(
        &[1002],
        &BTreeSet::from([1002]),
        1,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![1002]);
}

/// Small batches under sustained flood still serve the backlog: at
/// batch 1, 2 and 4 with a full batch of fresh arrivals per tick, the
/// lone backlog pid is attempted within two ticks. The newcomer share
/// leaves a backlog slot below the production batch; at batch 1 the
/// owed flag alternates the single slot.
#[test]
fn small_batch_sustained_flood_still_serves_backlog() {
    for batch in [1usize, 2, 4] {
        let mut scheduler = DiscoveryScheduler::new();
        let mut remaining: BTreeSet<u32> = BTreeSet::from([1]);
        let mut arrival = 1_000u32;
        let mut served = None;
        for tick in 1..=10 {
            let mut fresh = BTreeSet::new();
            for _ in 0..batch {
                remaining.insert(arrival);
                fresh.insert(arrival);
                arrival += 1;
            }
            let pids: Vec<u32> = remaining.iter().copied().collect();
            let (admitted, _) = scheduler.new_view_window_newcomers_first(
                &pids,
                &fresh,
                batch,
                MAX_NEWCOMER_ADMISSIONS_PER_TICK,
            );
            for pid in &admitted {
                if fresh.contains(pid) {
                    scheduler.note_newcomer_attempt(*pid);
                } else {
                    scheduler.note_backlog_attempt(*pid);
                }
                remaining.remove(pid);
                if *pid == 1 && served.is_none() {
                    served = Some(tick);
                }
            }
        }
        let expected = if batch == 1 { 2 } else { 1 };
        assert_eq!(
            served,
            Some(expected),
            "batch {batch}: the lone backlog pid serves on tick {expected}"
        );
    }
}

/// Without fresh pending, the scarce window keeps exactly today's
/// pending-first order: pending backlog rotated after the newcomer
/// cursor, then rotation candidates rotated after it too. Attempts
/// park the newcomer cursor, as today.
#[test]
fn scarce_window_without_fresh_keeps_pending_first_order() {
    let mut scheduler = DiscoveryScheduler::new();
    scheduler.note_new_view_attempt(5);
    let (admitted, deferred) = scheduler.scarce_window_pending_newcomers_first(
        &[],
        &[1, 3, 7],
        &[2, 9],
        MAX_NEW_VIEWS_PER_TICK,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![7, 1, 3, 9, 2]);
    assert!(deferred.is_empty());
    scheduler.note_scarce_backlog_attempt(7);
    let (admitted, _) = scheduler.scarce_window_pending_newcomers_first(
        &[],
        &[1, 3, 7],
        &[2, 9],
        MAX_NEW_VIEWS_PER_TICK,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![1, 3, 7, 9, 2]);
}

/// Scarce pending newcomers take the window first up to the share;
/// pending backlog fills the rest up to the batch, and rotation
/// candidates append after both pending classes, outside the
/// share/owed ledger; the admitted window interleaves the two pending
/// classes newcomer-first.
#[test]
fn scarce_window_serves_pending_newcomers_first_within_share() {
    let batch = MAX_NEW_VIEWS_PER_TICK;
    let share = MAX_NEWCOMER_ADMISSIONS_PER_TICK;
    let fresh: Vec<u32> = (1_000_000..1_000_040).collect();
    let backlog: Vec<u32> = (1..=100).collect();
    let rotation: Vec<u32> = (200..=209).collect();
    let mut scheduler = DiscoveryScheduler::new();
    let (admitted, deferred) =
        scheduler.scarce_window_pending_newcomers_first(&fresh, &backlog, &rotation, batch, share);
    assert_eq!(admitted.len(), batch);
    let fresh_admitted = admitted.iter().filter(|pid| **pid >= 1_000_000).count();
    assert_eq!(fresh_admitted, share, "fresh takes exactly its share");
    assert_eq!(admitted[0], 1_000_000, "the window leads newcomer");
    assert!(
        admitted.iter().all(|pid| *pid <= 100 || *pid >= 1_000_000),
        "rotation waits behind pending backlog: {admitted:?}"
    );
    let pending_tail: Vec<u32> = (33..=100).collect();
    let rotation_all: Vec<u32> = (200..=209).collect();
    assert_eq!(deferred.len(), 8 + pending_tail.len() + rotation_all.len());
    assert_eq!(&deferred[8..8 + pending_tail.len()], &pending_tail[..]);
    assert_eq!(&deferred[8 + pending_tail.len()..], &rotation_all[..]);
}

/// The scarce window honors the owed lead: a tick that attempts only
/// fresh while backlog waits repays with a backlog-first window next,
/// and the repaid tick leads newcomer again.
#[test]
fn scarce_window_owed_tick_leads_with_pending_backlog() {
    let mut scheduler = DiscoveryScheduler::new();
    let (admitted, _) = scheduler.scarce_window_pending_newcomers_first(
        &[1_000_000],
        &[1],
        &[],
        MAX_NEW_VIEWS_PER_TICK,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![1_000_000, 1]);
    scheduler.note_newcomer_attempt(1_000_000);
    let (admitted, _) = scheduler.scarce_window_pending_newcomers_first(
        &[1_000_001],
        &[1],
        &[],
        MAX_NEW_VIEWS_PER_TICK,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(
        admitted,
        vec![1, 1_000_001],
        "the owed tick leads with pending backlog"
    );
    scheduler.note_scarce_backlog_attempt(1);
    let (admitted, _) = scheduler.scarce_window_pending_newcomers_first(
        &[1_000_002],
        &[2],
        &[],
        MAX_NEW_VIEWS_PER_TICK,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![1_000_002, 2]);
}

/// At a 1-pid scarce batch with fresh and backlog waiting, the owed
/// flag chooses the single slot, exactly like the free window.
/// Rotation candidates append after both pending classes outside the
/// share/owed ledger, so with no pending backlog they still wait
/// behind fresh on the repaid tick.
#[test]
fn scarce_window_batch_1_owed_flag_chooses_the_class() {
    let mut scheduler = DiscoveryScheduler::new();
    let (admitted, _) = scheduler.scarce_window_pending_newcomers_first(
        &[1_000_000],
        &[1],
        &[2],
        1,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![1_000_000]);
    scheduler.note_newcomer_attempt(1_000_000);
    let (admitted, _) = scheduler.scarce_window_pending_newcomers_first(
        &[1_000_001],
        &[1],
        &[2],
        1,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![1], "the owed tick serves pending backlog");
    scheduler.note_scarce_backlog_attempt(1);
    let (admitted, deferred) = scheduler.scarce_window_pending_newcomers_first(
        &[1_000_002],
        &[],
        &[2],
        1,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![1_000_002]);
    assert_eq!(deferred, vec![2]);
}

/// Bare scarce rotation attempts never record in the owed ledger: a
/// rotation-only tick still reads as attempting no classified pid,
/// so the failed-newcomer sink survives for the retry instead of
/// rotating the rotation pid in. Recording the rotation attempt
/// classified would set `tick_attempted_any` and rotate the sink
/// out from under the retry.
#[test]
fn bare_rotation_attempt_leaves_the_owed_ledger_alone() {
    let mut scheduler = DiscoveryScheduler::new();
    // Tick 1: a fresh attempt with backlog waiting raises the debt
    // and parks tick 1's newcomer in the sink.
    let (admitted, _) = scheduler.scarce_window_pending_newcomers_first(
        &[1_000_000],
        &[1],
        &[],
        MAX_NEW_VIEWS_PER_TICK,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![1_000_000, 1]);
    scheduler.note_newcomer_attempt(1_000_000);
    // Tick 2: a rotation-only window with a bare rotation attempt.
    let (admitted, _) = scheduler.scarce_window_pending_newcomers_first(
        &[],
        &[],
        &[2],
        MAX_NEW_VIEWS_PER_TICK,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![2]);
    assert!(
        scheduler.backlog_owed_for_test(),
        "tick 1's fresh attempt raised the debt"
    );
    scheduler.note_new_view_attempt(2);
    assert!(
        !scheduler.tick_attempted_any_for_test(),
        "a bare rotation attempt never sets tick_attempted_any"
    );
    // Tick 3 opens: no backlog waited on the rotation-only tick, so
    // the debt clears — but the sink still holds tick 1's newcomer,
    // not the rotation pid.
    let (admitted, _) = scheduler.scarce_window_pending_newcomers_first(
        &[1_000_001],
        &[1],
        &[],
        MAX_NEW_VIEWS_PER_TICK,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    assert_eq!(admitted, vec![1_000_001, 1]);
    assert!(
        !scheduler.backlog_owed_for_test(),
        "no backlog waited on the rotation-only tick, so the debt clears"
    );
    assert_eq!(
        scheduler.last_newcomer_attempts_for_test(),
        BTreeSet::from([1_000_000]),
        "the bare attempt kept the sink for the retry"
    );
}

/// The tick-start pair tracks the previous tick: each deep-scan tick
/// shifts last into previous. A failed clock installs `None` and the
/// next tick reads no previous start (backlog, never fresh, without
/// clock evidence).
#[test]
fn tick_start_pair_tracks_the_previous_tick() {
    let mut scheduler = DiscoveryScheduler::new();
    assert_eq!(scheduler.prev_tick_start_ns(), None);
    scheduler.begin_deep_scan_tick(Some(100));
    assert_eq!(scheduler.prev_tick_start_ns(), None);
    scheduler.begin_deep_scan_tick(Some(150));
    assert_eq!(scheduler.prev_tick_start_ns(), Some(100));
    scheduler.begin_deep_scan_tick(None);
    assert_eq!(scheduler.prev_tick_start_ns(), Some(150));
    scheduler.begin_deep_scan_tick(Some(200));
    assert_eq!(
        scheduler.prev_tick_start_ns(),
        None,
        "a failed clock leaves the next tick without a previous start"
    );
}

/// The fairness checkpoint covers the tick-start pair: a pressure
/// service pass runs its own deep-scan tick and must not shift scarce
/// newcomer classification afterwards.
#[test]
fn fairness_checkpoint_restores_the_tick_start_pair() {
    let mut scheduler = DiscoveryScheduler::new();
    scheduler.begin_deep_scan_tick(Some(100));
    scheduler.begin_deep_scan_tick(Some(150));
    assert_eq!(scheduler.prev_tick_start_ns(), Some(100));
    let checkpoint = scheduler.fairness_checkpoint();
    scheduler.begin_deep_scan_tick(Some(200));
    assert_eq!(scheduler.prev_tick_start_ns(), Some(150));
    scheduler.restore_fairness(checkpoint);
    assert_eq!(
        scheduler.prev_tick_start_ns(),
        Some(100),
        "the restore returns the pre-service previous tick"
    );
}

/// Sustained flood exceeding the per-tick attempts: `k` attempts per
/// tick but `k + 1` arrivals per tick, deferred arrivals rejoining as
/// backlog next tick. Every original backlog entry must be attempted,
/// oldest (lowest pid) first, within a bound; returns the measured
/// last-attempt tick and whether all served in order. Concatenating
/// fresh ahead of backlog instead of interleaving would attempt only
/// newcomers forever and strand every original.
fn opus_flood(k: usize, originals: u32, ticks_max: usize) -> (usize, bool) {
    let batch = MAX_NEW_VIEWS_PER_TICK;
    let share = MAX_NEWCOMER_ADMISSIONS_PER_TICK;
    let mut scheduler = DiscoveryScheduler::new();
    let mut remaining: BTreeSet<u32> = (1..=originals).collect();
    let mut arrival = 1_000_000u32;
    let mut served_order = Vec::new();
    let mut last = 0usize;
    for tick in 1..=ticks_max {
        let mut fresh = BTreeSet::new();
        for _ in 0..=k {
            remaining.insert(arrival);
            fresh.insert(arrival);
            arrival += 1;
        }
        let pids: Vec<u32> = remaining.iter().copied().collect();
        let (admitted, _) = scheduler.new_view_window_newcomers_first(&pids, &fresh, batch, share);
        for pid in admitted.iter().take(k) {
            if fresh.contains(pid) {
                scheduler.note_newcomer_attempt(*pid);
            } else {
                scheduler.note_backlog_attempt(*pid);
            }
            remaining.remove(pid);
            if *pid <= originals {
                served_order.push(*pid);
                last = tick;
            }
        }
        if !remaining.iter().any(|pid| *pid <= originals) {
            break;
        }
    }
    let all = !remaining.iter().any(|pid| *pid <= originals);
    let ordered = served_order.windows(2).all(|w| w[0] < w[1]);
    eprintln!(
        "SCHED-P1 k={k} originals={originals} all_served={all} last_tick={last} oldest_first={ordered}"
    );
    (last, all && ordered)
}

/// The sustained-flood bound, pinned per attempt rate: at one attempt
/// per tick the owed flag alternates the lead and 200 originals serve
/// within 401 ticks; at two or three attempts the interleave serves
/// one backlog pid per tick; at eight it serves four per tick.
#[test]
fn opus_p1_sustained_flood_bounds() {
    let (t1, ok1) = opus_flood(1, 200, 2000);
    let (t2, ok2) = opus_flood(2, 200, 2000);
    let (t3, ok3) = opus_flood(3, 200, 2000);
    let (t8, ok8) = opus_flood(8, 200, 2000);
    assert!(ok1 && ok2 && ok3 && ok8);
    assert!(t1 <= 2 * 200 + 1, "k=1 bound {t1}");
    assert!(t2 <= 200 + 1, "k=2 bound {t2}");
    assert!(t3 <= 200 + 1, "k=3 bound {t3}");
    assert!(t8 <= 200 / 4 + 1, "k=8 bound {t8}");
}

/// r4 S1: on a scarce window no rotation candidate precedes a
/// pending newcomer (ruling order: pending newcomers, pending backlog,
/// rotation).
#[test]
fn opus_r4_scarce_rotation_never_precedes_pending() {
    let mut s = DiscoveryScheduler::new();
    let rotation: Vec<u32> = (1..=200).collect();
    let (admitted, _) = s.scarce_window_pending_newcomers_first(
        &[1000, 1001, 1002],
        &[],
        &rotation,
        MAX_NEW_VIEWS_PER_TICK,
        MAX_NEWCOMER_ADMISSIONS_PER_TICK,
    );
    eprintln!("SCHED-S1 head={:?}", &admitted[..8]);
    let last_pending = admitted.iter().rposition(|p| *p >= 1000).unwrap();
    let first_rotation = admitted.iter().position(|p| *p < 1000).unwrap();
    assert!(
        last_pending < first_rotation,
        "rotation precedes pending: {:?}",
        &admitted[..8]
    );
}

/// r4 S2: a 40-pid fresh pending burst with rotation present and
/// no pending backlog keeps every pending pid ahead of rotation.
#[test]
fn opus_r4_scarce_burst_over_share_all_pending_first() {
    let mut s = DiscoveryScheduler::new();
    let fresh: Vec<u32> = (1000..1040).collect();
    let rotation: Vec<u32> = (1..=200).collect();
    let (admitted, deferred) =
        s.scarce_window_pending_newcomers_first(&fresh, &[], &rotation, 64, 32);
    let fresh_admitted = admitted.iter().filter(|p| **p >= 1000).count();
    eprintln!(
        "SCHED-S2 fresh_admitted={fresh_admitted} deferred_fresh={}",
        deferred.iter().filter(|p| **p >= 1000).count()
    );
    assert_eq!(fresh_admitted, 40);
}

/// r4 S3: rotation-only backlog class must not take the owed lead
/// ahead of a pending newcomer.
#[test]
fn opus_r4_scarce_owed_lead_with_only_rotation() {
    let mut s = DiscoveryScheduler::new();
    let rotation: Vec<u32> = (1..=200).collect();
    let (a1, _) = s.scarce_window_pending_newcomers_first(&[1000], &[], &rotation, 64, 32);
    s.note_newcomer_attempt(a1[0]);
    let (a2, _) = s.scarce_window_pending_newcomers_first(&[1001], &[], &rotation, 64, 32);
    eprintln!("SCHED-S3 tick1={:?} tick2={:?}", &a1[..3], &a2[..3]);
    assert_eq!(
        a2[0], 1001,
        "a rotation candidate took the owed lead ahead of a pending newcomer"
    );
}

/// r4 S4: the failed-newcomer sink survives a zero-attempt window.
/// A tick that attempts nothing (an expired quantum before the first
/// scan) must not rotate the newcomer-attempt sets and lose the sink.
#[test]
fn opus_r4_sink_survives_zero_attempt_window() {
    let mut s = DiscoveryScheduler::new();
    let (a, _) = s.new_view_window_newcomers_first(&[7, 9], &BTreeSet::from([7, 9]), 1, 32);
    assert_eq!(a, vec![7]);
    s.note_newcomer_attempt(7);
    let (a, _) = s.new_view_window_newcomers_first(&[7, 9], &BTreeSet::new(), 1, 32);
    assert_eq!(a, vec![9]);
    // Nothing attempted (quantum expired before the first scan).
    let (a, _) = s.new_view_window_newcomers_first(&[7, 9], &BTreeSet::new(), 1, 32);
    eprintln!("SCHED-S4 after_zero_attempt_window={a:?}");
    assert_eq!(
        a,
        vec![9],
        "the failed-newcomer sink survives a zero-attempt window"
    );
}
