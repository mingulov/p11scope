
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
