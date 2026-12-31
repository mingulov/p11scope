// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

/// A newcomer admitted provider-free owes one prompt re-verification: a
/// first scan proves no absence for a just-born process — it may load a
/// provider milliseconds after the scan (the metrics-under-forks scene:
/// the first tick's admission scan lands ~12 ms after birth, the load
/// ~15 ms). Without the re-verify the provider-free view waits for the
/// poll cursor, which walks ascending pids a few per round and never
/// reaches a high-pid newcomer within its life. The re-verify rides as a
/// look (nothing happened, but a scan may show more) with an expedited
/// frame, so the rescan lands inside a short life. It marks no poll and
/// flips no queued cause.
#[test]
fn provider_free_admission_queues_look_reverify_and_frame() {
    let mut engine = Engine::empty();
    // The test process maps no provider: its admission scan is complete
    // and provider-free.
    let me = std::process::id();
    engine
        .scheduler
        .set_tick_quantum_ns_for_test(3_600_000_000_000);
    engine.scheduler.begin_deep_scan_tick(Some(1_000_000));
    let max_scan_pids = engine.turnover.max_scan_pids;
    let (new_views, failed, _) = engine.admit_inventory_new_views(
        vec![me],
        &AdmissionLedger::Free {
            backlog: BTreeSet::new(),
        },
        max_scan_pids,
        &mut || Some(1_000_000u64),
    );
    let staged = new_views
        .iter()
        .find(|(view, _, _)| view.pid() == me)
        .expect("the admission staged the live pid");
    assert!(
        staged.1.is_empty(),
        "the test process stays provider-free: {:?}",
        staged.1.iter().map(|module| &module.path).collect::<Vec<_>>()
    );
    assert!(
        failed.contains(&me),
        "the owed re-verify survives completion like any rescan debt: {failed:?}"
    );
    assert_eq!(
        engine.refresh_queue.get(&me).map(|request| request.asked_by),
        Some(AskedBy::Look),
        "a provider-free admission owes one prompt re-verification"
    );
    assert!(
        !engine.turnover.settle_poll(me),
        "the re-verify marks no poll"
    );
    assert!(
        engine.take_learned_frame(),
        "the re-verify owes an expedited frame"
    );
}

/// Counterexample: an admission that found a provider queues no
/// re-verification — its loader hooks (or attach plan) already cover
/// future loads — and neither does a failed scan of a dead pid.
#[test]
fn provider_bearing_and_failed_admissions_queue_no_reverify() {
    let mut fixture = DiscoveryLifecycleFixture::start();
    fixture.load();
    let child = fixture.child.pid();
    let mut engine = Engine::empty();
    engine
        .scheduler
        .set_tick_quantum_ns_for_test(3_600_000_000_000);
    engine.scheduler.begin_deep_scan_tick(Some(1_000_000));
    let max_scan_pids = engine.turnover.max_scan_pids;
    let dead_pid = u32::MAX;
    let (new_views, failed, _) = engine.admit_inventory_new_views(
        vec![child, dead_pid],
        &AdmissionLedger::Free {
            backlog: BTreeSet::new(),
        },
        max_scan_pids,
        &mut || Some(1_000_000u64),
    );
    let staged = new_views
        .iter()
        .find(|(view, _, _)| view.pid() == child)
        .expect("the admission staged the loaded child");
    assert!(
        !staged.1.is_empty(),
        "the loaded child really bears a provider"
    );
    assert!(
        engine
            .refresh_queue
            .get(&child)
            .map(|request| request.asked_by)
            != Some(AskedBy::Look),
        "a provider-bearing admission owes no look re-verify"
    );
    assert!(
        !engine.take_learned_frame(),
        "no expedited frame without a re-verify"
    );
    assert!(
        failed.contains(&dead_pid),
        "the dead pid stays failed: {failed:?}"
    );
    assert!(
        engine.refresh_queue.get(&dead_pid).is_none(),
        "a failed scan owes no re-verify"
    );
}
