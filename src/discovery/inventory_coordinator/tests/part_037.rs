
#[test]
fn a_system_scope_pool_exhaustion_aggregates_distinct_attempted_totals() {
    // Per-staging attempted totals vary, but the exhaustion
    // condition is one: distinct totals aggregate into a single
    // published gap reporting the largest attempted total, with
    // the deferred-scan count, instead of one gap row per total.
    // Filings accumulate silently; the settle disclosure retains
    // the row.
    let mut scene = CaptureScene::new(2);
    let coordinator = &mut scene.coordinator;
    coordinator.leader_exit.holder_pool.reset();
    assert!(coordinator.leader_exit.holder_pool.try_charge(60_000));
    assert!(!coordinator.leader_exit.holder_pool.try_charge(6_000));
    coordinator.record_holder_pool_exhaustion();
    coordinator.leader_exit.holder_pool.reset();
    assert!(coordinator.leader_exit.holder_pool.try_charge(60_000));
    assert!(!coordinator.leader_exit.holder_pool.try_charge(7_000));
    coordinator.record_holder_pool_exhaustion();
    coordinator.leader_exit.holder_pool.reset();
    assert!(coordinator.leader_exit.holder_pool.try_charge(60_000));
    assert!(!coordinator.leader_exit.holder_pool.try_charge(7_000));
    coordinator.record_holder_pool_exhaustion();
    coordinator.registry.publish();
    assert!(coordinator.registry.gaps().is_empty());
    coordinator.registry.stage_settled_aggregates();
    coordinator.registry.publish();
    let gaps = coordinator.registry.gaps();
    let exhausted: Vec<&RegistryGap> = gaps
        .iter()
        .filter(|gap| gap.subject == "holder scan pool exhausted")
        .collect();
    assert_eq!(
        exhausted.len(),
        1,
        "distinct totals aggregate into one gap: {gaps:?}"
    );
    assert_eq!(
        exhausted[0].budget,
        Some(crate::discovery::caller_registry::BudgetRefusal {
            resource: "holder_scan_units",
            limit: 65_536,
            requested: 67_000,
        }),
        "the aggregate reports the largest attempted total: {gaps:?}"
    );
    assert!(
        exhausted[0].reason.contains("3 scans deferred"),
        "the aggregate counts every deferred scan: {}",
        exhausted[0].reason
    );
}

#[test]
fn a_system_scope_absent_exit_retry_does_not_rescan_on_its_miss() {
    // A deferred exit retry that answers Absent keeps that answer
    // for its visit: when the live lookup then misses, the pass
    // must not re-run the scan it just answered (one scan per
    // staging per row). The staging after the retry spends exactly
    // one scan, so its 58 fresh rows resolve without filing the
    // pool-exhausted gap a second scan would force.
    agreeing(|| {
        let (mut native, _) = hot_pid_system_native(1100);
        // No exits stamped and no successor: every retry answers
        // Absent and every live lookup misses.
        native.read(hot_rows(&native, 0, 60));
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            60,
            "59 Absent rows plus the Deferred row wait"
        );
        native.drain();
        // One empty witness read decides the 59 Absent rows and
        // leaves only the Deferred row owed for the measured read.
        native.read(Vec::new());
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            1,
            "only the Deferred row waits for its retry"
        );
        // Publish earlier stagings so the measured read's filings
        // stand alone at publish level, where the exhaustion
        // aggregate lands.
        native.scene.coordinator.commit_batch(false).unwrap();
        let gaps_before = native.scene.coordinator.registry.gaps().len();
        native.read(hot_rows(&native, 60, 58));
        native.scene.coordinator.commit_batch(false).unwrap();
        assert!(
            !native.scene.coordinator.registry.gaps()[gaps_before..]
                .iter()
                .any(|gap| gap.subject == "holder scan pool exhausted"),
            "one scan per staging per row leaves the pool exact: {:?}",
            native.scene.coordinator.registry.gaps()
        );
        assert_eq!(no_live_caller(&native), Some(60));
    });
}

#[test]
fn a_system_scope_sighted_absent_exit_retry_spends_no_live_query() {
    // A sighted row whose exit retry answers Absent keeps its
    // read-time sighting: no live re-query is owed for it, so the
    // row settles on its sighting with exactly the read-time
    // queries spent.
    agreeing(|| {
        let (mut native, _) = hot_pid_system_native(1100);
        // No exits stamped: every exit scan answers Absent.
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            50,
            &mut || Some(400_000),
        );
        assert!(native.scene.coordinator.adapter.live_id(7).is_some());
        native.query_answer(7, 1600, CookieQuery::Exited);
        native.read(hot_rows(&native, 0, 60));
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            1,
            "the read defers exactly the row past the pool"
        );
        native.drain();
        native.witness(Vec::new());
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (60, 0, 0));
        assert_eq!(
            native
                .scene
                .coordinator
                .registry
                .witness_census()
                .unbound
                .get(&UnboundReason::CallerExited)
                .copied(),
            Some(60)
        );
        assert_eq!(
            native.cookies.queries, 60,
            "the Absent retry spends no live query"
        );
    });
}

#[test]
fn a_system_scope_exit_retry_deferred_again_keeps_its_attempt() {
    // An exit retry that defers past the pool a second time keeps
    // its owed attempt (never cleared, never decided): 120 hot
    // rows defer 61 retries, the next pass answers 59 and requeues
    // 2, and later passes finish every row on its own holder.
    agreeing(|| {
        let (mut native, holders) = hot_pid_system_native(1100);
        stamp_hot_exits(&mut native, 7, 120);
        native.read(hot_rows(&native, 0, 120));
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            61,
            "the read defers exactly the rows past the pool"
        );
        native.drain();
        native.witness(Vec::new());
        native.witness(Vec::new());
        native.witness(Vec::new());
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (120, 120, 0));
        assert_holders_edged(&native, &holders[..120]);
    });
}

#[test]
fn a_system_scope_sighted_retry_owed_row_holds_past_covering_decisions() {
    // A sighted row whose exit retry re-defers on queued hooks
    // holds while covered: the decision waits for the retry
    // instead of settling on the Exited sighting, and binds its
    // true holder once the hooks drain. The storm queues 182 hooks
    // so 5 still gate the pid when the covering read's own drain
    // stops (stopped witness stagings drain too).
    agreeing(|| {
        let (mut native, holders) = hot_pid_system_native(1100);
        stamp_hot_exits(&mut native, 7, 60);
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            50,
            &mut || Some(400_000),
        );
        assert!(native.scene.coordinator.adapter.live_id(7).is_some());
        native.query_answer(7, 1600, CookieQuery::Exited);
        // Two production-sized storm batches queue 182 hooks: the
        // first queues 141 past the pool, the second drains 59 and
        // queues 100 more past the spent pool.
        let storm: Vec<u64> = (0..200).map(|i| 200_000 + i).collect();
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            7,
            &storm,
        )));
        assert_eq!(
            native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test(),
            141,
            "the first storm batch queues 141 hooks past the pool"
        );
        let storm2: Vec<u64> = (0..100).map(|i| 300_000 + i).collect();
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            7,
            &storm2,
        )));
        assert_eq!(
            native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test(),
            182,
            "the second storm batch leaves 182 hooks queued"
        );
        // Terminal refresh: witness stagings drain from here on.
        native.scene.coordinator.stop.stopped = true;
        let row = hot_rows(&native, 59, 1).pop().unwrap();
        native.read(vec![row]);
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            1,
            "the gated row waits for its exit retry"
        );
        // The covering drain stamps 59 hooks and stops with 64
        // still queued; the row stays undecided without horizons.
        native.drain();
        assert_eq!(
            native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test(),
            64,
            "the drain stops intact with 64 hooks still queued"
        );
        // Horizons cover the row but its retry re-defers on the
        // queued hooks: it holds, never settling on its sighting.
        native.read(Vec::new());
        native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(
            bound_census(&native),
            (1, 0, 1),
            "the covered row holds for its exit retry"
        );
        // The next drain completes the hooks; the retry runs and
        // the row binds its true holder.
        native.drain();
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (1, 1, 0));
        assert_only_holder_edged(&native, holders[59]);
        assert_eq!(
            native.cookies.queries, 1,
            "one read-time query, none for the retries"
        );
    });
}

#[test]
fn a_system_scope_queued_hook_hold_files_no_budget_payload() {
    // A row held only by its pid's queued hooks waits on evidence,
    // not on a failed charge: its staging files the waiting gap
    // with no budget-overrun payload and no pool-exhausted gap.
    agreeing(|| {
        let mut scene = CaptureScene::new(2);
        scene
            .coordinator
            .begin_capture_coverage(CaptureScopeCoverage::System);
        let mut native = NativeScene::over(scene, 0);
        native.scene.attach_all(100, ScopeCustody::System);
        let _storm = admit_hot_pid(&mut native.scene, 7, 1100);
        let _gated = admit_hot_pid(&mut native.scene, 9, 1100);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.scene.coordinator.engine.inputs.scope = Scope::System;
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        // The gated pid's wide exit stamps while its stamps are complete.
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            9,
            &[100_000],
        )));
        // A storm for the hot pid defers its tail, and the gated
        // pid's small hook past the spent pool.
        let storm_hooks: Vec<u64> = (0..60).map(|i| 200_000 + i).collect();
        let at = native.stamps.tick();
        let mut storm = leader_exit_drain_many(native.domain, at, 7, &storm_hooks);
        let small = leader_exit_drain_many(native.domain, at, 9, &[1001]);
        storm.records.extend(small.records);
        native.stage(NativeBatch::Lifecycle(storm));
        // A witness staging with only the gated row: its resolve
        // holds on the queued hook while the fresh pool charges
        // nothing past it. Gaps apply at commit, so the per-staging
        // disclosure is read from the staged list.
        let staged_before = native
            .scene
            .coordinator
            .registry
            .staged_gaps_for_test()
            .len();
        let row = native.row(41, 1, 9, 1050, 0);
        native.read(vec![row]);
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            1,
            "the gated row waits for its hook"
        );
        let staged = native.scene.coordinator.registry.staged_gaps_for_test();
        let fresh = &staged[staged_before..];
        assert_eq!(
            fresh.len(),
            1,
            "the holding staging files exactly one gap: {fresh:?}"
        );
        assert_eq!(
            fresh[0].subject, "exit resolution waiting on queued hooks",
            "a queue-only hold names the wait: {fresh:?}"
        );
        assert_eq!(
            fresh[0].budget, None,
            "a queue-only hold carries no budget-overrun payload: {fresh:?}"
        );
    });
}

#[test]
fn a_system_scope_held_exit_decision_is_owed_and_retried_first() {
    // A covered exit decision that holds past the holder pool is
    // reported as owed continuation, and the held front retries
    // first on the next staging: even with 60 fresh hot rows
    // arriving, the front's reservation decides it while the new
    // rows defer behind it.
    agreeing(|| {
        let (mut native, holders) = hot_pid_system_native(1100);
        stamp_hot_exits(&mut native, 7, 120);
        native.read(hot_rows(&native, 0, 30));
        native.read(hot_rows(&native, 30, 30));
        native.read(Vec::new());
        let receipt = native.stage(native.stamps.drain(native.domain));
        assert_eq!(
            native.scene.coordinator.binder.pending_rows().count(),
            1,
            "the drain holds exactly the row past the pool"
        );
        assert!(
            receipt.decision_owed,
            "the holding staging reports its owed decision"
        );
        assert!(
            !receipt.resight_owed,
            "no re-sight attempt is owed beside the held decision"
        );
        // Sixty fresh hot rows arrive with the held front still
        // waiting: the front retries first and binds its holder,
        // while two fresh rows defer past its reservation.
        native.read(hot_rows(&native, 60, 60));
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            2,
            "the reservation holds two fresh rows for the front"
        );
        native.scene.coordinator.commit_batch(false).unwrap();
        assert_holders_edged(&native, &holders[..60]);
        let receipt = native.stage(native.stamps.drain(native.domain));
        assert!(
            !receipt.decision_owed,
            "no decision stays owed past the retry"
        );
    });
}

#[test]
fn a_system_scope_finish_conserves_a_held_exit_decision() {
    // The terminal finish conserves a held exit decision exactly:
    // the row files the named incomplete reason, nothing stays
    // pending, and every row is bound or unbound.
    agreeing(|| {
        let (mut native, _) = hot_pid_system_native(1100);
        stamp_hot_exits(&mut native, 7, 60);
        native.read(hot_rows(&native, 0, 30));
        native.read(hot_rows(&native, 30, 30));
        native.read(Vec::new());
        native.stage(native.stamps.drain(native.domain));
        assert_eq!(
            native.scene.coordinator.binder.pending_rows().count(),
            1,
            "the drain holds exactly the row past the pool"
        );
        let domain = native.domain;
        native.stage(NativeBatch::Finish { domain });
        native.scene.coordinator.commit_batch(false).unwrap();
        let census = native.scene.coordinator.registry.witness_census();
        assert_eq!(census.pending, 0);
        assert_eq!(
            census.unbound.get(&UnboundReason::EvidenceIncomplete),
            Some(&1),
            "the held row files the named incomplete reason"
        );
        let unbound: u64 = census.unbound.values().sum();
        assert_eq!(
            census.rows,
            census.bound + unbound,
            "every row is bound or unbound"
        );
    });
}

#[test]
fn a_system_scope_validator_hold_on_queued_hooks_files_no_budget_payload() {
    // The decide-time validator holds on queued hooks exactly like
    // the resolve path: its staging files the waiting gap with no
    // budget-overrun payload and no pool-exhausted gap, and the
    // hold clears with the hooks (no stale wait leaks into the
    // next staging). The row then correctly stays unbound past
    // the true exit its hook completes.
    agreeing(|| {
        let mut scene = CaptureScene::new(2);
        scene
            .coordinator
            .begin_capture_coverage(CaptureScopeCoverage::System);
        let mut native = NativeScene::over(scene, 0);
        native.scene.attach_all(100, ScopeCustody::System);
        let _storm = admit_hot_pid(&mut native.scene, 7, 1100);
        let gated = admit_hot_pid(&mut native.scene, 9, 1100);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.scene.coordinator.engine.inputs.scope = Scope::System;
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        // The gated pid's wide exit stamps while its stamps are
        // complete; the row snapshots the oldest holder.
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            9,
            &[100_000],
        )));
        let row = native.row(41, 1, 9, 1050, 0);
        native.read(vec![row]);
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            0,
            "the row snapshots against complete stamps"
        );
        // A storm for the hot pid defers its tail, and the gated
        // pid's small hook past the spent pool.
        let storm_hooks: Vec<u64> = (0..60).map(|i| 200_000 + i).collect();
        let at = native.stamps.tick();
        let mut storm = leader_exit_drain_many(native.domain, at, 7, &storm_hooks);
        let small = leader_exit_drain_many(native.domain, at, 9, &[1001]);
        storm.records.extend(small.records);
        native.stage(NativeBatch::Lifecycle(storm));
        // The next witness read covers the row while its hook
        // still queues: the validator holds with no charge spent.
        let staged_before = native
            .scene
            .coordinator
            .registry
            .staged_gaps_for_test()
            .len();
        native.read(Vec::new());
        assert_eq!(
            native.scene.coordinator.binder.pending_rows().count(),
            1,
            "the covered row holds for its queued hook"
        );
        let staged = native.scene.coordinator.registry.staged_gaps_for_test();
        let fresh = &staged[staged_before..];
        assert_eq!(
            fresh.len(),
            1,
            "the holding staging files exactly one gap: {fresh:?}"
        );
        assert_eq!(
            fresh[0].subject, "exit resolution waiting on queued hooks",
            "a validator hold names the wait: {fresh:?}"
        );
        assert_eq!(
            fresh[0].budget, None,
            "a validator hold carries no budget-overrun payload: {fresh:?}"
        );
        // The drain completes the small hook; the row lies past
        // the true exit and stays unbound, and no stale wait
        // leaks into the deciding staging (the delta is read
        // before the commit clears it).
        let staged_before = native
            .scene
            .coordinator
            .registry
            .staged_gaps_for_test()
            .len();
        native.drain();
        native.read(Vec::new());
        let staged = native.scene.coordinator.registry.staged_gaps_for_test();
        assert!(
            !staged[staged_before..]
                .iter()
                .any(|gap| gap.subject == "exit resolution waiting on queued hooks"),
            "no stale wait leaks past the drain: {:?}",
            &staged[staged_before..]
        );
        native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
        assert!(
            native
                .scene
                .coordinator
                .registry
                .edges()
                .all(|edge| edge.caller != gated[0] || edge.entry_count == 0),
            "the gated row edged nothing"
        );
    });
}

#[test]
fn a_system_scope_pool_charge_failure_keeps_its_budget_payload() {
    // A staging that actually spends past the holder-scan pool
    // files the pool-exhausted aggregate with its structured
    // budget, beside any queue-only wait. The payload reports the
    // actual attempted total: 59 hot scans spend 64,900 units, so
    // the 60th scan's attempt reaches 66,000 past the 65,536 pool.
    agreeing(|| {
        let (mut native, _) = hot_pid_system_native(1100);
        let storm: Vec<u64> = (0..70).map(|i| 200_000 + i).collect();
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            7,
            &storm,
        )));
        native.scene.coordinator.commit_batch(false).unwrap();
        // Settle through the real Finish arm before asserting the
        // disclosed aggregate row.
        let domain = native.domain;
        native.stage(NativeBatch::Finish { domain });
        native.scene.coordinator.commit_batch(false).unwrap();
        // The shared finish function (what every terminal tail
        // calls) discloses the settled aggregates.
        assert!(
            native
                .scene
                .coordinator
                .disclose_settled_aggregates_for_final()
        );
        native.scene.coordinator.commit_batch(false).unwrap();
        let gaps = native.scene.coordinator.registry.gaps();
        let exhausted: Vec<&RegistryGap> = gaps
            .iter()
            .filter(|gap| gap.subject == "holder scan pool exhausted")
            .collect();
        assert_eq!(
            exhausted.len(),
            1,
            "a charge failure files exactly one aggregate gap: {gaps:?}"
        );
        assert_eq!(
            exhausted[0].budget,
            Some(crate::discovery::caller_registry::BudgetRefusal {
                resource: "holder_scan_units",
                limit: 65_536,
                requested: 66_000,
            }),
            "the aggregate reports the actual attempted total: {gaps:?}"
        );
    });
}

#[test]
fn a_system_scope_reservation_hold_files_no_pool_exhaustion_gap() {
    // A staging whose ordinary scans waited only on the held
    // front's reservation files the reservation wait with no
    // budget-overrun payload, never the pool-exhausted gap: no
    // attempted total passed the pool.
    let mut scene = CaptureScene::new(2);
    let coordinator = &mut scene.coordinator;
    coordinator.leader_exit.holder_pool.reset();
    coordinator.leader_exit.holder_pool.set_reservation(1_100);
    assert!(coordinator.leader_exit.holder_pool.try_charge(64_436));
    assert!(!coordinator.leader_exit.holder_pool.try_charge(1_100));
    let staged_before = coordinator.registry.staged_gaps_for_test().len();
    coordinator.record_holder_pool_exhaustion();
    let staged = coordinator.registry.staged_gaps_for_test();
    let fresh = &staged[staged_before..];
    assert_eq!(
        fresh.len(),
        1,
        "the holding staging files exactly one gap: {fresh:?}"
    );
    assert_eq!(
        fresh[0].subject, "holder scans held for the front's reservation",
        "a reservation hold names the wait: {fresh:?}"
    );
    assert_eq!(
        fresh[0].budget, None,
        "a reservation hold carries no budget-overrun payload: {fresh:?}"
    );
    // A later staging without holds files nothing: no stale wait
    // leaks past the pool reset.
    coordinator.leader_exit.holder_pool.reset();
    let staged_before = coordinator.registry.staged_gaps_for_test().len();
    coordinator.record_holder_pool_exhaustion();
    let staged = coordinator.registry.staged_gaps_for_test();
    assert!(
        staged[staged_before..].is_empty(),
        "no stale wait leaks past the reset: {:?}",
        &staged[staged_before..]
    );
}

#[test]
fn a_system_scope_blinded_hook_drain_visits_charge_the_pool() {
    // Draining queued hooks of a pid blinded after they queued
    // still visits every entry: those visits charge the staging's
    // pool, so one fewer fresh hook stamps past them.
    agreeing(|| {
        let (mut native, _) = hot_pid_system_native(1100);
        let holders8 = admit_hot_pid(&mut native.scene, 8, 1100);
        native.scene.coordinator.commit_batch(false).unwrap();
        // A storm overflows the deferred queue and blinds pid 7
        // with 1,024 hooks still queued behind it.
        let storm: Vec<u64> = (0..1100).map(|i| 200_000 + i).collect();
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            7,
            &storm,
        )));
        // Sixty fresh hooks for pid 8 share their staging with the
        // blind drain: 58 stamp past its 1,024 visits, 2 defer.
        let fresh: Vec<u64> = (0..60).map(|i| 1_050 + i * 100).collect();
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            8,
            &fresh,
        )));
        let stamped = holders8
            .iter()
            .filter(|id| {
                native
                    .scene
                    .coordinator
                    .leader_exit.leader_exit_witness
                    .contains_key(id)
            })
            .count();
        assert_eq!(stamped, 58, "the blind drain's visits cost one fresh stamp");
    });
}

#[test]
fn a_system_scope_blind_drain_stops_intact_past_the_pool() {
    // Blind-hook visits stop the drain intact past the pool like
    // stamps: 59 queued hot hooks plus 965 queued hooks of a
    // pid blinded behind them drain 59 scans and exactly 577
    // visits (65,536 units) before stopping with 388 still queued;
    // the next drain completes them.
    agreeing(|| {
        let mut scene = CaptureScene::new(2);
        scene
            .coordinator
            .begin_capture_coverage(CaptureScopeCoverage::System);
        let mut native = NativeScene::over(scene, 0);
        native.scene.attach_all(100, ScopeCustody::System);
        let _hot = admit_hot_pid(&mut native.scene, 7, 1100);
        let _doomed = admit_hot_pid(&mut native.scene, 9, 1100);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.scene.coordinator.engine.inputs.scope = Scope::System;
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        // One batch queues 59 hot hooks, then 965 hooks of pid 9
        // before the queue overflows and blinds it.
        let at = native.stamps.tick();
        let mut storm = leader_exit_drain_many(native.domain, at, 7, &{
            (0..118).map(|i| 300_000 + i).collect::<Vec<_>>()
        });
        let doomed = leader_exit_drain_many(native.domain, at, 9, &{
            (0..1100).map(|i| 400_000 + i).collect::<Vec<_>>()
        });
        storm.records.extend(doomed.records);
        native.stage(NativeBatch::Lifecycle(storm));
        assert_eq!(
            native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test(),
            1_024,
            "59 hot hooks queue ahead of 965 hooks of the blinded pid"
        );
        assert!(
            native
                .scene
                .coordinator
                .registry
                .staged_gaps_for_test()
                .iter()
                .any(|gap| gap.subject == "deferred leader-exit hook dropped"
                    && gap.pid == Some(9)),
            "the overflow blinds pid 9"
        );
        // The next drain stamps the 59 hot hooks and drops exactly
        // 577 blind visits before stopping intact.
        native.drain();
        assert_eq!(
            native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test(),
            388,
            "the blind drain stops intact past the pool"
        );
        native.drain();
        assert_eq!(
            native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test(),
            0,
            "the next drain completes the blind visits"
        );
    });
}

#[test]
fn a_system_scope_deferred_drain_stops_intact_past_the_pool() {
    // A storm fed in production-sized batches queues faster than
    // the drain stamps: each staging stamps exactly what fits and
    // stops with its queue intact, so the queue grows by the
    // scripted 11 hooks per batch until the drain itself saturates.
    agreeing(|| {
        let (mut native, _) = hot_pid_system_native(1100);
        let mut queued = Vec::new();
        for batch in 0..7 {
            let hooks: Vec<u64> = (0..70).map(|i| 200_000 + batch * 1_000 + i).collect();
            let at = native.stamps.tick();
            native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
                native.domain,
                at,
                7,
                &hooks,
            )));
            queued.push(native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test());
        }
        assert_eq!(queued, [11, 22, 33, 44, 55, 66, 77]);
    });
}

#[test]
fn a_system_scope_hook_overflow_in_production_batches_blinds_only_its_pid() {
    // The 1,100-hook overflow fed the way production feeds it (256
    // records per quantum): the hot pid still blinds with the named
    // loss gap and its rows keep their live-miss gaps, while a
    // quiet control pid binds its own holder.
    agreeing(|| {
        let (mut native, _) = hot_pid_system_native(1100);
        native.scene.source.spawn(8, 600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[8].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            50,
            &mut || Some(200),
        );
        let control = native
            .scene
            .coordinator
            .adapter
            .live_id(8)
            .expect("control admitted");
        native.scene.project(8, 250);
        native.scene.source.kill(8);
        native.scene.coordinator.adapter.reconcile(
            &BTreeSet::new(),
            &mut |_| ImageAuthority::ScanPinned,
            500,
        );
        native.scene.coordinator.commit_batch(false).unwrap();
        for batch in 0..8 {
            let storm: Vec<u64> = (0..256).map(|i| 200_000 + batch * 1_000 + i).collect();
            let at = native.stamps.tick();
            native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
                native.domain,
                at,
                7,
                &storm,
            )));
        }
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            8,
            &[450],
        )));
        let endpoint = native.scene.delta.endpoints[0];
        let blinded =
            WitnessRow::scripted(native.domain, 41, 1, endpoint.object, endpoint.id, 7, 1025);
        let held = WitnessRow::scripted(native.domain, 42, 1, endpoint.object, endpoint.id, 8, 300);
        native.witness(vec![blinded, held]);
        assert_eq!(bound_census(&native), (2, 1, 0));
        assert_eq!(no_live_caller(&native), Some(1));
        assert_only_holder_edged(&native, control);
        let blinded_gap = native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .find(|gap| gap.subject == "deferred leader-exit hook dropped")
            .expect("the dropped hook files the named loss gap");
        assert_eq!(blinded_gap.pid, Some(7));
        assert_eq!(
            blinded_gap.budget,
            Some(crate::discovery::caller_registry::BudgetRefusal {
                resource: "deferred_exit_hooks",
                limit: 1024,
                requested: 1025,
            })
        );
    });
}

#[test]
fn a_system_scope_drain_visit_cost_holds_one_more_hook() {
    // Every drained hook visit charges its staging: after a storm
    // queues one hot hook and 464 single-holder hooks, the next
    // staging's drain spends the visits plus the scans, so 57 of
    // its 60 fresh hooks stamp and 3 defer.
    agreeing(|| {
        let (mut native, _) = hot_pid_system_native(1100);
        native.scene.source.spawn(9, 500);
        native.scene.coordinator.adapter.reconcile_detected(
            &[9].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            50,
            &mut || Some(1_000),
        );
        assert!(native.scene.coordinator.adapter.live_id(9).is_some());
        native.scene.project(9, 1_010);
        native.scene.source.kill(9);
        native.scene.coordinator.adapter.reconcile(
            &BTreeSet::new(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000,
        );
        native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(native.scene.coordinator.adapter.proven_count(9), 1);
        // Sixty hot hooks spend the pool; the 1,100 single-holder
        // hooks behind them stamp 636 and queue 464.
        let at = native.stamps.tick();
        let mut storm = leader_exit_drain_many(native.domain, at, 7, &{
            (0..60).map(|i| 200_000 + i).collect::<Vec<_>>()
        });
        let small = leader_exit_drain_many(native.domain, at, 9, &{
            (0..1100).map(|i| 300_000 + i).collect::<Vec<_>>()
        });
        storm.records.extend(small.records);
        native.stage(NativeBatch::Lifecycle(storm));
        assert_eq!(
            native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test(),
            465,
            "the storm queues one hot hook and 464 small hooks"
        );
        // Sixty fresh hot hooks share their staging with that
        // drain: 57 stamp past its visits, 3 defer.
        let fresh: Vec<u64> = (0..60).map(|i| 400_000 + i).collect();
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            7,
            &fresh,
        )));
        assert_eq!(
            native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test(),
            3,
            "the drain's visit cost holds one more fresh hook"
        );
    });
}
