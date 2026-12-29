
#[test]
fn a_system_scope_zero_holder_drain_visit_charges_one_unit() {
    // A queued hook whose holders all folded still pays for its
    // drain visit: the stamp scan finds no holders, but the visit
    // costs exactly one unit of its staging's pool.
    agreeing(|| {
        let mut scene = CaptureScene::new(2);
        scene
            .coordinator
            .begin_capture_coverage(CaptureScopeCoverage::System);
        let mut native = NativeScene::over(scene, 0);
        native.scene.attach_all(100, ScopeCustody::System);
        let _storm = admit_hot_pid(&mut native.scene, 7, 1100);
        let doomed = admit_hot_pid(&mut native.scene, 9, 1100);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.scene.coordinator.engine.inputs.scope = Scope::System;
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        // Fifty-nine hot hooks spend the pool; pid 9's hook
        // queues behind them.
        let hot: Vec<u64> = (0..59).map(|i| 200_000 + i).collect();
        let at = native.stamps.tick();
        let mut storm = leader_exit_drain_many(native.domain, at, 7, &hot);
        let small = leader_exit_drain_many(native.domain, at, 9, &[1001]);
        storm.records.extend(small.records);
        native.stage(NativeBatch::Lifecycle(storm));
        assert_eq!(
            native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test(),
            1,
            "pid 9's hook queues past the spent pool"
        );
        // Folds pace by design (INV-2): drive passes until every
        // holder has folded, then the visit finds no holders left.
        native.scene.coordinator.note_rendered_callers(&doomed);
        let mut retired_total = 0u64;
        for _ in 0..8 {
            let receipt = native.scene.coordinator.retire_rendered_callers(600, None);
            retired_total += receipt.retired;
            if native.scene.coordinator.rendered_len_for_test() == 0 {
                break;
            }
        }
        assert_eq!(
            native.scene.coordinator.rendered_len_for_test(),
            0,
            "every holder folds before the drain"
        );
        assert_eq!(retired_total, 1100, "all 1100 holders folded");
        assert_eq!(
            native.scene.coordinator.adapter.proven_count(9),
            0,
            "no holder survives the fold"
        );
        native.drain();
        assert_eq!(
            native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test(),
            0,
            "the zero-holder hook drains"
        );
        assert_eq!(
            native.scene.coordinator.leader_exit.holder_pool.spent_for_test(),
            1,
            "the zero-holder visit costs exactly one unit"
        );
    });
}

#[test]
fn a_system_scope_fold_remainder_stays_carried_for_the_next_pass() {
    // Paced-fold twin: one pass retires only part of the 1100
    // holders, and the remainder stays carried — retired plus
    // carried still sums to every noted holder, and later passes
    // complete the fold with nothing left behind.
    agreeing(|| {
        let mut scene = CaptureScene::new(2);
        scene
            .coordinator
            .begin_capture_coverage(CaptureScopeCoverage::System);
        let mut native = NativeScene::over(scene, 0);
        native.scene.attach_all(100, ScopeCustody::System);
        let doomed = admit_hot_pid(&mut native.scene, 9, 1100);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.scene.coordinator.engine.inputs.scope = Scope::System;
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        native.scene.coordinator.note_rendered_callers(&doomed);
        let first = native.scene.coordinator.retire_rendered_callers(600, None);
        assert!(
            first.retired > 0 && first.retired < 1100,
            "one pass folds part of the holders, not all: {}",
            first.retired
        );
        let carried = native.scene.coordinator.rendered_len_for_test();
        assert!(carried > 0, "the unreached remainder stays carried");
        assert_eq!(
            first.retired as usize + carried,
            1100,
            "the remainder is carried, not lost"
        );
        assert!(
            native.scene.coordinator.adapter.proven_count(9) > 0,
            "carried holders still prove"
        );
        let mut retired_total = first.retired;
        for _ in 0..8 {
            if native.scene.coordinator.rendered_len_for_test() == 0 {
                break;
            }
            let receipt = native.scene.coordinator.retire_rendered_callers(600, None);
            retired_total += receipt.retired;
        }
        assert_eq!(retired_total, 1100, "later passes complete the fold");
        assert_eq!(
            native.scene.coordinator.adapter.proven_count(9),
            0,
            "no holder survives the fold"
        );
        let quiet = native.scene.coordinator.retire_rendered_callers(600, None);
        assert_eq!(quiet.retired, 0, "nothing left to fold");
    });
}

#[test]
fn a_system_scope_witness_staging_drains_queued_exit_hooks() {
    // Once stopped, queued exit hooks drain on witness stagings
    // too, not only on lifecycle drains: after a storm queues 11
    // hooks, a witness-only terminal refresh stamps them and the
    // row resolves against the drained stamps with no owed attempt
    // left.
    agreeing(|| {
        let (mut native, _) = hot_pid_system_native(1100);
        let hooks: Vec<u64> = (0..70).map(|i| 1_050 + i * 100).collect();
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            7,
            &hooks,
        )));
        assert_eq!(
            native.scene.coordinator.leader_exit.leader_exit_witness.len(),
            59,
            "the storm stamps exactly the hooks inside the pool"
        );
        // Terminal refresh: witness-only from here on.
        native.scene.coordinator.stop.stopped = true;
        let row = hot_rows(&native, 65, 1).pop().unwrap();
        native.read(vec![row]);
        assert_eq!(
            native.scene.coordinator.leader_exit.leader_exit_witness.len(),
            70,
            "the witness staging drains the queued hooks"
        );
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            0,
            "the row resolves against the drained stamps"
        );
    });
}

#[test]
fn a_cgroup_scope_retained_row_stays_unbound() {
    // PID-scope-only fallback under cgroup scope: only the engine
    // scope differs from the bound twin (production cgroup batches
    // carry CgroupHeld custody, which also withholds the fallback).
    let (mut native, caller) = watched_native();
    std::fs::write(native.scene._dir.path().join("cgroup.procs"), b"").unwrap();
    native.scene.coordinator.engine.inputs.scope = crate::scope::cgroup(native.scene._dir.path()).unwrap();
    native.scene.source.kill(7);
    let observed: BTreeSet<u32> = BTreeSet::new();
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
    );
    assert_eq!(events.len(), 1);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    let row = native.row(41, 1, 7, 400, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(census.bound, 0);
    assert_eq!(census.unbound.get(&UnboundReason::NoLiveCaller), Some(&1));
    assert!(
        !matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
        "{:?}",
        native.scene.coverage(caller)
    );
}

#[test]
fn a_pid_row_read_without_custody_stays_unbound() {
    // The fallback needs held custody (or a clean exit proof): a link
    // acquired after the original exited may name a reused pid, so a
    // row read under PidLost keeps its live-miss gap.
    let (mut native, _) = watched_native();
    native.scene.source.kill(7);
    let observed: BTreeSet<u32> = BTreeSet::new();
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
    );
    assert_eq!(events.len(), 1);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    let row = native.row(41, 1, 7, 400, 0);
    let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, vec![row]) else {
        unreachable!("the scripted read constructs a witness batch");
    };
    batch.custody = ScopeCustody::PidLost {
        at_ns: 450,
        reason: "scripted custody loss".into(),
    };
    native.stage(NativeBatch::Witness(batch));
    native.drain();
    native.stage(native.stamps.read(native.domain, Vec::new()));
    native.scene.coordinator.commit_batch(false).unwrap();
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(census.bound, 0);
    assert_eq!(census.unbound.get(&UnboundReason::NoLiveCaller), Some(&1));
}

#[test]
fn a_pid_retained_row_with_incomparable_exit_clocks_stays_unbound() {
    // Without comparable exit clocks the exec/loss horizons cannot be
    // ordered against the admission, so the fallback stays off.
    let (mut native, _) = watched_native();
    native.scene.coordinator.leader_exit.exit_clocks_comparable = false;
    native.scene.source.kill(7);
    let observed: BTreeSet<u32> = BTreeSet::new();
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
    );
    assert_eq!(events.len(), 1);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    let row = native.row(41, 1, 7, 400, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(census.bound, 0);
    assert_eq!(census.unbound.get(&UnboundReason::NoLiveCaller), Some(&1));
}

#[test]
fn a_pid_exited_batch_binds_the_retained_row() {
    // Real PID capture coverage with a clean exit proof: the caller was
    // admitted at 50 and exited (observed at 500); its row at 400 falls
    // inside the retired lifetime with unambiguous retained identity,
    // and the witness batch carries the exit proof, so it binds.
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Pid(
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ));
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::PidHeld);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.source.kill(7);
    let observed: BTreeSet<u32> = BTreeSet::new();
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
    );
    assert_eq!(events.len(), 1);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    let row = native.row(41, 1, 7, 400, 0);
    let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, vec![row]) else {
        unreachable!("the scripted read constructs a witness batch");
    };
    batch.custody = ScopeCustody::PidExited {
        at_ns: 500,
        proof: crate::attach::capture::OriginalPidExit::scripted(
            native.domain,
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ),
    };
    native.stage(NativeBatch::Witness(batch));
    native.drain();
    native.stage(native.stamps.read(native.domain, Vec::new()));
    native.scene.coordinator.commit_batch(false).unwrap();
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!((census.rows, census.bound, census.pending), (1, 1, 0));
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert!(edge.entry_count > 0, "the bound row counts");
}

#[test]
fn a_recorded_reuse_without_an_admitted_successor_leaves_the_coordinator_row_unbound() {
    // The pid turns over between passes (the pin dies while the pid
    // names a live process) but the successor admission fails on the
    // caller budget: one retained holder with an in-lifetime row, yet
    // the recorded reuse voids it.
    let (mut native, _) = watched_native();
    native.scene.coordinator.adapter.set_max_callers(1);
    native.scene.source.kill(7);
    native.scene.source.spawn(7, 600);
    let observed: BTreeSet<u32> = BTreeSet::from([7]);
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
    );
    // Two refusals: the post-reuse re-admission plus the observed
    // sweep, both over budget.
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|event| matches!(event, CallerEvent::AdmitFailed { pid: 7, .. })),
        "{events:?}"
    );
    native
        .scene
        .coordinator
        .apply_reconcile_events(&events, 500);
    assert!(native.scene.coordinator.adapter.live_id(7).is_none());
    let row = native.row(41, 1, 7, 400, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(census.bound, 0);
    assert_eq!(census.unbound.get(&UnboundReason::NoLiveCaller), Some(&1));
}

#[test]
fn a_reuse_recorded_between_read_and_settle_leaves_the_coordinator_row_unbound() {
    // The row is read with one holder (the live pin dies during the
    // query), then the pid turns over and the successor admits: the
    // reuse recorded before the decision voids the retained snapshot.
    let (mut native, _) = watched_native();
    native.query_answer(7, 500, CookieQuery::Exited);
    let row = native.row(41, 1, 7, 400, 0);
    native.read(vec![row]);
    native.scene.source.kill(7);
    native.scene.source.spawn(7, 600);
    let observed: BTreeSet<u32> = BTreeSet::from([7]);
    let events = native.scene.coordinator.adapter.reconcile_detected(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        500,
        &mut || Some(500),
    );
    assert_eq!(events.len(), 1);
    assert!(
        matches!(events[0], CallerEvent::Reused { .. }),
        "{events:?}"
    );
    native
        .scene
        .coordinator
        .apply_reconcile_events(&events, 500);
    native.drain();
    native.stage(native.stamps.read(native.domain, Vec::new()));
    native.scene.coordinator.commit_batch(false).unwrap();
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(census.bound, 0);
    assert_eq!(census.unbound.get(&UnboundReason::CallerExited), Some(&1));
}

#[test]
fn pid_reuse_reaches_the_binder_under_pid_scope_only() {
    // The retained fallback runs under PID scope only, so only PID
    // turnovers are forwarded; system/cgroup scopes never grow the
    // binder's reuse table.
    for (scope, want) in [(Scope::Pid(std::process::id()), 1), (Scope::System, 0)] {
        let (mut native, _) = watched_native();
        native.scene.coordinator.engine.inputs.scope = scope.clone();
        native.scene.source.kill(7);
        native.scene.source.spawn(7, 600);
        let observed: BTreeSet<u32> = BTreeSet::from([7]);
        let events = native.scene.coordinator.adapter.reconcile_detected(
            &observed,
            &mut |_| ImageAuthority::ScanPinned,
            500,
            &mut || Some(500),
        );
        assert_eq!(events.len(), 1, "{scope:?}");
        native
            .scene
            .coordinator
            .apply_reconcile_events(&events, 500);
        assert_eq!(
            native.scene.coordinator.binder.reuse_len_for_test(),
            want,
            "{scope:?} forwards recorded reuses"
        );
    }
}

#[test]
fn a_counted_edge_after_a_clean_pid_exit_names_the_exit_not_dropped_records() {
    // A clean PID-target exit ends the count: the edge reads counted
    // (a lower bound), but the wording names the exit — no records
    // were dropped.
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Pid(
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ));
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::PidHeld);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, 0);
    native.witness(vec![row]);
    assert!(
        matches!(
            native.scene.coverage(caller),
            UseCoverage::Counted { lossy: false, .. }
        ),
        "{:?}",
        native.scene.coverage(caller)
    );
    let custody = ScopeCustody::PidExited {
        at_ns: 600,
        proof: crate::attach::capture::OriginalPidExit::scripted(
            native.domain,
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ),
    };
    native.scene.coordinator.note_capture_custody(&custody);
    native.scene.coordinator.commit_batch(false).unwrap();
    let coverage = native.scene.coverage(caller);
    assert!(
        matches!(coverage, UseCoverage::Counted { lossy: true, .. }),
        "{coverage:?}"
    );
    assert_eq!(
        crate::inventory_present::coverage_label_at(&coverage, None, 3_000),
        "counted until the PID target exited (lower bound)"
    );
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter()
            .all(|gap| gap.subject != "native capture scope custody unproven"),
        "a program that simply ended is no gap: {gaps:?}"
    );
}

#[test]
fn a_later_loss_after_a_clean_pid_exit_clears_the_exit_claim() {
    // A clean exit names the exit as the sole loss cause; a later
    // generic loss (an exec the drain found after the exit) clears
    // the claim: the coverage no longer carries pid_exit and the
    // label no longer names the exit.
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Pid(
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ));
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::PidHeld);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, 0);
    native.witness(vec![row]);
    let custody = ScopeCustody::PidExited {
        at_ns: 600,
        proof: crate::attach::capture::OriginalPidExit::scripted(
            native.domain,
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ),
    };
    native.scene.coordinator.note_capture_custody(&custody);
    native.scene.coordinator.commit_batch(false).unwrap();
    let coverage = native.scene.coverage(caller);
    assert!(
        matches!(
            coverage,
            UseCoverage::Counted {
                lossy: true,
                pid_exit: true,
                ..
            }
        ),
        "{coverage:?}"
    );
    assert_eq!(
        crate::inventory_present::coverage_label_at(&coverage, None, 3_000),
        "counted until the PID target exited (lower bound)"
    );
    // A later generic loss: an exec of the PID target the drain
    // found after the exit proof folded.
    let lost = ScopeCustody::PidLost {
        at_ns: 700,
        reason: "PID custody lost: an exec of the PID target was observed".into(),
    };
    native.scene.coordinator.note_capture_custody(&lost);
    native.scene.coordinator.commit_batch(false).unwrap();
    let coverage = native.scene.coverage(caller);
    assert!(
        matches!(
            coverage,
            UseCoverage::Counted {
                lossy: true,
                pid_exit: false,
                ..
            }
        ),
        "a later loss must clear the exit-only claim: {coverage:?}"
    );
    assert_ne!(
        crate::inventory_present::coverage_label_at(&coverage, None, 3_000),
        "counted until the PID target exited (lower bound)"
    );
}

#[test]
fn a_later_lifecycle_loss_after_a_clean_pid_exit_clears_the_exit_claim() {
    // Same revocation through the lifecycle-loss path: a clean exit
    // followed by lost lifecycle evidence clears the exit-only claim.
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Pid(
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ));
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::PidHeld);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, 0);
    native.witness(vec![row]);
    let custody = ScopeCustody::PidExited {
        at_ns: 600,
        proof: crate::attach::capture::OriginalPidExit::scripted(
            native.domain,
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ),
    };
    native.scene.coordinator.note_capture_custody(&custody);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        matches!(
            native.scene.coverage(caller),
            UseCoverage::Counted {
                lossy: true,
                pid_exit: true,
                ..
            }
        ),
        "{:?}",
        native.scene.coverage(caller)
    );
    native
        .scene
        .coordinator
        .note_lifecycle_loss(&crate::attach::capture::LifecycleLoss {
            at_ns: 700,
            reason: "DISCOVERY ring loss hid an exec of the PID target".into(),
        });
    native.scene.coordinator.commit_batch(false).unwrap();
    let coverage = native.scene.coverage(caller);
    assert!(
        matches!(
            coverage,
            UseCoverage::Counted {
                lossy: true,
                pid_exit: false,
                ..
            }
        ),
        "a later lifecycle loss must clear the exit-only claim: {coverage:?}"
    );
    assert_ne!(
        crate::inventory_present::coverage_label_at(&coverage, None, 3_000),
        "counted until the PID target exited (lower bound)"
    );
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter()
            .any(|gap| gap.subject == "native capture lifecycle evidence lost"),
        "the later loss has its own row: {gaps:?}"
    );
}

#[test]
fn a_later_loss_after_a_clean_pid_exit_records_a_gap_naming_that_loss() {
    // The exit claim is revoked by a later generic loss: the
    // revocation records a gap under "native capture scope custody
    // unproven" naming the later loss, next to the first-loss gap.
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Pid(
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ));
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::PidHeld);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, 0);
    native.witness(vec![row]);
    let custody = ScopeCustody::PidExited {
        at_ns: 600,
        proof: crate::attach::capture::OriginalPidExit::scripted(
            native.domain,
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ),
    };
    native.scene.coordinator.note_capture_custody(&custody);
    native.scene.coordinator.commit_batch(false).unwrap();
    let lost = ScopeCustody::PidLost {
        at_ns: 700,
        reason: "PID custody lost: an exec of the PID target was observed".into(),
    };
    native.scene.coordinator.note_capture_custody(&lost);
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps: Vec<_> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "native capture scope custody unproven")
        .collect();
    assert_eq!(gaps.len(), 1, "the exit is no gap, the later loss is one");
    assert!(
        gaps.iter().any(|gap| gap
            .reason
            .contains("an exec of the PID target was observed")
            && gap.reason.contains("withdrawn")),
        "the later gap names the later loss and the withdrawn claim: {gaps:?}"
    );
}

#[test]
fn a_superseding_exit_proof_revokes_the_registry_exit_claim() {
    // A later exit proof that differs from the folded one clears the
    // coordinator copy, so the registry's exit-only claim is revoked
    // too — and the revocation is disclosed.
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Pid(
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ));
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::PidHeld);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, 0);
    native.witness(vec![row]);
    let custody = ScopeCustody::PidExited {
        at_ns: 600,
        proof: crate::attach::capture::OriginalPidExit::scripted(
            native.domain,
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ),
    };
    native.scene.coordinator.note_capture_custody(&custody);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        matches!(
            native.scene.coverage(caller),
            UseCoverage::Counted {
                lossy: true,
                pid_exit: true,
                ..
            }
        ),
        "{:?}",
        native.scene.coverage(caller)
    );
    let later = ScopeCustody::PidExited {
        at_ns: 700,
        proof: crate::attach::capture::OriginalPidExit::scripted(
            NativeDomainId::mint(),
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ),
    };
    native.scene.coordinator.note_capture_custody(&later);
    native.scene.coordinator.commit_batch(false).unwrap();
    let coverage = native.scene.coverage(caller);
    assert!(
        matches!(
            coverage,
            UseCoverage::Counted {
                lossy: true,
                pid_exit: false,
                ..
            }
        ),
        "a superseding exit proof must clear the exit-only claim: {coverage:?}"
    );
    assert_ne!(
        crate::inventory_present::coverage_label_at(&coverage, None, 3_000),
        "counted until the PID target exited (lower bound)"
    );
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "native capture scope custody unproven"
                && gap.reason.contains("superseded")),
        "the supersede revocation is disclosed"
    );
}

/// Slice-1 views: the concise snapshot and the JSON document.
fn slice_one_views(native: &NativeScene) -> (String, serde_json::Value) {
    let presentation = crate::inventory_present::Presentation::capture(
        &native.scene.coordinator,
        "native",
        0,
        2_000,
        1,
    );
    let text = crate::inventory_present::render_snapshot_with_verbosity(
        &presentation,
        crate::cli::TextVerbosity::Concise,
    );
    let document = crate::inventory::render_json(&native.scene.coordinator, "native", 0, 2_000, 1);
    (text, document)
}

/// Slice 1: a scan-less one-shot (never admitted, no scan pass)
/// counts one unidentified caller with its lower-bound calls, in
/// concise text and JSON.
#[test]
fn a_scan_less_one_shot_counts_one_unidentified_caller() {
    let (mut native, _) = NativeScene::new();
    let row = native.row(41, 1, 9, 210, 0);
    native.witness(vec![row]);
    let (text, document) = slice_one_views(&native);
    assert_eq!(document["modules"][0]["unbound_use"]["images"], 1);
    assert_eq!(
        document["modules"][0]["unbound_use"]["images_saturated"],
        false
    );
    assert_eq!(
        document["observation"]["native_witnesses"]["unbound_images"],
        1
    );
    let line = "unidentified callers: at least 1 call from 1 caller process not fully identified (exited or never scanned); host pids 9 (not running now or never scanned)";
    assert!(
        text.lines().any(|candidate| candidate == line),
        "concise names the caller:\n{text}"
    );
}

/// Churn bound (v080-rss-churn-bound twin G2): the live stream
/// view retained one full run-wide pid vector per pass, so process
/// churn grew the retained presentation without bound. Past the
/// retention bound the view keeps bounded exe groups plus exact
/// totals instead of one entry per churn fork.
#[test]
fn stream_view_unbound_sample_stays_bounded_under_churn() {
    let (mut native, _) = NativeScene::new();
    let rows: Vec<_> = (0..600)
        .map(|index| native.row(41 + index, 1, 1000 + index as u32, 210 + index, 0))
        .collect();
    native.witness(rows);
    assert_eq!(
        native.scene.coordinator.registry.unidentified_images(),
        600,
        "every churn row stages its unidentified image"
    );
    let presentation = crate::inventory_present::Presentation::capture(
        &native.scene.coordinator,
        "native",
        0,
        2_000,
        1,
    );
    assert!(
        presentation.unbound_exe_groups.len()
            <= crate::discovery::caller_registry::UNBOUND_FOLD_GROUPS_MAX,
        "the retained view groups stay bounded: {}",
        presentation.unbound_exe_groups.len()
    );
    let grouped: u64 = presentation
        .unbound_exe_groups
        .iter()
        .map(|group| group.images)
        .sum::<u64>()
        .saturating_add(presentation.unbound_fold_overflow_images);
    assert_eq!(
        grouped, 600,
        "groups plus overflow count every churn image exactly once"
    );
    assert_eq!(
        presentation.unbound_images, 600,
        "the view total stays exact"
    );
    let mut oldest: Vec<u32> = presentation
        .unbound_exe_groups
        .iter()
        .flat_map(|group| group.sample.iter().map(|pid| pid.pid_host))
        .collect();
    oldest.sort_unstable();
    assert_eq!(
        &oldest[..5],
        &[1000, 1001, 1002, 1003, 1004],
        "the single group's sample keeps the oldest pids"
    );
}

#[test]
fn the_weaker_program_identity_is_a_note_only_where_calls_are_counted() {
    use crate::discovery::caller_registry::{GapClass, NoteKind};
    for (counts, class) in [
        (true, GapClass::Note(NoteKind::ScanIdentity)),
        (false, GapClass::Loss),
    ] {
        let mut scene = CaptureScene::new(1);
        if counts {
            scene
                .coordinator
                .begin_capture_coverage(CaptureScopeCoverage::System);
        }
        scene.coordinator.record_authority_gaps(Vec::new(), 1);
        scene.coordinator.commit_batch(false).unwrap();
        let registry = &scene.coordinator.registry;
        let found = registry
            .gaps()
            .iter()
            .zip(registry.gap_classes())
            .find(|(gap, _)| gap.subject == "exact image authority unavailable")
            .map(|(_, class)| *class);
        assert_eq!(found, Some(class), "counts {counts}");
    }
}
