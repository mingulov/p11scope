
#[test]
fn a_system_scope_exit_during_admission_proves_no_lifetime() {
    // Review finding 2: the caller exited inside its admission (its
    // own exit hook at 190 predates the detection stamp 200), so no
    // leader-alive proof exists. A reused pid's later exit (450)
    // must not close the old lifetime around the reuser's row (400).
    agreeing(|| {
        let (mut native, caller) = proven_system_native(true);
        assert_eq!(
            native.scene.coordinator.adapter.leader_alive_ns(caller),
            None
        );
        retire_then_exits(&mut native, &[190, 450]);
        let row = native.row(41, 1, 7, 400, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_system_scope_unstamped_admission_proves_no_lifetime() {
    // The detection clock failed, so the admission carries no
    // stamp: the leader may be live under its pin, but no instant
    // was proven and no lifetime opens. The row stays unbound.
    agreeing(|| {
        let (mut native, caller) = proven_system_native_shaped(None, |_| {});
        assert_eq!(
            native.scene.coordinator.adapter.leader_alive_ns(caller),
            None
        );
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 100, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_system_scope_pid_reused_during_admission_proves_no_lifetime() {
    // The pid was reused inside its own admission: the holder
    // exited and a live successor sits under the same tgid before
    // the detection sample. The pin still names the old
    // generation, so no leader-alive proof exists and the reuser's
    // row (400) stays unbound.
    agreeing(|| {
        let (mut native, caller) = proven_system_native_shaped(Some(200), |source| {
            source.kill(7);
            source.spawn(7, 501);
        });
        assert_eq!(
            native.scene.coordinator.adapter.leader_alive_ns(caller),
            None
        );
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 400, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_cgroup_scope_witnessed_leader_exit_proves_nothing() {
    // Review finding 3: a cgroup filter can drop the caller's own
    // exit without any loss count (the caller left the cgroup), so
    // a later in-cgroup reuser's exit (450) must not close its
    // lifetime: the row at 400 stays unbound under cgroup scope.
    agreeing(|| {
        let (mut native, _) = proven_system_native(false);
        std::fs::write(native.scene._dir.path().join("cgroup.procs"), b"").unwrap();
        native.scene.coordinator.engine.inputs.scope =
            crate::scope::cgroup(native.scene._dir.path()).unwrap();
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 400, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_system_scope_leader_lifetime_ends_at_the_earliest_witnessed_exit() {
    // Review finding 7: two eligible hooks (450, then a reuser's
    // 600), in both arrival orders. The lifetime ends at the
    // earliest, so a row at 500 stays unbound either way.
    for hooks in [[450, 600], [600, 450]] {
        agreeing(|| {
            let (mut native, _) = proven_system_native(false);
            retire_then_exits(&mut native, &hooks);
            let row = native.row(41, 1, 7, 500, 0);
            native.witness(vec![row]);
            assert_eq!(bound_census(&native), (1, 0, 0), "{hooks:?}");
            assert_eq!(no_live_caller(&native), Some(1), "{hooks:?}");
        });
    }
}

#[test]
fn a_system_scope_row_after_the_witnessed_leader_exit_stays_unbound() {
    // The row at 460 follows the leader's exit at 450: the pid may
    // already name another process, so it keeps its live-miss gap.
    agreeing(|| {
        let (mut native, caller) = proven_system_native(false);
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 460, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
        assert!(
            !matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
            "{:?}",
            native.scene.coverage(caller)
        );
    });
}

#[test]
fn a_system_scope_leader_exit_under_incomparable_clocks_proves_nothing() {
    // Without comparable clocks the hook stamp cannot be ordered
    // against the proof or the row: the row stays unbound.
    agreeing(|| {
        let (mut native, _) = proven_system_native(false);
        native.scene.coordinator.leader_exit.exit_clocks_comparable = false;
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 300, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_system_scope_leader_exit_under_mismatched_numbering_proves_nothing() {
    // Mismatch control: the kernel tgid cannot select an observer
    // pid, so every leader-exit hook is dropped and the row stays
    // unbound.
    crate::pidns::test_seam::with_numbering(crate::pidns::test_seam::nested(), || {
        let (mut native, _) = proven_system_native(false);
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 300, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_system_scope_reused_pid_rows_bind_to_their_own_proven_holders() {
    // Two proven holders of pid 7: A lived [200, 450), B (admitted
    // at pass 800, detection 900) lived [900, 1_200). Each row binds
    // to the holder whose proven lifetime contains it, never the
    // other one.
    agreeing(|| {
        let (mut native, first) = proven_system_native(false);
        retire_then_exits(&mut native, &[450]);
        native.scene.source.spawn(7, 800);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            800,
            &mut || Some(900),
        );
        let second = native
            .scene
            .coordinator
            .adapter
            .live_id(7)
            .expect("B admitted");
        assert_ne!(first, second);
        native.scene.project(7, 950);
        native.scene.coordinator.commit_batch(false).unwrap();
        retire_then_exits(&mut native, &[1_200]);
        let rows = vec![native.row(41, 1, 7, 300, 0), native.row(42, 1, 7, 1_000, 0)];
        native.witness(rows);
        assert_eq!(bound_census(&native), (2, 2, 0));
        for caller in [first, second] {
            let edges: Vec<_> = native
                .scene
                .coordinator
                .registry
                .edges()
                .map(|edge| (edge.caller, edge.entry_count))
                .collect();
            assert!(
                edges.iter().any(|&(held, _)| held == caller),
                "{caller:?} holds its own row: {edges:?}"
            );
        }
    });
}

#[test]
fn a_system_scope_shrunk_exit_after_the_snapshot_stays_unbound() {
    // The exit witness shrinks after the row's snapshot: proof at
    // 200, hook 450 drains, row at 400 is read (snapshot
    // [200, 450)), then the true own exit 300 drains. The row at
    // 400 lies past the shrunk exit and must stay unbound, never
    // bind through the stale wide interval.
    agreeing(|| {
        let (mut native, caller) = proven_system_native(false);
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 400, 0);
        let read = native.stamps.read(native.domain, vec![row]);
        native.stage(read);
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            300,
        )));
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
        assert!(
            !matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
            "{:?}",
            native.scene.coverage(caller)
        );
    });
}

#[test]
fn a_system_scope_reordered_leader_exits_bind_the_row_to_its_own_holder() {
    // Two proven holders of pid 7 (A [200, ?), B [900, ?)) with
    // hooks {450, 1_200} draining inverted: 1_200 first, so both
    // transient intervals cover the row at 1_000. The row must
    // never bind the oldest holder through the overlap; once the
    // true 450 shrinks A, the re-sight binds B with its count.
    agreeing(|| {
        let (mut native, first) = proven_system_native(false);
        retire_then_exits(&mut native, &[]);
        native.scene.source.spawn(7, 800);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            800,
            &mut || Some(900),
        );
        let second = native
            .scene
            .coordinator
            .adapter
            .live_id(7)
            .expect("B admitted");
        assert_ne!(first, second);
        native.scene.project(7, 950);
        native.scene.coordinator.commit_batch(false).unwrap();
        retire_then_exits(&mut native, &[]);
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            1_200,
        )));
        let row = native.row(42, 1, 7, 1_000, 0);
        let read = native.stamps.read(native.domain, vec![row]);
        native.stage(read);
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            450,
        )));
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (1, 1, 0));
        let edges: Vec<_> = native
            .scene
            .coordinator
            .registry
            .edges()
            .map(|edge| (edge.caller, edge.entry_count))
            .collect();
        assert!(
            edges
                .iter()
                .any(|&(held, count)| held == second && count > 0),
            "B holds its own row: {edges:?}"
        );
        assert!(
            !edges
                .iter()
                .any(|&(held, count)| held == first && count > 0),
            "A never inherits B's row: {edges:?}"
        );
    });
}

#[test]
fn a_system_scope_ordered_leader_exits_bind_the_row_to_its_own_holder() {
    // In-order control for the reordered twin: hooks [450, 1_200]
    // drain before the row at 1_000, so only B's proven interval
    // contains it. Binds B with its count, like the reordered
    // shape must after the shrink.
    agreeing(|| {
        let (mut native, first) = proven_system_native(false);
        retire_then_exits(&mut native, &[]);
        native.scene.source.spawn(7, 800);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            800,
            &mut || Some(900),
        );
        let second = native
            .scene
            .coordinator
            .adapter
            .live_id(7)
            .expect("B admitted");
        assert_ne!(first, second);
        native.scene.project(7, 950);
        native.scene.coordinator.commit_batch(false).unwrap();
        retire_then_exits(&mut native, &[]);
        for hook in [450, 1_200] {
            let at = native.stamps.tick();
            native.stage(NativeBatch::Lifecycle(leader_exit_drain(
                native.domain,
                at,
                hook,
            )));
        }
        let row = native.row(42, 1, 7, 1_000, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 1, 0));
        let edges: Vec<_> = native
            .scene
            .coordinator
            .registry
            .edges()
            .map(|edge| (edge.caller, edge.entry_count))
            .collect();
        assert!(
            edges
                .iter()
                .any(|&(held, count)| held == second && count > 0),
            "B holds its own row: {edges:?}"
        );
        assert!(
            !edges
                .iter()
                .any(|&(held, count)| held == first && count > 0),
            "A never inherits B's row: {edges:?}"
        );
    });
}

#[test]
fn a_system_scope_unhealthy_read_never_binds_on_a_healthy_resight() {
    // The row is read on an unhealthy batch (health unproven), so
    // it carries that read's health and never binds through the
    // exit path, even when the next healthy batch re-sights it.
    agreeing(|| {
        let (mut native, caller) = proven_system_native(false);
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 300, 0);
        let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, vec![row]) else {
            unreachable!("the scripted read constructs a witness batch");
        };
        batch.health_unproven = Some("scripted unhealthy read".into());
        native.stage(NativeBatch::Witness(batch));
        let binder = native.scene.coordinator.binder.census();
        assert_eq!((binder.rows, binder.bound, binder.pending), (1, 0, 1));
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
        assert!(
            !matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
            "{:?}",
            native.scene.coverage(caller)
        );
    });
}

#[test]
fn a_system_scope_ignored_pre_proof_hook_still_binds_on_the_genuine_exit() {
    // Availability: the earlier hook 150 predates the proven-alive
    // instant 200 and never stamps, so the genuine exit 450 still
    // closes the lifetime and the row at 300 binds and counts.
    agreeing(|| {
        let (mut native, caller) = proven_system_native(false);
        retire_then_exits(&mut native, &[150, 450]);
        let row = native.row(41, 1, 7, 300, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 1, 0));
        assert!(
            matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
            "{:?}",
            native.scene.coverage(caller)
        );
    });
}

#[test]
fn a_system_scope_zombie_during_admission_proves_no_lifetime() {
    // The leader zombifies inside its admission: the pin still
    // names the same generation (start time matches) but the stat
    // state proves it dead, so no leader-alive proof exists and
    // the row stays unbound.
    agreeing(|| {
        let (mut native, caller) = proven_system_native_shaped(Some(200), |source| {
            source.zombify(7);
        });
        assert_eq!(
            native.scene.coordinator.adapter.leader_alive_ns(caller),
            None
        );
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 300, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_system_scope_row_read_before_fold_with_exit_after_fold_stays_unbound() {
    // The row is read owed (no exit stamped yet), then its caller
    // folds before the exit drains: proof and stamp leave with the
    // record, so the row keeps its live-miss gap and never binds.
    agreeing(|| {
        let (mut native, _) = proven_system_native(false);
        retire_then_exits(&mut native, &[]);
        let row = native.row(41, 1, 7, 300, 0);
        let read = native.stamps.read(native.domain, vec![row]);
        native.stage(read);
        let caller = native
            .scene
            .coordinator
            .adapter
            .leader_proven(7)
            .next()
            .map(|(id, _)| id)
            .expect("A proven");
        native.scene.coordinator.note_rendered_callers(&[caller]);
        let receipt = native.scene.coordinator.retire_rendered_callers(600, None);
        assert_eq!(receipt.retired, 1, "the owed row folds its caller");
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            450,
        )));
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_system_scope_row_first_read_after_fold_and_exit_stays_unbound() {
    // Fold-before-first-read: the caller retires, renders and folds
    // before any row is read; the exit drains with no holders left;
    // only then is the first row read. Proof and stamp left with
    // the record, so the read finds no retained holder and the row
    // keeps its live-miss gap with no caller edge.
    agreeing(|| {
        let (mut native, _) = proven_system_native(false);
        retire_then_exits(&mut native, &[]);
        assert_eq!(
            bound_census(&native),
            (0, 0, 0),
            "no row is read before the fold"
        );
        let caller = native
            .scene
            .coordinator
            .adapter
            .leader_proven(7)
            .next()
            .map(|(id, _)| id)
            .expect("proven holder");
        native.scene.coordinator.note_rendered_callers(&[caller]);
        let receipt = native.scene.coordinator.retire_rendered_callers(600, None);
        assert_eq!(
            receipt.retired, 1,
            "the fold retires its caller before any read"
        );
        assert!(
            native
                .scene
                .coordinator
                .adapter
                .leader_proven(7)
                .next()
                .is_none(),
            "proof left with the record"
        );
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            450,
        )));
        let row = native.row(41, 1, 7, 300, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
        assert!(
            native
                .scene
                .coordinator
                .registry
                .edges()
                .all(|edge| edge.caller != caller),
            "the folded caller edged nothing"
        );
    });
}

#[test]
fn a_system_scope_hot_pid_read_defers_past_the_holder_pool() {
    // 1,100 proven holders of pid 7 (over the 1,024 visit bound)
    // with 70 own exits stamped; 70 rows, one per holder window.
    // One staging's holder pool (1,024 visits x 64 units) resolves
    // 59 rows (59 x 1,100 = 64,900 units) and defers 11 to the
    // owed queue with the named exhaustion gap; a later batch
    // resolves them and every row binds its own holder, with no
    // other caller edge.
    agreeing(|| {
        let (mut native, holders) = hot_pid_system_native(1100);
        stamp_hot_exits(&mut native, 7, 70);
        native.read(hot_rows(&native, 0, 70));
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            11,
            "the read defers exactly the rows past the pool"
        );
        native.witness(Vec::new());
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (70, 70, 0));
        assert_holders_edged(&native, &holders[..70]);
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
        assert!(
            native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "holder scan pool exhausted"),
            "the pool exhaustion files the named gap"
        );
    });
}

#[test]
fn a_system_scope_hot_pid_resight_defers_past_the_holder_pool() {
    // 59 rows read owed, then 118 more (the pass first consumes
    // the 59 owed attempts, then defers the 118 new rows at read);
    // the next pass re-sights the 118 owed rows and defers 59
    // past the pool (59 x 1,100 = 64,900 units), reporting owed
    // work; after the 177 own exits drain, later batches finish
    // every row on its own holder with no other caller edge.
    agreeing(|| {
        let (mut native, holders) = hot_pid_system_native(1100);
        native.read(hot_rows(&native, 0, 59));
        native.read(hot_rows(&native, 59, 118));
        let receipt = native.read(Vec::new());
        assert!(receipt.resight_owed, "the pass reports its owed rows");
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            59,
            "the re-sight pass defers exactly the rows past the pool"
        );
        stamp_hot_exits(&mut native, 7, 177);
        native.witness(Vec::new());
        native.witness(Vec::new());
        native.witness(Vec::new());
        native.witness(Vec::new());
        native.witness(Vec::new());
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (177, 177, 0));
        assert_holders_edged(&native, &holders[..177]);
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
        assert!(
            native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "holder scan pool exhausted"),
            "the pool exhaustion files the named gap"
        );
    });
}

#[test]
fn a_system_scope_hot_pid_decide_holds_past_the_holder_pool() {
    // 60 snapshotted rows decide in one drain: 59 validate
    // (59 x 1,100 = 64,900 units) and the 60th holds the front
    // with the named exhaustion gap; the next staging resumes it
    // and all 60 bind their own holders with no other edge.
    agreeing(|| {
        let (mut native, holders) = hot_pid_system_native(1100);
        stamp_hot_exits(&mut native, 7, 60);
        native.read(hot_rows(&native, 0, 30));
        native.read(hot_rows(&native, 30, 30));
        // A health-only read covers the second read's rows, so
        // the drain below decides all 60 in one staging.
        native.read(Vec::new());
        native.drain();
        assert_eq!(
            native.scene.coordinator.binder.pending_rows().count(),
            1,
            "the drain holds exactly the row past the pool"
        );
        native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(
            bound_census(&native),
            (60, 59, 1),
            "59 rows decided, the held row waits"
        );
        native.witness(Vec::new());
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (60, 60, 0));
        assert_holders_edged(&native, &holders[..60]);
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
        assert!(
            native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "holder scan pool exhausted"),
            "the pool exhaustion files the named gap"
        );
    });
}

#[test]
fn a_system_scope_hot_pid_exit_stamping_defers_past_the_holder_pool() {
    // 70 hooks in one batch over 1,100 holders: 59 stamp
    // (59 x 1,100 = 64,900 units) and 11 defer to the next
    // lifecycle staging with the named exhaustion gap; the drain
    // completes every stamp and a row in the oldest window binds
    // its true holder with no other caller edge.
    agreeing(|| {
        let (mut native, holders) = hot_pid_system_native(1100);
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
            "the batch stamps exactly the hooks inside the pool"
        );
        native.drain();
        assert_eq!(
            native.scene.coordinator.leader_exit.leader_exit_witness.len(),
            70,
            "the next drain stamps the deferred hooks"
        );
        let row = native.row(41, 1, 7, 1025, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 1, 0));
        assert_only_holder_edged(&native, holders[0]);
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
        assert!(
            native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "holder scan pool exhausted"),
            "the pool exhaustion files the named gap"
        );
    });
}

#[test]
fn a_system_scope_deferred_exit_hook_gates_its_pid_until_the_drain() {
    // An out-of-order small hook defers behind a hook storm: its
    // pid's resolutions hold (owed, never decided on the wide
    // partial stamps) until the drain completes the stamps; the
    // row then correctly stays unbound past the true exit, with
    // the named exhaustion gap and no caller edge.
    agreeing(|| {
        let mut scene = CaptureScene::new(2);
        scene
            .coordinator
            .begin_capture_coverage(CaptureScopeCoverage::System);
        let mut native = NativeScene::over(scene, 0);
        native.scene.attach_all(100, ScopeCustody::System);
        let _storm = admit_hot_pid(&mut native.scene, 7, 1100);
        let gated = admit_hot_pid(&mut native.scene, 9, 700);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.scene.coordinator.engine.inputs.scope = Scope::System;
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        // The gated pid's wide exit stamps first; the row
        // snapshots the oldest holder against complete stamps.
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            9,
            &[100_000],
        )));
        let endpoint = native.scene.delta.endpoints[0];
        let row = WitnessRow::scripted(native.domain, 41, 1, endpoint.object, endpoint.id, 9, 1050);
        native.read(vec![row]);
        // A 60-hook storm for the hot pid defers its last hook.
        let storm_hooks: Vec<u64> = (0..60).map(|i| 200_000 + i).collect();
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            7,
            &storm_hooks,
        )));
        // The drain takes the storm's deferred hook, then 58 more
        // storm hooks, and defers the gated pid's small hook.
        let at = native.stamps.tick();
        let mut drain = leader_exit_drain_many(native.domain, at, 7, &storm_hooks[1..59]);
        let small = leader_exit_drain_many(native.domain, at, 9, &[1001]);
        drain.records.extend(small.records);
        native.stage(NativeBatch::Lifecycle(drain));
        // Horizons cover the row, but its pid's stamps are
        // incomplete: the row holds undecided, never bound on the
        // wide partial interval.
        native.read(Vec::new());
        assert_eq!(
            native.scene.coordinator.binder.pending_rows().count(),
            1,
            "the gated row holds while its hook is deferred"
        );
        native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(
            bound_census(&native),
            (1, 0, 1),
            "the gated row waits undecided"
        );
        // The next lifecycle drain completes the small hook; the
        // row lies past the true exit and stays unbound.
        native.drain();
        native.witness(Vec::new());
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
        assert!(
            native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "holder scan pool exhausted"),
            "the pool exhaustion files the named gap"
        );
    });
}
