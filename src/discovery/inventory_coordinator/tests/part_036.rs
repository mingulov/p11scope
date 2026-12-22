
#[test]
fn a_system_scope_dropped_exit_hook_blinds_only_its_pid() {
    // An 1,100-hook storm for the hot pid overflows the 1,024
    // deferred-hook queue: the pid is exit-blinded with the named
    // loss gap and its rows keep their live-miss gaps, while a
    // quiet control pid still binds its own holder.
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
        let storm: Vec<u64> = (0..1100).map(|i| 200_000 + i).collect();
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain_many(
            native.domain,
            at,
            7,
            &storm,
        )));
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
fn a_system_scope_later_holder_overlapping_the_snapshot_stays_unbound() {
    // A later holder overlaps the snapshot after it is taken: A
    // [200, 1_200) snapshots the row at 1_000, then B proven at
    // 900 is stamped 1_100, so both intervals contain the event.
    // The decide-time check refuses the stale oldest-holder bind.
    agreeing(|| {
        let (mut native, _) = proven_system_native(false);
        retire_then_exits(&mut native, &[1_200]);
        let row = native.row(42, 1, 7, 1_000, 0);
        let read = native.stamps.read(native.domain, vec![row]);
        native.stage(read);
        native.scene.source.spawn(7, 800);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            800,
            &mut || Some(900),
        );
        native.scene.project(7, 950);
        native.scene.coordinator.commit_batch(false).unwrap();
        retire_then_exits(&mut native, &[]);
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            1_100,
        )));
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_system_scope_exit_shrunk_by_the_deciding_drain_stays_unbound() {
    // The drain that covers the horizons also carries the true
    // exit: hook 450 drains, the row at 400 is read, a healthy
    // read covers health, then the 300 drain covers lifecycle. The
    // decision that drain releases revalidates against its own
    // hooks and refuses the stale snapshot.
    agreeing(|| {
        let (mut native, _) = proven_system_native(false);
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 400, 0);
        let read = native.stamps.read(native.domain, vec![row]);
        native.stage(read);
        native.stage(native.stamps.read(native.domain, Vec::new()));
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            300,
        )));
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_system_scope_unhealthy_read_signals_never_bind_on_a_healthy_resight() {
    // Every unhealthy signal on the producing read withholds the
    // exit path: transport failures and a health regression behave
    // like the unproven-health twin and never bind on a later
    // healthy re-sight.
    for signal in ["failures", "regression"] {
        agreeing(|| {
            let (mut native, _) = proven_system_native(false);
            retire_then_exits(&mut native, &[450]);
            let row = native.row(41, 1, 7, 300, 0);
            let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, vec![row])
            else {
                unreachable!("the scripted read constructs a witness batch");
            };
            match signal {
                "failures" => {
                    batch.health.failures = vec!["scripted transport failure".into()];
                }
                _ => {
                    batch.health_regression = Some("scripted health regression".into());
                }
            }
            native.stage(NativeBatch::Witness(batch));
            native.witness(Vec::new());
            assert_eq!(bound_census(&native), (1, 0, 0), "{signal}");
            assert_eq!(no_live_caller(&native), Some(1), "{signal}");
        });
    }
}

#[test]
fn a_system_scope_resight_snapshot_shrunk_before_the_horizons_stays_unbound() {
    // The re-sight snapshot revalidates too: the row is read owed,
    // a clock-failed drain stamps 450 without covering horizons,
    // the next batch re-sights the snapshot, then the true 300
    // shrinks it before the horizons arrive. The row stays unbound.
    agreeing(|| {
        let (mut native, _) = proven_system_native(false);
        retire_then_exits(&mut native, &[]);
        let row = native.row(41, 1, 7, 400, 0);
        let read = native.stamps.read(native.domain, vec![row]);
        native.stage(read);
        let at = native.stamps.tick();
        let mut drain = leader_exit_drain(native.domain, at, 450);
        drain.started_ns = u64::MAX;
        native.stage(NativeBatch::Lifecycle(drain));
        native.stage(native.stamps.read(native.domain, Vec::new()));
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            300,
        )));
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_system_scope_blind_post_stamp_read_proves_no_lifetime() {
    // An inconclusive post-stamp leader-state read (the stat is
    // unreadable while the group pin holds) proves no leader-alive
    // instant: the pin still names the generation, but nothing
    // shows the leader lived at the stamp. The foreign reuser's
    // row stays module-level instead of binding the false interval.
    agreeing(|| {
        let (mut native, caller) = proven_system_native_shaped(Some(200), |source| {
            source.blind(7);
        });
        assert_eq!(
            native.scene.coordinator.adapter.leader_alive_ns(caller),
            None,
            "an unreadable post-stamp state proves no lifetime"
        );
        retire_then_exits(&mut native, &[450]);
        // An unadmitted fork child reuses the number and fires the row.
        native.scene.source.spawn(7, 601);
        let row = native.row(41, 1, 7, 400, 0);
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
fn a_system_scope_tick_only_pin_proves_no_lifetime() {
    // A tick-only fallback pin (its pidfd open was refused) holds
    // the same start time, but equal ticks cannot distinguish two
    // generations: no leader-alive proof exists. The reuser's row
    // stays module-level.
    agreeing(|| {
        let mut scene = CaptureScene::new(2);
        scene.source.spawn(7, 500);
        scene.source.refuse_pidfd(7);
        scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            50,
            &mut || Some(200),
        );
        let caller = scene.coordinator.adapter.live_id(7).expect("admitted");
        let record = scene.coordinator.adapter.record(caller).unwrap();
        assert_eq!((record.first_seen_ns, record.admitted_ns), (50, 200));
        assert_eq!(
            scene.coordinator.adapter.leader_alive_ns(caller),
            None,
            "a tick-only pin proves no lifetime"
        );
        scene
            .coordinator
            .begin_capture_coverage(CaptureScopeCoverage::System);
        let mut native = NativeScene::over(scene, 0);
        native.scene.attach_all(100, ScopeCustody::System);
        native.scene.project(7, 120);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.scene.coordinator.engine.inputs.scope = Scope::System;
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        retire_then_exits(&mut native, &[450]);
        native.scene.source.spawn(7, 601);
        let row = native.row(41, 1, 7, 400, 0);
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
fn a_system_scope_exited_sighting_with_deferred_exit_scan_binds_on_retry() {
    // The row's read-time sighting answers Exited while its exit
    // scan defers past the holder pool: the sighting is kept and
    // the exit retry runs before any decision, so the row binds
    // its true holder with no extra native query.
    agreeing(|| {
        let (mut native, holders) = hot_pid_system_native(1100);
        stamp_hot_exits(&mut native, 7, 60);
        // A live successor holds the tgid at read time; its cookie
        // query answers Exited (the task died during the query).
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
        assert_eq!(
            native.cookies.queries, 60,
            "one read-time query per row, none for the retry yet"
        );
        native.drain();
        native.witness(Vec::new());
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (60, 60, 0));
        assert_holders_edged(&native, &holders[..60]);
        assert_eq!(
            native.cookies.queries, 60,
            "the exit retry spends no native query"
        );
    });
}

#[test]
fn a_system_scope_deferred_exit_scan_runs_before_the_late_live_query() {
    // A sightingless row whose exit scan deferred at read time must
    // consult its exit interval before any late live query: the
    // live successor arrived after the event, so the row binds its
    // true holder and the retry spends no native query.
    agreeing(|| {
        let (mut native, holders) = hot_pid_system_native(1100);
        stamp_hot_exits(&mut native, 7, 60);
        native.read(hot_rows(&native, 0, 60));
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            1,
            "the read defers exactly the row past the pool"
        );
        assert_eq!(
            native.cookies.queries, 0,
            "no live caller at read time, no query"
        );
        // A live successor arrives before the retry and would
        // answer the deferred row's own ticket.
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000,
            &mut || Some(400_000),
        );
        native.answer(7, 1600, 5059);
        native.drain();
        native.witness(Vec::new());
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (60, 60, 0));
        assert_holders_edged(&native, &holders[..60]);
        assert_eq!(
            native.cookies.queries, 0,
            "the exit retry runs before any live query"
        );
    });
}

#[test]
fn a_system_scope_deferred_exit_scan_absent_still_binds_the_late_live_caller() {
    // Exit-first ordering keeps the late-binding fallthrough: with
    // no exit proof the owed retry still consults the live caller
    // and binds it, spending exactly one query per row.
    agreeing(|| {
        let (mut native, _) = hot_pid_system_native(1100);
        // No exits stamped: the exit path stays Absent.
        let mut rows = hot_rows(&native, 0, 59);
        rows.push(native.row(5059, 9059, 7, 500_000, 0));
        native.read(rows);
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            60,
            "every row waits for its retry"
        );
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000,
            &mut || Some(400_000),
        );
        let successor = native
            .scene
            .coordinator
            .adapter
            .live_id(7)
            .expect("successor admitted");
        native.scene.project(7, 400_010);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.answer(7, 1600, 5059);
        native.witness(Vec::new());
        native.witness(Vec::new());
        assert_only_holder_edged(&native, successor);
        assert_eq!(
            native.cookies.queries, 60,
            "one live query per owed row, none for the Absent exit scans"
        );
    });
}

#[test]
fn a_system_scope_resight_deferred_exit_scan_retries_before_the_late_live_query() {
    // A sightingless row read Absent (no deferral at read) whose
    // re-sight exit scan defers on a queued hook must still
    // consult its exit interval before any late live query: the
    // live successor arrived after the event, so the row binds
    // its true holder and the retry spends no native query.
    agreeing(|| {
        let (mut native, holders) = hot_pid_system_native(1100);
        native.read(hot_rows(&native, 0, 3));
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            3,
            "the Absent read owes every row with no deferral"
        );
        assert_eq!(
            native.cookies.queries, 0,
            "no live caller at read time, no query"
        );
        // A storm stamps the hot pid's exits and queues one more
        // hook: the next re-sight finds the exit interval
        // relevant but deferred on the queued hook.
        let hot: Vec<u64> = (0..59).map(|i| 1_050 + i * 100).collect();
        let at = native.stamps.tick();
        let mut storm = leader_exit_drain_many(native.domain, at, 7, &hot);
        let tail = leader_exit_drain_many(native.domain, at, 7, &[1_050 + 59 * 100]);
        storm.records.extend(tail.records);
        native.stage(NativeBatch::Lifecycle(storm));
        assert_eq!(
            native.scene.coordinator.leader_exit.deferred_hooks.queue_len_for_test(),
            1,
            "the storm queues exactly the tail hook"
        );
        // The re-sight defers on the queued hook without spending
        // a query; the rows keep their owed attempts.
        native.read(Vec::new());
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            3,
            "the deferred re-sight keeps every row owed"
        );
        assert_eq!(native.cookies.queries, 0, "a deferred scan queries nothing");
        // A live successor arrives before the retry and would
        // answer the deferred rows' tickets.
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000,
            &mut || Some(400_000),
        );
        native.scene.project(7, 400_010);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.answer(7, 1600, 5059);
        native.drain();
        native.witness(Vec::new());
        native.witness(Vec::new());
        assert_eq!(
            native.cookies.queries, 0,
            "the exit retry runs before any live query"
        );
        assert_eq!(bound_census(&native), (3, 3, 0));
        assert_holders_edged(&native, &holders[..3]);
    });
}

#[test]
fn a_system_scope_proven_interval_labels_the_post_proof_image() {
    // An exec between the admission's executable sample and its
    // leader-alive proof must not leave the proven interval labeled
    // with the pre-exec image: the label is re-sampled after the
    // proof, so the successor image's rows edge the record carrying
    // the successor image.
    agreeing(|| {
        let (mut native, caller) = proven_system_native_shaped(Some(200), |source| {
            source.exec(7, 200, "/bin/successor");
        });
        let record = native.scene.coordinator.adapter.record(caller).unwrap();
        assert_eq!(
            record.exe.as_ref().and_then(|exe| exe.path.as_deref()),
            Some("/bin/successor"),
            "the proven label postdates the proof: {:?}",
            record.exe
        );
        assert_eq!(
            native.scene.coordinator.adapter.leader_alive_ns(caller),
            Some(200),
            "the liveness proof still stands"
        );
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 300, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 1, 0));
        assert_only_holder_edged(&native, caller);
        let edged = native.scene.coordinator.adapter.record(caller).unwrap();
        assert_eq!(
            edged.exe.as_ref().and_then(|exe| exe.path.as_deref()),
            Some("/bin/successor"),
            "the edged record carries the successor image: {:?}",
            edged.exe
        );
    });
}

#[test]
fn a_system_scope_unreadable_post_proof_image_withholds_the_lifetime() {
    // If the executable is unreadable right after the leader-alive
    // proof, the image is unprovable: no proven interval is minted,
    // so the later row stays unbound instead of binding a possibly
    // pre-exec label.
    agreeing(|| {
        let (mut native, caller) = proven_system_native_shaped(Some(200), |source| {
            source.hide_ancestor_exe(7);
        });
        assert_eq!(
            native.scene.coordinator.adapter.leader_alive_ns(caller),
            None,
            "an unprovable image mints no lifetime"
        );
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 300, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(no_live_caller(&native), Some(1));
    });
}

#[test]
fn a_system_scope_row_binds_its_exit_interval_before_the_live_successor_query() {
    // A live successor already answers the pid at first read, but
    // the row predates it: the predecessor's healthy witnessed exit
    // interval owns the row, so the read consults that interval
    // before spending a live cookie query.
    agreeing(|| {
        let (mut native, caller) = proven_system_native(false);
        retire_then_exits(&mut native, &[450]);
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000,
            &mut || Some(400_000),
        );
        assert!(native.scene.coordinator.adapter.live_id(7).is_some());
        native.scene.project(7, 400_010);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.answer(7, 1600, 5059);
        let row = native.row(41, 1, 7, 300, 0);
        native.witness(vec![row]);
        assert_eq!(
            native.cookies.queries, 0,
            "the exit interval answers before any live query"
        );
        assert_eq!(bound_census(&native), (1, 1, 0));
        assert_only_holder_edged(&native, caller);
    });
}

#[test]
fn a_system_scope_resight_consults_the_stamped_exit_before_the_new_successor() {
    // The row is read before its leader exit drains (owed, Absent,
    // no deferral); the exit then stamps cleanly and a live
    // successor arrives before the re-sight. The re-sight still
    // consults the stamped interval before querying the successor.
    agreeing(|| {
        let (mut native, caller) = proven_system_native(false);
        retire_then_exits(&mut native, &[]);
        let row = native.row(41, 1, 7, 300, 0);
        let read = native.stamps.read(native.domain, vec![row]);
        native.stage(read);
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            450,
        )));
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000,
            &mut || Some(400_000),
        );
        assert!(native.scene.coordinator.adapter.live_id(7).is_some());
        native.scene.project(7, 400_010);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.answer(7, 1600, 5059);
        native.witness(Vec::new());
        assert_eq!(
            native.cookies.queries, 0,
            "the stamped exit answers before any live query"
        );
        assert_eq!(bound_census(&native), (1, 1, 0));
        assert_only_holder_edged(&native, caller);
    });
}

#[test]
fn a_system_scope_successor_row_still_queries_and_binds_live() {
    // The exit-first reorder must not slow the live path: a row the
    // live successor fired after its own admission binds through the
    // usual live query, with no exit scan in front of it.
    agreeing(|| {
        let (mut native, _) = proven_system_native(false);
        retire_then_exits(&mut native, &[450]);
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000,
            &mut || Some(400_000),
        );
        let successor = native
            .scene
            .coordinator
            .adapter
            .live_id(7)
            .expect("successor admitted");
        native.scene.project(7, 400_010);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.answer(7, 1600, 5059);
        let row = native.row(5059, 3, 7, 500_000, 0);
        native.witness(vec![row]);
        assert_eq!(
            native.cookies.queries, 1,
            "the live row spends its live query"
        );
        assert_eq!(bound_census(&native), (1, 1, 0));
        assert_only_holder_edged(&native, successor);
    });
}

#[test]
fn a_system_scope_hot_predecessors_bind_before_the_live_successor_query() {
    // Scale shape of the exit-first reorder: 59 stamped hot
    // predecessors plus a live successor. Every predecessor row
    // binds its own holder with no live query, and the successor's
    // own row still binds live in the same staging.
    agreeing(|| {
        let (mut native, holders) = hot_pid_system_native(1100);
        stamp_hot_exits(&mut native, 7, 59);
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000,
            &mut || Some(400_000),
        );
        let successor = native
            .scene
            .coordinator
            .adapter
            .live_id(7)
            .expect("successor admitted");
        native.scene.project(7, 400_010);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.answer(7, 1600, 5059);
        let mut rows = hot_rows(&native, 0, 59);
        rows.push(native.row(5059, 7, 7, 500_000, 0));
        native.read(rows);
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            0,
            "no live-bindable row defers on the read path"
        );
        native.drain();
        native.read(Vec::new());
        native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(native.cookies.queries, 1, "only the successor row queries");
        assert_eq!(bound_census(&native), (60, 60, 0));
        let mut expected = holders[..59].to_vec();
        expected.push(successor);
        assert_holders_edged(&native, &expected);
    });
}

#[test]
fn a_system_scope_unhealthy_read_queries_the_live_successor_first() {
    // The exit-first reorder applies to healthy reads only: a row
    // read while unhealthy still queries its live successor first —
    // today's CookieMismatch with exactly one query — since
    // incomplete exit evidence must not select the retained path.
    agreeing(|| {
        let (mut native, _) = proven_system_native(false);
        retire_then_exits(&mut native, &[450]);
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000,
            &mut || Some(400_000),
        );
        assert!(native.scene.coordinator.adapter.live_id(7).is_some());
        native.scene.project(7, 400_010);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.answer(7, 1600, 5059);
        let row = native.row(41, 1, 7, 300, 0);
        let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, vec![row]) else {
            unreachable!("the scripted read constructs a witness batch");
        };
        batch.health.failures = vec!["scripted transport failure".into()];
        native.stage(NativeBatch::Witness(batch));
        native.witness(Vec::new());
        assert_eq!(
            native.cookies.queries, 1,
            "the unhealthy read spends its live query"
        );
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(
            native
                .scene
                .coordinator
                .registry
                .witness_census()
                .unbound
                .get(&UnboundReason::CookieMismatch)
                .copied(),
            Some(1),
            "the unhealthy read keeps today's live mismatch"
        );
    });
}

#[test]
fn a_system_scope_readable_post_proof_image_observes_the_exec() {
    // The post-proof re-sample also observes an image that was
    // unreadable at admission: the proven record carries the fresh
    // image with its exec observed, so the successor image's row
    // binds instead of refusing on the admission-time unknown.
    agreeing(|| {
        let mut scene = CaptureScene::new(2);
        scene.source.spawn(7, 500);
        scene.source.hide_ancestor_exe(7);
        let source = scene.source.clone();
        scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            50,
            &mut || {
                source.exec(7, 200, "/bin/successor");
                Some(200)
            },
        );
        let caller = scene.coordinator.adapter.live_id(7).expect("admitted");
        scene
            .coordinator
            .begin_capture_coverage(CaptureScopeCoverage::System);
        let mut native = NativeScene::over(scene, 0);
        native.scene.attach_all(100, ScopeCustody::System);
        native.scene.project(7, 120);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.scene.coordinator.engine.inputs.scope = Scope::System;
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        let record = native.scene.coordinator.adapter.record(caller).unwrap();
        assert_eq!(
            record.exe.as_ref().and_then(|exe| exe.path.as_deref()),
            Some("/bin/successor"),
            "the proven label is the post-proof image: {:?}",
            record.exe
        );
        assert!(record.exec_observed, "the post-proof image counts observed");
        assert_eq!(
            native.scene.coordinator.adapter.leader_alive_ns(caller),
            Some(200),
            "the liveness proof still stands"
        );
        retire_then_exits(&mut native, &[450]);
        let row = native.row(41, 1, 7, 300, 0);
        native.witness(vec![row]);
        assert_eq!(bound_census(&native), (1, 1, 0));
        assert_only_holder_edged(&native, caller);
    });
}

#[test]
fn a_system_scope_unhealthy_owed_row_queries_the_new_successor_first() {
    // Resight-side health gate: a row read while unhealthy (owed,
    // unsighted) whose exit stamps before a successor arrives still
    // queries the successor first on re-sight — the exit snapshot
    // of an unhealthy read never selects the retained path.
    agreeing(|| {
        let (mut native, _) = proven_system_native(false);
        retire_then_exits(&mut native, &[]);
        let row = native.row(41, 1, 7, 300, 0);
        let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, vec![row]) else {
            unreachable!("the scripted read constructs a witness batch");
        };
        batch.health.failures = vec!["scripted transport failure".into()];
        native.stage(NativeBatch::Witness(batch));
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(leader_exit_drain(
            native.domain,
            at,
            450,
        )));
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000,
            &mut || Some(400_000),
        );
        assert!(native.scene.coordinator.adapter.live_id(7).is_some());
        native.scene.project(7, 400_010);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.answer(7, 1600, 5059);
        native.witness(Vec::new());
        assert_eq!(
            native.cookies.queries, 1,
            "the unhealthy owed row spends its live query"
        );
        assert_eq!(bound_census(&native), (1, 0, 0));
        assert_eq!(
            native
                .scene
                .coordinator
                .registry
                .witness_census()
                .unbound
                .get(&UnboundReason::CookieMismatch)
                .copied(),
            Some(1),
            "the unhealthy owed row keeps today's live mismatch"
        );
    });
}

#[test]
fn a_system_scope_resight_live_row_spends_no_exit_scan() {
    // The re-sight gate must not tax the live path: an owed row
    // the live successor fired after its own admission re-sights
    // through the live query with no exit scan charged.
    agreeing(|| {
        let (mut native, _) = proven_system_native(false);
        retire_then_exits(&mut native, &[]);
        let row = native.row(5059, 3, 7, 500_000, 0);
        native.read(vec![row]);
        native.scene.source.spawn(7, 1600);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            300_000,
            &mut || Some(400_000),
        );
        let successor = native
            .scene
            .coordinator
            .adapter
            .live_id(7)
            .expect("successor admitted");
        native.scene.project(7, 400_010);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.answer(7, 1600, 5059);
        native.drain();
        native.read(Vec::new());
        assert_eq!(
            native.scene.coordinator.leader_exit.holder_pool.spent_for_test(),
            0,
            "the live re-sight charges no exit scan"
        );
        assert_eq!(
            native.cookies.queries, 1,
            "the live re-sight spends its live query"
        );
        assert_eq!(
            native.scene.coordinator.binder.owed_len_for_test(),
            0,
            "the live re-sight resolves without deferral"
        );
        native.witness(Vec::new());
        assert_eq!(bound_census(&native), (1, 1, 0));
        assert_only_holder_edged(&native, successor);
    });
}

#[test]
fn a_system_scope_clean_staging_files_no_exhaustion_aggregate() {
    // A staging with no deferral files nothing: the aggregate
    // only exists once a scan actually deferred past the pool, so
    // a clean run never carries an empty exhaustion row.
    let mut scene = CaptureScene::new(2);
    let coordinator = &mut scene.coordinator;
    coordinator.leader_exit.holder_pool.reset();
    assert!(coordinator.leader_exit.holder_pool.try_charge(1_000));
    coordinator.record_holder_pool_exhaustion();
    coordinator.registry.publish();
    assert!(
        coordinator.registry.gaps().is_empty(),
        "a clean staging files no exhaustion row: {:?}",
        coordinator.registry.gaps()
    );
}
