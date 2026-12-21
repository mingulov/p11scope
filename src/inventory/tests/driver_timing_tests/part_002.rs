
    #[test]
    fn length_stash_loss_discloses_named_gap_and_summary_counts() {
        let mut scene = driver_scene(2);
        scene.stub.receipt_free = true;
        // One failed read, then (3,1), flat, then (5,4): the
        // failure discloses one unknown gap, the rises one named
        // gap with exact counts that coalesce and accumulate.
        scene.stub.stash_loss_fail = std::collections::VecDeque::from([true, false, false, false]);
        scene.stub.stash_loss = std::collections::VecDeque::from([(3, 1), (3, 1), (5, 4)]);
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        let gaps_by_subject = |driver: &ClassicDriver<'_>, subject: &str| {
            driver
                .coordinator
                .registry()
                .gaps()
                .iter()
                .zip(driver.coordinator.registry().gap_repeats().iter())
                .filter(|(gap, _)| gap.subject == subject)
                .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
                .collect::<Vec<_>>()
        };
        let stash_counts = |driver: &ClassicDriver<'_>| {
            let lane = driver.semantic.as_ref().unwrap();
            let summary = lane.semantic_summary();
            (
                lane.length_stash_loss_disclosed(),
                summary.length_insert_failures,
                summary.length_stash_mismatches,
            )
        };
        // The first tick stages without committing: nothing disclosed.
        driver.on_tick();
        assert!(driver.semantic_staged, "the first tick stages");
        assert!(gaps_by_subject(&driver, "key sizes loss unknown").is_empty());
        assert!(gaps_by_subject(&driver, "key sizes lost some lengths").is_empty());
        assert_eq!(stash_counts(&driver), ((0, 0), 0, 0));
        // The failed read discloses one unknown gap, and no
        // counted loss (the counters never answered).
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
                gaps_by_subject(&driver, "key sizes loss unknown"),
                [(
                    "the length-stash counters could not be read; the summary may undercount until a later good read restores the exact cumulative totals"
                        .to_string(),
                    1
                )],
                "a failed read discloses one unknown gap"
            );
        assert!(gaps_by_subject(&driver, "key sizes lost some lengths").is_empty());
        assert_eq!(stash_counts(&driver), ((0, 0), 0, 0));
        // The rise to (3,1) discloses one named gap plus exact counts.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
                gaps_by_subject(&driver, "key sizes lost some lengths"),
                [(
                    "the length stash dropped retention (a full map or a stale row; exact counts in the semantic capture summary)"
                        .to_string(),
                    1
                )],
                "a rise discloses one named gap"
            );
        assert_eq!(stash_counts(&driver), ((3, 1), 3, 1));
        // A flat read discloses nothing new.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
            gaps_by_subject(&driver, "key sizes lost some lengths").len(),
            1
        );
        assert_eq!(
            gaps_by_subject(&driver, "key sizes lost some lengths")[0].1,
            1
        );
        assert_eq!(stash_counts(&driver), ((3, 1), 3, 1));
        // The next rise accumulates onto the same gap row and counts.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
            gaps_by_subject(&driver, "key sizes lost some lengths").len(),
            1
        );
        assert_eq!(
            gaps_by_subject(&driver, "key sizes lost some lengths")[0].1,
            2,
            "rises coalesce onto one gap row"
        );
        assert_eq!(stash_counts(&driver), ((5, 4), 5, 4));
    }

    #[test]
    fn stop_request_flushes_staged_evidence_before_retirement() {
        let mut scene = driver_scene(2);
        // Stashed quiet evidence awaits the stop; the producer is
        // already quiet, so the drain pre-flushes then quiesces.
        scene.stub.pending = true;
        scene.stub.quiesce = true;
        scene.lane.install_test_io(Box::new(scene.stub));
        // Seed an unpublished batch to exercise the stop hook's
        // fallback flush (ordinary receipt-bearing ticks now
        // publish immediately).
        let batch = scene
            .lane
            .tick(
                scene
                    .coordinator
                    .semantic_bindings_mut()
                    .bindings_for_tick(),
            )
            .unwrap();
        scene.coordinator.stage_semantic_batch(batch);
        scene.lane.note_semantic_staged();
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: true,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        assert!(driver.semantic_staged, "one quantum stages");
        assert_eq!(driver.coordinator.registry().instances().count(), 0);
        // The stop request flushes before native retirement would
        // run: the staged quantum publishes, the drain pre-flushes
        // stashed evidence, and H0 finishes.
        driver.on_stop_requested();
        assert!(
            !driver.semantic_staged,
            "the staged quantum publishes at stop request"
        );
        assert_eq!(
            driver.coordinator.registry().instances().count(),
            2,
            "staged plus pre-flushed evidence publish before retirement"
        );
        assert!(
            driver.semantic.as_ref().unwrap().is_finished(),
            "H0 stops at stop request"
        );
        // The post-retirement hook is a no-op once finished.
        driver.on_lane_stopped();
        assert_eq!(
            driver.coordinator.registry().instances().count(),
            2,
            "the safety net publishes nothing twice"
        );
    }

    #[test]
    fn terminal_sequence_polls_ring_loss_before_reading_stop_counts() {
        // Isolate from lines other tests on this thread warned: the
        // recorder is thread-local and every read drains.
        take_warned_for_test();
        // The counter stays flat through the terminal commits,
        // then rises: only a poll after the last commit discloses
        // it on the stop line. The poll count pins the rise to
        // that terminal poll rather than an earlier commit.
        let mut scene = driver_scene(2);
        scene.stub.receipt_free = true;
        // Quiescent with nothing pending: the drain commits no
        // batch, so the only polls are the Finish commit's and
        // the terminal poll's.
        scene.stub.quiesce = true;
        scene.stub.ring_loss = std::collections::VecDeque::from([0, 7]);
        let polls = scene.stub.ring_loss_polls.clone();
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        driver.semantic.as_mut().unwrap().note_shed_calls(3);
        driver.on_stop_requested();
        assert_eq!(
            take_warned_for_test(),
            vec![crate::inventory_semantics::semantic_stop_line(
                0, 0, 3, 7, 1, 0, 0, 0, 0
            )],
            "the stop line carries loss past the last terminal commit"
        );
        assert_eq!(
            polls.get(),
            2,
            "the rise lands on the terminal poll, not a commit"
        );
    }
