
    #[test]
    fn failed_bind_retry_reuses_h0_retained_arc_through_production_loop() {
        let mut lane = AttestedSemanticLane::start(
            operation_subset(),
            &Scope::Pid(std::process::id()),
            BackendSelection::Auto,
        )
        .expect("shell lane starts");
        let domain = lane.domain();
        let mut scene = CustodyScene::new();
        scene.coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(domain, 0)),
                ..ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        let pid = std::process::id();
        let caller = scene.admit(pid, 50);
        scene.map(caller, pid, 60);
        let module = scene.module.clone();
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        // H0 shares the bind domain exactly as a live lane would;
        // the scan proves the same image the coordinator proof
        // expects.
        let mut h0 = H0TestIo::new(domain);
        h0.io.output_image = Some(image);
        lane.install_test_io(Box::new(h0));
        let targets = vec![(caller, pid, 0u32, module)];
        let mut passed: Vec<Arc<PidPin>> = Vec::new();
        let mut minted: Vec<(Vec<ImageIdentity>, Arc<PidPin>)> = Vec::new();
        // The production bind loop over the lane's own refresh: the
        // refresh closure records each pass's offered pin and the
        // images plus effective custody Arc the lane reports.
        macro_rules! drive_pass {
            () => {{
                let mut refresh = |pin: Arc<PidPin>, slot: u32| {
                    passed.push(pin.clone());
                    let report = lane.refresh_candidate_with_custody(pin, slot)?;
                    minted.push((report.0.clone(), report.1.clone()));
                    Ok(report)
                };
                crate::inventory::bind_semantic_candidates(
                    &mut scene.coordinator,
                    domain,
                    &mut scene.identity,
                    &targets,
                    &mut refresh,
                );
            }};
        }
        // Pass N: the refresh accepts (H0 retains Arc A) but the
        // coordinator proof refuses without identity evidence.
        drive_pass!();
        assert!(
            scene.coordinator.semantic_bindings().get(caller).is_none(),
            "pass N binds nothing without identity evidence"
        );
        assert_eq!(passed.len(), 1);
        assert_eq!(minted[0].0, vec![image]);
        assert!(
            Arc::ptr_eq(&minted[0].1, &passed[0]),
            "H0 retains the exact pass-N refresh Arc"
        );
        // Pass N+1: identity evidence arrives; the retry duplicates
        // a fresh Arc B but must bind through H0's retained Arc A.
        scene.answer(pid, domain, 7);
        scene.bind_image(domain, vec![(7, 1, pid, 100)], 1_000);
        drive_pass!();
        assert_eq!(passed.len(), 2);
        assert!(
            !Arc::ptr_eq(&passed[0], &passed[1]),
            "each pass duplicates its pin fresh: the retry really offers Arc B"
        );
        assert_eq!(minted.len(), 2);
        assert_eq!(minted[1].0, vec![image]);
        assert!(
            Arc::ptr_eq(&minted[1].1, &passed[0]),
            "the retry receipt carries the retained Arc"
        );
        let bound = scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .expect("the retry binds after an accepted-refresh/failed-bind pass")
            .pin();
        assert!(
            Arc::ptr_eq(&bound, &passed[0]),
            "the retry binding shares H0's retained Arc A, not the fresh duplicate"
        );
        // The retry receipt finalizes through the lane: the next
        // tick stages the stashed retry proof and the commit
        // registers it against the retained Arc.
        let batch = {
            let bindings = scene
                .coordinator
                .semantic_bindings_mut()
                .bindings_for_tick();
            lane.tick(bindings).unwrap()
        };
        assert!(
            !batch.is_empty(),
            "the tick batch carries the stashed retry proof"
        );
        scene.coordinator.stage_semantic_batch(batch);
        scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut lane))
            .unwrap();
        let gaps: Vec<(String, String)> = scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect();
        assert!(
            !gaps.iter().any(|gap| gap.0 == "semantic receipt refused"),
            "the retry proof validates through the retained Arc: {gaps:?}"
        );
        assert_eq!(
            scene.coordinator.registry().instances().count(),
            1,
            "the retry receipt registers one instance at commit"
        );
    }

    /// Stash overflow preserves the fault-era invalidation: with
    /// 1024 pending calls, the next audit emits the FaultEra
    /// invalidation first and resolves all 1024 calls behind it, so
    /// the refresh report holds 1025 outcomes against the 1024-item
    /// stash. The shed outcome must be a call, never the
    /// invalidation: the merged batch finalizes the exact
    /// H0-minted loss boundary through the production commit.
    #[test]
    fn stash_overflow_preserves_fault_era_invalidation_at_1024_pending() {
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        let mut fixture = bound_lane_scene(image);
        let domain = fixture.lane.domain();
        let mut h0 = H0TestIo::new(domain);
        h0.io.output_image = Some(image);
        // Image 7 never scans: every record parks Pending.
        h0.io.fail_cookie = Some(image.task_cookie);
        for _ in 0..MAX_PENDING {
            h0.io.call(image.task_cookie, 0);
        }
        let parked = h0.tick(domain).unwrap();
        assert!(
            parked.is_empty(),
            "all 1024 records park pending with no scan to resolve them"
        );
        // The fault era moves: the next audit invalidates first,
        // then resolves every pending call behind it.
        h0.io.health.push_back(Ok(Health {
            fault: 1,
            sticky: 0,
        }));
        let pin: Arc<PidPin> = Arc::new(
            fixture
                .scene
                .coordinator
                .adapter()
                .live_pin(std::process::id())
                .and_then(|(_, pin)| pin.try_clone().ok())
                .unwrap(),
        );
        let (images, _effective) = h0.refresh(pin, 0).unwrap();
        assert!(images.is_empty());
        assert_eq!(
            h0.shed, 1,
            "1025 outcomes against the 1024-item stash shed exactly one"
        );
        fixture.lane.install_test_io(Box::new(h0));
        // The next lane tick merges the stashed evidence and the
        // pass commit finalizes it: H2 must see the exact
        // H0-minted FaultEra boundary, not a refusal count.
        let batch = {
            let bindings = fixture
                .scene
                .coordinator
                .semantic_bindings_mut()
                .bindings_for_tick();
            fixture.lane.tick(bindings).unwrap()
        };
        assert!(
            !batch.is_empty(),
            "the tick batch carries the stashed overflow evidence"
        );
        fixture.scene.coordinator.stage_semantic_batch(batch);
        fixture
            .scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut fixture.lane))
            .unwrap();
        assert_eq!(
            fixture.lane.take_last_conversion_barrier(),
            Some(MAX_PENDING as u64 + 1),
            "the FaultEra invalidation survives the stash: its position fences conversion"
        );
    }

    /// Quiet registration end to end through the production lane
    /// and finalizer: a no-call refresh proves the quiet provider's
    /// partition, the proof waits the normal 1s pass schedule, the
    /// next lane tick stages it, and the pass commit finalizes it
    /// into one registration. Past the receipt window the same
    /// proof refuses through the audited path and registers
    /// nothing.
    #[test]
    fn quiet_refresh_registers_through_next_tick_batch() {
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        for buffered in [false, true] {
            let mut fixture = bound_lane_scene(image);
            let domain = fixture.lane.domain();
            let mut h0 = H0TestIo::new(domain);
            h0.io.output_image = Some(image);
            let pin: Arc<PidPin> = Arc::new(
                fixture
                    .scene
                    .coordinator
                    .adapter()
                    .live_pin(std::process::id())
                    .and_then(|(_, pin)| pin.try_clone().ok())
                    .unwrap(),
            );
            // The production refresh: one accepted no-call scan,
            // stashed for the next tick batch.
            let (images, _effective) = h0.refresh(pin, 0).unwrap();
            assert_eq!(images, vec![image]);
            assert_eq!(h0.shed, 0);
            assert!(h0.has_pending_evidence());
            // The normal pass schedule (1s) or past the receipt
            // window (3s > 2s pending): only timing differs.
            h0.io.now += Duration::from_secs(if buffered { 3 } else { 1 });
            fixture.lane.install_test_io(Box::new(h0));
            // The next tick batch through the lane, finalized by
            // the pass commit beside the physical evidence.
            let batch = {
                let bindings = fixture
                    .scene
                    .coordinator
                    .semantic_bindings_mut()
                    .bindings_for_tick();
                fixture.lane.tick(bindings).unwrap()
            };
            assert!(
                !batch.is_empty(),
                "the tick batch carries the stashed quiet proof"
            );
            fixture.scene.coordinator.stage_semantic_batch(batch);
            fixture
                .scene
                .coordinator
                .commit_batch_with_semantics(false, Some(&mut fixture.lane))
                .unwrap();
            let gaps: Vec<(String, String)> = fixture
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .map(|gap| (gap.subject.clone(), gap.reason.clone()))
                .collect();
            if buffered {
                assert_eq!(
                    fixture.scene.coordinator.registry().instances().count(),
                    0,
                    "an expired proof registers nothing"
                );
                assert!(
                    gaps.contains(&(
                        "semantic receipt refused".to_string(),
                        "deadline".to_string()
                    )),
                    "the expired proof refuses through the audited path: {gaps:?}"
                );
                continue;
            }
            assert!(
                !gaps.iter().any(|gap| gap.0 == "semantic receipt refused"),
                "the fresh proof validates: {gaps:?}"
            );
            assert_eq!(
                fixture.scene.coordinator.registry().instances().count(),
                1,
                "the quiet proof registers one instance at commit"
            );
        }
    }

    /// Drive a quiet refresh receipt through ClassicDriver using
    /// H0's actual minting, stash merge and receipt validator. The
    /// original proof clock ages before the driver stages it.
    fn classic_tick_with_aged_refresh(remaining: Duration) -> CustodyScene {
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        let mut fixture = bound_lane_scene(image);
        let domain = fixture.lane.domain();
        let pin = fixture
            .scene
            .coordinator
            .semantic_bindings()
            .find_by_image(domain, image)
            .unwrap()
            .pin();
        let mut h0 = H0TestIo::new(domain);
        h0.io.output_image = Some(image);
        h0.capture.limits.pending_for = Duration::from_secs(2);
        let staged_at = Instant::now();
        h0.io.now = staged_at - (Duration::from_secs(2) - remaining);
        let (images, retained) = h0.refresh(pin.clone(), 0).unwrap();
        assert_eq!(images, vec![image]);
        assert!(Arc::ptr_eq(&retained, &pin));
        assert!(h0.has_pending_evidence());
        assert_eq!(
            h0.last_refresh_deadline
                .unwrap()
                .saturating_duration_since(staged_at),
            remaining,
            "the original H0 receipt has the selected lifetime at staging"
        );
        // Aging preserves the minted deadline: no re-proof or new
        // receipt is supplied by this no-call tick.
        h0.io.now = staged_at;
        fixture.lane.install_test_io(Box::new(h0));
        let _lane = crate::inventory::classic_semantic_tick_for_test(
            &mut fixture.scene.coordinator,
            fixture.lane,
        );
        fixture.scene
    }

    #[test]
    fn short_lived_refresh_receipt_commits_through_classic_driver() {
        for (remaining, expected_instances) in
            [(Duration::from_millis(300), 1), (Duration::ZERO, 0)]
        {
            let scene = classic_tick_with_aged_refresh(remaining);
            assert_eq!(
                scene.coordinator.registry().instances().count(),
                expected_instances,
                "original remaining={remaining:?}: registration follows real H0 validation"
            );
            let refusals: Vec<&str> = scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .filter(|gap| gap.subject == "semantic receipt refused")
                .map(|gap| gap.reason.as_str())
                .collect();
            if remaining.is_zero() {
                assert_eq!(refusals, vec!["deadline"]);
            } else {
                assert!(
                    refusals.is_empty(),
                    "fresh receipt refuses nothing: {refusals:?}"
                );
            }
        }
    }

    #[test]
    fn longer_lived_refresh_receipt_commits_through_classic_driver() {
        // Above the old 1s threshold, publication still must be
        // prompt: later tick scheduling cannot guarantee the
        // remaining original receipt window will survive.
        let scene = classic_tick_with_aged_refresh(Duration::from_millis(1_500));
        assert_eq!(scene.coordinator.registry().instances().count(), 1);
        assert!(
            scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .all(|gap| gap.subject != "semantic receipt refused")
        );
    }

    /// Terminal drain through production with real H0 receipts
    /// under delayed quiescence: Q arrives after 4 servicing
    /// quanta, each aging H0 1s (4s total, past the 2s receipt
    /// window). Every drained batch commits promptly in its own
    /// quantum through the production drain and receipt finalizer,
    /// so the drained Init/Sign pair validates fresh and completes
    /// one operation. Both orders run: a receipt minted by the
    /// drain itself, and a refresh receipt stashed before the stop
    /// (flushed by the drain's pre-flush).
    #[test]
    fn prompt_drain_commits_complete_operation_under_delayed_quiescence() {
        use crate::discovery::caller_registry::instance_input::InstanceReason;

        for prestashed in [false, true] {
            let image = ImageIdentity {
                task_cookie: 7,
                exec_id: 1,
            };
            let mut fixture = bound_lane_scene(image);
            let domain = fixture.lane.domain();
            let mut h0 = H0TestIo::new(domain);
            h0.io.output_image = Some(image);
            h0.io.semantic_call("C_SignInit", 0, 0);
            h0.io.records.back_mut().unwrap().base.event.image = image;
            h0.io.semantic_call("C_Sign", 0, 0);
            h0.io.records.back_mut().unwrap().base.event.image = image;
            if prestashed {
                // A quiet refresh proves the partition before the
                // stop; its proof waits stashed for the pre-flush.
                let pin: Arc<PidPin> = Arc::new(
                    fixture
                        .scene
                        .coordinator
                        .adapter()
                        .live_pin(std::process::id())
                        .and_then(|(_, pin)| pin.try_clone().ok())
                        .unwrap(),
                );
                let (images, _effective) = h0.refresh(pin, 0).unwrap();
                assert_eq!(images, vec![image]);
                assert!(h0.has_pending_evidence());
            }
            // Delayed quiescence: Q after 4 quanta of the 5s stop
            // budget, each quantum aging H0 1s. The 4s total passes
            // the 2s receipt window: only prompt per-quantum
            // commits validate fresh.
            assert!(
                Duration::from_secs(4) < crate::run::STOP_QUIESCE_BUDGET,
                "the delayed quiescence fits the stop budget"
            );
            h0.tick_advance = Duration::from_secs(1);
            h0.quiesce_after = 4;
            fixture.lane.install_test_io(Box::new(h0));
            let summary = fixture.lane.run_semantic_drain_committing(
                &mut fixture.scene.coordinator,
                &[],
                Instant::now,
            );
            assert!(summary.quiesced, "prestashed={prestashed}: quiesces");
            assert!(
                summary.final_drain,
                "prestashed={prestashed}: drains exactly to Q"
            );
            assert!(
                !summary.semantic_loss,
                "prestashed={prestashed}: no semantic loss"
            );
            assert_eq!(
                summary.drain_batches, 1,
                "prestashed={prestashed}: exactly the Init/Sign quantum commits"
            );
            // H0 stops once, after every drained batch published;
            // the terminal Finish batch commits separately.
            let finish = fixture.lane.finish_semantic_stop().unwrap();
            fixture.scene.coordinator.stage_semantic_batch(finish);
            fixture
                .scene
                .coordinator
                .commit_batch_with_semantics(false, Some(&mut fixture.lane))
                .unwrap();
            let gaps: Vec<(String, String)> = fixture
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .map(|gap| (gap.subject.clone(), gap.reason.clone()))
                .collect();
            assert!(
                !gaps.iter().any(|gap| gap.0 == "semantic receipt refused"),
                "prestashed={prestashed}: the drained proof validates: {gaps:?}"
            );
            assert_eq!(
                operation_edge_rows(&fixture.scene),
                vec![(Some(2), 0, true, 1, 1)],
                "prestashed={prestashed}: the drained Init/Sign pair completes one operation; \
                     the terminal stop discloses lossy"
            );
            let reasons: Vec<InstanceReason> = fixture
                .scene
                .coordinator
                .registry()
                .instance_semantic_edges()
                .next()
                .unwrap()
                .reasons
                .iter()
                .copied()
                .collect();
            assert_eq!(
                reasons,
                vec![InstanceReason::SemanticLoss, InstanceReason::CaptureStopped],
                "prestashed={prestashed}: only the terminal stop fences the completed \
                     operation (boundary plus cause)"
            );
        }
    }

    /// Prompt commitment retains no batches across quanta: the SAME
    /// 2600-record population drains through the production committing
    /// drain over 4 vs 16 serviced quanta. The population mixes 2400
    /// completing file-0 Init/Sign pairs at zero fault (genuine
    /// completions, so the run is not vacuous), 100 max-stamp-fault
    /// file-0 calls (fault outcomes on the completing path), and 100
    /// max-stamp-fault file-1 calls. Stamp fault routes before scan
    /// queueing, so both fault cohorts resolve as FaultEra outcomes
    /// on the collecting ticks: nothing parks in `awaiting`, and the
    /// configured file-1 scan fault is never attempted. The
    /// engagement asserts pin this disposition (200 FaultEra routes,
    /// completing-path scans only) so the coverage claim stays
    /// honest. At the 1024-record tick limit the population
    /// commits as exactly 3 batches (1024/1024/552) in both runs;
    /// the extra 12 empty quanta retain nothing — live requested
    /// bytes, pool charges and completed operations are identical,
    /// proving serviced quanta never accumulate batches.
    #[test]
    fn prompt_drain_many_quanta_retain_no_batches() {
        struct Run {
            live_bytes: usize,
            peak_bytes: usize,
            cumulative_requested_bytes: usize,
            allocation_requests: usize,
            pool_charged_delta: usize,
            completed: u64,
        }

        let mut runs = Vec::new();
        for quanta in [4usize, 16usize] {
            let image = ImageIdentity {
                task_cookie: 7,
                exec_id: 1,
            };
            let mut fixture = bound_lane_scene(image);
            let domain = fixture.lane.domain();
            let mut h0 = H0TestIo::new(domain);
            h0.io.output_image = Some(image);
            // Held calls: file-1 scans fail, so these stay in
            // `awaiting` across every serviced quantum, at max fault.
            h0.io.fail_file = Some(1);
            for index in 0..100 {
                let name = if index % 2 == 0 {
                    "C_SignInit"
                } else {
                    "C_Sign"
                };
                h0.io.semantic_call(name, 1, u32::MAX);
                h0.io.records.back_mut().unwrap().base.event.image = image;
            }
            // Max-fault outcomes on the completing path.
            for index in 0..100 {
                let name = if index % 2 == 0 {
                    "C_SignInit"
                } else {
                    "C_Sign"
                };
                h0.io.semantic_call(name, 0, u32::MAX);
                h0.io.records.back_mut().unwrap().base.event.image = image;
            }
            // Genuine completions at zero fault: 1200 Init/Sign pairs.
            for index in 0..2400 {
                let name = if index % 2 == 0 {
                    "C_SignInit"
                } else {
                    "C_Sign"
                };
                h0.io.semantic_call(name, 0, 0);
                h0.io.records.back_mut().unwrap().base.event.image = image;
            }
            // 16 quanta age 1.6s: inside the 2s receipt window, so
            // prompt commits validate fresh in both runs.
            h0.tick_advance = Duration::from_millis(100);
            h0.quiesce_after = quanta;
            let engagement = h0.engagement.clone();
            fixture.lane.install_test_io(Box::new(h0));
            let pool_before = fixture
                .scene
                .coordinator
                .registry()
                .semantic_resource_snapshot();
            let (summary, peak, allocs, requested) = crate::test_alloc::counted_peak_during(|| {
                fixture.lane.run_semantic_drain_committing(
                    &mut fixture.scene.coordinator,
                    &[],
                    Instant::now,
                )
            });
            assert!(!peak.incomplete, "quanta={quanta}: peak tracked");
            assert!(summary.quiesced, "quanta={quanta}: quiesces");
            assert_eq!(
                summary.drain_batches, 3,
                "quanta={quanta}: 2600 records commit as 3 batches"
            );
            let pool_after = fixture
                .scene
                .coordinator
                .registry()
                .semantic_resource_snapshot();
            let rows = operation_edge_rows(&fixture.scene);
            assert_eq!(rows.len(), 1, "quanta={quanta}: one edge row");
            let started = rows[0].3;
            let completed = rows[0].4;
            assert!(
                completed > 0,
                "quanta={quanta}: genuine pairs complete; the run is not vacuous"
            );
            // Fault engagement: both max-stamp cohorts
            // fault-route through the real router (200 FaultEra
            // outcomes, all on the collecting ticks), while scans
            // run only on the completing file-0 path (one per
            // collecting tick). Stamp fault routes before scan
            // queueing, so the configured file-1 scan fault is
            // never attempted and nothing parks in `awaiting` —
            // the disposition below pins what the fault setup
            // really covers, not just what it configures.
            let engagement = engagement.borrow();
            println!(
                "H3_MEM_PROMPT_DRAIN_ENGAGEMENT {{\"quanta\": {quanta}, \
                     \"started\": {started}, \"completed\": {completed}, \
                     \"ticks\": {}, \"awaiting_max\": {}, \
                     \"attempted_files\": {:?}, \
                     \"faultera_total\": {}}}",
                engagement.ticks,
                engagement.awaiting_max,
                engagement.attempted_files,
                engagement.faultera_total,
            );
            assert_eq!(
                engagement.faultera_total, 200,
                "quanta={quanta}: both max-stamp cohorts fault-route"
            );
            assert_eq!(
                engagement.attempted_files,
                vec![0, 0, 0],
                "quanta={quanta}: scans run only on the completing path"
            );
            runs.push((
                quanta,
                Run {
                    live_bytes: peak.live_bytes,
                    peak_bytes: peak.peak_bytes,
                    cumulative_requested_bytes: requested,
                    allocation_requests: allocs,
                    pool_charged_delta: pool_after
                        .charged_bytes
                        .saturating_sub(pool_before.charged_bytes),
                    completed,
                },
            ));
        }
        let (short_quanta, short) = &runs[0];
        let (long_quanta, long) = &runs[1];
        assert_eq!(
            (long.live_bytes, long.pool_charged_delta, long.completed),
            (short.live_bytes, short.pool_charged_delta, short.completed),
            "the extra {} serviced quanta retain nothing",
            long_quanta - short_quanta
        );
        assert!(
            long.peak_bytes >= long.live_bytes
                && long.cumulative_requested_bytes >= long.peak_bytes,
            "peak labels order: cumulative >= peak >= live"
        );
        for (quanta, run) in &runs {
            println!(
                "H3_MEM_PROMPT_DRAIN {{\"quanta\": {quanta}, \
                     \"drain_batches\": 3, \
                     \"peak_live_retained_bytes\": {}, \
                     \"peak_transient_bytes\": {}, \
                     \"cumulative_requested_bytes\": {}, \
                     \"allocation_requests\": {}, \
                     \"pool_charged_delta_bytes\": {}, \
                     \"completed\": {}}}",
                run.live_bytes,
                run.peak_bytes - run.live_bytes,
                run.cumulative_requested_bytes,
                run.allocation_requests,
                run.pool_charged_delta,
                run.completed,
            );
        }
    }
