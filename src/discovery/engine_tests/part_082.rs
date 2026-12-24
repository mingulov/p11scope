    fn changed_loss_overrun(prior: u64, changed: u64) {
        let (mut engine, mut io) = fixture();
        io.loss.set(Ok(prior));
        seed(&mut engine, &mut io);
        calls(&io, 20, 11, 0);
        io.cookie.set(Some(11));
        service(&mut engine, &mut io);
        empty(&io);
        let id = *engine.trace.trace_seeds.keys().next().unwrap();
        assert!(io.proof.test_health_interval().is_some());
        let epoch = io.proof.test_epoch();
        io.loss.set(Ok(changed));
        io.expire_health.set(true);
        engine
            .with_trace_frame(&mut io, |_engine, io, work| {
                assert_eq!(io.refresh_health(work), Err(TraceWorkError::Deferred));
                assert_eq!(work.external_read(&io.proof), Err(TraceWorkError::Deferred));
                Ok(())
            })
            .unwrap();
        assert!(
            io.proof.test_epoch() > epoch,
            "an observed finite change must invalidate even after the read overruns"
        );
        assert_eq!(
            io.proof.test_health_interval(),
            None,
            "overrun cannot publish a successful health horizon"
        );
        assert_eq!(
            io.proof.test_problem(id),
            Some(TraceProofUnknown::LifecycleLoss)
        );
        io.expire_health.set(false);
        io.loss.set(Ok(prior));
        engine
            .with_trace_frame(&mut io, |_engine, io, work| {
                let _ = io.refresh_health(work);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            io.proof.test_problem(id),
            Some(TraceProofUnknown::LifecycleLoss),
            "returning to the old finite baseline never heals the old sample"
        );
        engine.drop_trace_seed(id);
        for _ in 0..8 {
            service(&mut engine, &mut io);
        }
        assert_eq!(
            engine.trace.trace_seeds.len(),
            1,
            "a fresh post-loss sample may be admitted"
        );
        calls(&io, io.proof.test_time() + 1, 11, 0);
        let mut accepted = Vec::new();
        for _ in 0..8 {
            empty(&io);
            accepted.extend(service(&mut engine, &mut io));
            if !accepted.is_empty() {
                break;
            }
        }
        assert_eq!(accepted.len(), 1, "fresh post-loss proof can settle");
    }
    #[test]
    fn detailed_proof_fix_finite_loss_increase_after_read_expiry() {
        changed_loss_overrun(0, 1);
    }
    #[test]
    fn detailed_proof_fix_finite_loss_regression_after_read_expiry() {
        changed_loss_overrun(1, 0);
    }
    fn trace_batch(engine: &mut Engine, required_rejection: bool) -> DiscoveryBatchOutcome {
        let mut record = exec_record_for(FAKE_PID_FLOOR + 1);
        if required_rejection {
            record.kind = u8::MAX;
        }
        let mut session = ScriptedSession::default();
        let mut collect = |_session: &mut dyn EngineSession| Ok((Vec::new(), 0));
        let deadline = crate::attach::monotonic_ns().unwrap() + 500_000_000;
        engine
            .apply_discovery_batch_with(
                &mut session,
                vec![record],
                0,
                true,
                false,
                &mut collect,
                Some(deadline),
            )
            .unwrap()
    }
    #[test]
    fn detailed_proof_fix_expired_trace_frame_cannot_false_complete_pause_batch() {
        let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
        let (_, mut io) = fixture();
        engine.frame.frame_work_budget_ns = 0;
        engine
            .with_trace_frame(&mut io, |engine, _io, _work| {
                engine.set_pause_owned_batch(true);
                let outcome = trace_batch(engine, true);
                engine.set_pause_owned_batch(false);
                assert!(
                    !outcome.required_complete,
                    "a rejected required record cannot be queued while the pause reports complete"
                );
                assert!(
                    engine.intake.pending_discovery_records.is_empty(),
                    "pause dispatch is independent of the expired outer live frame"
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(engine.frame.frame_deadline_ns, None);
    }
    #[test]
    fn detailed_proof_fix_pause_applies_accepted_record_after_trace_expiry() {
        let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
        let (_, mut io) = fixture();
        engine.frame.frame_work_budget_ns = 0;
        engine
            .with_trace_frame(&mut io, |engine, _io, _work| {
                let outcome = trace_batch(engine, false);
                assert!(outcome.required_complete);
                assert!(
                    engine.intake.pending_discovery_records.is_empty(),
                    "accepted required work is dispatched inside the valid pause deadline"
                );
                assert!(!engine.frame.frame_deferred);
                Ok(())
            })
            .unwrap();
    }
    #[test]
    fn detailed_proof_fix_live_batch_inherits_expired_trace_deadline_and_restores_pause() {
        let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
        let (_, mut io) = fixture();
        engine.frame.frame_work_budget_ns = 0;
        engine.with_trace_frame(&mut io, |engine, io, work| {
            let deadline = Some(work.state.as_ref().unwrap().lock().unwrap().deadline);
            engine.with_trace_frame(io, |engine, _io, _nested| {
                engine.with_live_frame(|engine| {
                    assert_eq!(engine.frame.frame_deadline_ns, deadline);
                    assert!(trace_batch(engine, true).required_complete);
                    assert_eq!(engine.intake.pending_discovery_records.len(), 1);
                    Err::<(), _>(anyhow::anyhow!("scope restoration fixture"))
                }).unwrap_err();
                assert!(!trace_batch(engine, true).required_complete,
                    "after leaving live scope the real pause batch must dispatch its required work");
                assert!(engine.intake.pending_discovery_records.is_empty());
                Ok(())
            })
        }).unwrap();
        assert_eq!(engine.frame.frame_deadline_ns, None);
        assert!(!engine.frame.frame_deferred);
    }
    fn add_child_view(engine: &mut Engine, id: u32) -> Children {
        // Custody before readiness: the guard owns the child
        // across the fallible open, then moves into the returned
        // table (whose ParkedSleep elements own kill+wait on drop).
        let guard =
            ParkedSleep::spawn_unparked(std::process::Command::new("/bin/sleep").arg("600"));
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(id), guard.pid()).unwrap());
        Children(vec![guard])
    }
    #[test]
    fn detailed_proof_fix_persistent_partial_sample_serves_other_view_and_phases() {
        let (mut engine, mut io) = fixture();
        let children = add_child_view(&mut engine, 1);
        let good_pid = children.0[0].pid();
        io.slow_sample.set(Some(ProcessViewId::for_test(0)));
        for _ in 0..16 {
            service(&mut engine, &mut io);
            assert_eq!(
                io.proof.usage().1,
                engine.trace.trace_seeds.len() * 14,
                "every partial sample frees its entire charged scratch"
            );
            assert!(!engine.trace.trace_by_view.contains_key(&ProcessViewId::for_test(0)));
        }
        assert!(
            engine.trace.trace_by_view.contains_key(&ProcessViewId::for_test(1)),
            "persistent mid-read deferral cannot pin the first sampling slot"
        );
        calls_pid(&io, good_pid, io.proof.test_time() + 1, 11, 0);
        io.cookie.set(Some(11));
        let mut accepted = Vec::new();
        for _ in 0..24 {
            empty(&io);
            accepted.extend(service(&mut engine, &mut io));
            if !accepted.is_empty() {
                break;
            }
        }
        assert_eq!(
            accepted.len(),
            1,
            "arming, later health and settlement remain fair"
        );
        assert_eq!(accepted[0].key().pid, good_pid);
        assert!(!engine.trace.trace_by_view.contains_key(&ProcessViewId::for_test(0)));
        io.slow_sample.set(None);
        for _ in 0..16 {
            service(&mut engine, &mut io);
        }
        assert!(
            engine.trace.trace_by_view.contains_key(&ProcessViewId::for_test(0)),
            "a deferred view gets a later complete retry"
        );
        assert!(io.proof.usage().0 <= 16384 && io.proof.usage().1 <= 8 * 1024 * 1024);
    }
    #[test]
    fn detailed_proof_fix_persistent_cookie_deferral_serves_other_candidate() {
        let (mut engine, mut io) = fixture();
        let children = add_child_view(&mut engine, 1);
        let good_pid = children.0[0].pid();
        for _ in 0..4 {
            service(&mut engine, &mut io);
        }
        assert_eq!(engine.trace.trace_seeds.len(), 2);
        calls(&io, io.proof.test_time() + 1, 11, 0);
        calls_pid(&io, good_pid, io.proof.test_time() + 1, 11, 0);
        io.cookie.set(Some(11));
        io.slow_cookie_pid.set(Some(std::process::id()));
        let mut accepted = Vec::new();
        for _ in 0..24 {
            empty(&io);
            accepted.extend(service(&mut engine, &mut io));
            if !accepted.is_empty() {
                break;
            }
        }
        assert_eq!(
            accepted.len(),
            1,
            "an original-pin cookie read that always overruns cannot starve a healthy candidate"
        );
        assert_eq!(accepted[0].key().pid, good_pid);
        assert!(engine.trace.trace_by_view.contains_key(&ProcessViewId::for_test(0)));
        io.slow_cookie_pid.set(None);
        for _ in 0..16 {
            empty(&io);
            accepted.extend(service(&mut engine, &mut io));
            if accepted.len() == 2 {
                break;
            }
        }
        assert_eq!(
            accepted.len(),
            2,
            "the partial confirmation candidate is retained for retry"
        );
        assert!(io.proof.usage().0 <= 16384 && io.proof.usage().1 <= 8 * 1024 * 1024);
    }

    pub(crate) fn cgroup_fixture() -> (Engine, Io) {
        let (mut engine, mut io) = fixture();
        let scope = Scope::Cgroup {
            id: 1,
            path: "/retained-only".into(),
            dir: std::sync::Arc::new(std::fs::File::open("/dev/null").unwrap()),
        };
        io.proof = ProofSession::test_scope(&scope, true);
        io.proof.test_set_time(100);
        engine.inputs.scope = scope;
        (engine, io)
    }
    pub(crate) fn cgroup_sampled() -> (Engine, Io, SeedId) {
        let (mut engine, mut io) = cgroup_fixture();
        service(&mut engine, &mut io);
        calls(&io, 101, 11, 0);
        io.cookie.set(Some(11));
        for _ in 0..3 {
            assert!(service(&mut engine, &mut io).is_empty());
        }
        assert_eq!(io.samples.get(), 1);
        let id = *engine.trace.trace_by_view.get(&ProcessViewId::for_test(0)).unwrap();
        assert!(
            io.proof
                .test_cgroup_snapshot(id)
                .unwrap()
                .completed
                .is_some()
        );
        (engine, io, id)
    }
    pub(crate) fn cgroup_verified_engine() -> (Engine, Io, VerifiedTraceSeed) {
        let (mut engine, mut io, _) = cgroup_sampled();
        calls(&io, io.proof.test_time() + 10, 11, 0);
        assert!(service(&mut engine, &mut io).is_empty());
        io.proof.test_tick();
        empty(&io);
        let mut accepted = service(&mut engine, &mut io);
        assert_eq!(accepted.len(), 1);
        (engine, io, accepted.pop().unwrap())
    }
    pub(crate) fn cgroup_verified_fixture() -> (ProofSession, VerifiedTraceSeed) {
        let (engine, io, receipt) = cgroup_verified_engine();
        drop(engine);
        (io.proof, receipt)
    }
    pub(crate) fn retire_original_view(engine: &mut Engine) {
        engine.view_table.views.clear();
        engine.release_view_id(ProcessViewId::for_test(0));
    }
    pub(crate) fn reopen_original_view(engine: &mut Engine) {
        assert!(engine.view_table.views.is_empty());
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap());
    }
    fn no_cgroup_io(io: &Io) {
        assert_eq!(
            (
                io.samples.get(),
                io.cookie_reads.get(),
                io.health_reads.get()
            ),
            (0, 0, 0),
            "registration and CALL metadata must perform no external read"
        );
    }
    #[test]
    fn cgroup_trace_bracket_zero_exec_id_positive_and_zero_cookie_refusal() {
        for cookie in [0, 11] {
            let (mut engine, mut io) = cgroup_fixture();
            assert!(service(&mut engine, &mut io).is_empty());
            calls(&io, 101, cookie, 0);
            io.cookie.set(Some(cookie));
            for _ in 0..3 {
                assert!(service(&mut engine, &mut io).is_empty());
            }
            if cookie == 0 {
                assert_eq!(io.samples.get(), 0);
                continue;
            }
            assert_eq!(io.samples.get(), 1, "fresh CALL must drive the real sample");
            let upper = io.proof.test_time() + 1;
            calls(&io, upper, cookie, 0);
            assert!(service(&mut engine, &mut io).is_empty());
            io.proof.test_tick();
            empty(&io);
            let accepted = service(&mut engine, &mut io);
            assert_eq!(
                accepted.len(),
                1,
                "both independent later horizons prove a bracket"
            );
            assert_eq!(accepted[0].key().exec_id, 0);
            assert_eq!(accepted[0].path(), "/owned/fixture");
            assert!(accepted[0].eligible_after_ns() < upper);
            assert_eq!(io.proof.usage(), (1, 14));
            drop(accepted);
            assert_eq!(io.proof.usage(), (0, 0));
        }
    }
    #[test]
    fn cgroup_trace_bracket_full_sample_and_upper_producer_time() {
        let (mut engine, mut io) = cgroup_fixture();
        service(&mut engine, &mut io);
        calls(&io, 101, 11, 0);
        io.cookie.set(Some(11));
        for _ in 0..3 {
            service(&mut engine, &mut io);
        }
        assert_eq!(io.samples.get(), 1);
        // A record copied late but produced before S1 is not upper evidence.
        calls(&io, 102, 11, 0);
        service(&mut engine, &mut io);
        empty(&io);
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(io.samples.get(), 1, "completed sample is never restarted");
        calls(&io, io.proof.test_time() + 1, 11, 0);
        service(&mut engine, &mut io);
        io.proof.test_tick();
        empty(&io);
        assert_eq!(service(&mut engine, &mut io).len(), 1);
    }
    #[test]
    fn cgroup_trace_bracket_single_budget_restart_keeps_first_deadline() {
        let (mut engine, mut io) = cgroup_fixture();
        service(&mut engine, &mut io);
        calls(&io, 101, 11, 0);
        io.cookie.set(Some(11));
        io.slow_sample.set(Some(ProcessViewId::for_test(0)));
        for _ in 0..4 {
            service(&mut engine, &mut io);
        }
        assert_eq!(io.samples.get(), 2, "only one budget restart is permitted");
        assert_eq!(
            io.proof.usage(),
            (1, 0),
            "parked failure retains only its cooldown entry"
        );
        let deadline = io.proof.test_pending_times(std::process::id()).unwrap().2;
        let id = *engine.trace.trace_by_view.get(&ProcessViewId::for_test(0)).unwrap();
        let state = io.proof.test_cgroup_snapshot(id).unwrap();
        assert_eq!(state.starts, 2);
        assert!(state.parked && state.completed.is_none());
        assert_eq!(deadline, state.first_start.unwrap() + 60_000_000_000);
        for _ in 0..4 {
            calls(&io, io.proof.test_time() + 1, 11, 0);
            service(&mut engine, &mut io);
        }
        assert_eq!(io.samples.get(), 2);
        assert_eq!(
            io.proof.test_pending_times(std::process::id()).unwrap().2,
            deadline
        );
    }
    #[test]
    fn cgroup_trace_bracket_one_budget_restart_can_complete_without_renewing_deadline() {
        let (mut engine, mut io) = cgroup_fixture();
        service(&mut engine, &mut io);
        calls(&io, 101, 11, 0);
        io.cookie.set(Some(11));
        io.slow_sample.set(Some(ProcessViewId::for_test(0)));
        service(&mut engine, &mut io);
        let id = *engine.trace.trace_by_view.get(&ProcessViewId::for_test(0)).unwrap();
        let first = io.proof.test_cgroup_snapshot(id).unwrap().first_start;
        let deadline = io.proof.test_pending_times(std::process::id()).unwrap().2;
        assert_eq!(io.proof.usage(), (1, 0));
        io.slow_sample.set(None);
        for _ in 0..3 {
            service(&mut engine, &mut io);
        }
        let state = io.proof.test_cgroup_snapshot(id).unwrap();
        assert_eq!(state.starts, 2);
        assert_eq!(state.first_start, first);
        assert!(state.completed.is_some());
        assert_eq!(
            io.proof.test_pending_times(std::process::id()).unwrap().2,
            deadline
        );
        calls(&io, io.proof.test_time() + 1, 11, 0);
        service(&mut engine, &mut io);
        io.proof.test_tick();
        empty(&io);
        assert_eq!(service(&mut engine, &mut io).len(), 1);
    }
    #[test]
    fn cgroup_trace_bracket_invalid_frame_cannot_restore_a_budget_restart() {
        for fault in 0..3 {
            let (mut engine, mut io) = cgroup_fixture();
            service(&mut engine, &mut io);
            calls(&io, 101, 11, 0);
            io.cookie.set(Some(11));
            io.slow_sample.set(Some(ProcessViewId::for_test(0)));
            service(&mut engine, &mut io);
            assert_eq!(io.samples.get(), 1);
            let restore = io.proof.test_time() + 1;
            let cancel = Arc::new(std::sync::atomic::AtomicBool::new(fault == 0));
            engine.inputs.cancel_flag = Some(cancel.clone());
            if fault == 1 {
                io.proof.test_set_time(u64::MAX);
            }
            if fault == 2 {
                io.proof.test_set_time(restore - 2);
            }
            service(&mut engine, &mut io);
            io.proof.test_set_time(restore);
            cancel.store(false, std::sync::atomic::Ordering::Relaxed);
            io.slow_sample.set(None);
            for _ in 0..3 {
                service(&mut engine, &mut io);
            }
            assert_eq!(
                io.samples.get(),
                1,
                "invalid clock/cancellation is sticky, not budget-only deferral"
            );
        }
    }
    #[test]
    fn cgroup_trace_bracket_later_exec_and_out_of_order_conflict() {
        for early in [false, true] {
            for before_upper in [false, true] {
                let (mut engine, mut io) = cgroup_fixture();
                service(&mut engine, &mut io);
                calls(&io, 101, 11, 0);
                io.cookie.set(Some(11));
                for _ in 0..3 {
                    service(&mut engine, &mut io);
                }
                assert_eq!(io.samples.get(), 1);
                let upper = io.proof.test_time() + 10;
                let change = if early { upper - 1 } else { upper + 1 };
                if before_upper {
                    exec(&io, change, 19);
                }
                calls(&io, upper, 11, 0);
                if !before_upper {
                    exec(&io, change, 19);
                }
                service(&mut engine, &mut io);
                io.proof.test_tick();
                empty(&io);
                assert_eq!(
                    service(&mut engine, &mut io).len(),
                    usize::from(!early),
                    "minimum producer-time contradiction is independent of ring arrival order"
                );
            }
        }
    }
    #[test]
    fn cgroup_trace_bracket_accepted_interest_drop_and_full_capacity_request() {
        let (mut engine, mut io, receipt) = cgroup_verified_engine();
        let first_boundary = receipt.eligible_after_ns();
        for _ in 0..4 {
            calls(&io, io.proof.test_time() + 1, 11, 0);
            assert!(service(&mut engine, &mut io).is_empty());
        }
        assert_eq!(
            io.samples.get(),
            1,
            "accepted-key repeats do no executable reads"
        );
        let full: Vec<_> = (0..16_383).map(|_| io.proof.reserve(0).unwrap()).collect();
        let reads = (io.cookie_reads.get(), io.health_reads.get());
        calls(&io, io.proof.test_time() + 1, 11, 1);
        for _ in 0..3 {
            assert!(service(&mut engine, &mut io).is_empty());
        }
        assert_eq!(io.samples.get(), 1);
        assert_eq!((io.cookie_reads.get(), io.health_reads.get()), reads);
        assert_eq!(io.proof.usage(), (16_384, 14));
        drop(full);
        io.proof.test_tick();
        for _ in 0..3 {
            service(&mut engine, &mut io);
        }
        assert_eq!(
            io.samples.get(),
            1,
            "requesting CALL cannot also witness a new registration"
        );
        calls(&io, io.proof.test_time() + 1, 11, 1);
        for _ in 0..3 {
            service(&mut engine, &mut io);
        }
        assert_eq!(io.samples.get(), 2);
        assert_eq!(receipt.eligible_after_ns(), first_boundary);
        drop(receipt);
        assert_eq!(
            io.proof.usage(),
            (1, 14),
            "old receipt drop preserves successor alias/path"
        );
        engine.view_table.views.clear();
        engine.release_view_id(ProcessViewId::for_test(0));
        assert_eq!(io.proof.usage(), (0, 0));
    }
    #[test]
    fn cgroup_trace_bracket_accepted_interest_authenticates_admission_and_session_rewire() {
        let (mut engine, mut io, receipt) = cgroup_verified_engine();
        let id = *engine.trace.trace_by_view.get(&ProcessViewId::for_test(0)).unwrap();
        let TraceCandidateBody::Accepted(interest) = &engine.trace.trace_seeds[&id].body else {
            panic!("real accepted interest");
        };
        assert_eq!(
            io.proof.cgroup_interest_status(interest, &engine.view_table.views[0]),
            Ok(false)
        );
        let foreign = ProofSession::test_scope(&engine.inputs.scope, true);
        assert_eq!(
            foreign.cgroup_interest_status(interest, &engine.view_table.views[0]),
            Err(TraceProofUnknown::TargetGone)
        );
        let reused = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        assert_eq!(
            io.proof.cgroup_interest_status(interest, &reused),
            Err(TraceProofUnknown::TargetGone)
        );
        let original = io.proof.clone();
        io.proof = foreign;
        io.proof.test_set_time(1_000);
        for _ in 0..3 {
            service(&mut engine, &mut io);
        }
        assert_eq!(
            original.usage(),
            (1, 14),
            "foreign session cannot operate the original receipt or interest"
        );
        assert_eq!(io.proof.usage(), (0, 0));
        let TraceCandidateBody::Accepted(interest) = &engine.trace.trace_seeds[&id].body else {
            panic!("original alias survives foreign service");
        };
        assert_eq!(
            original.cgroup_interest_status(interest, &engine.view_table.views[0]),
            Ok(false)
        );
        assert_eq!(receipt.path(), "/owned/fixture");
        drop(receipt);
        assert_eq!(original.usage(), (0, 0));
        drop(engine);
        assert_eq!(io.proof.usage(), (0, 0));
        let (proof, receipt) = cgroup_verified_fixture();
        assert_eq!(proof.usage(), (1, 14));
        drop(receipt);
        assert_eq!(proof.usage(), (0, 0));
    }
    #[test]
    fn cgroup_trace_bracket_full_accepted_pool_refuses_without_new_reads() {
        let (mut engine, mut io, receipt) = cgroup_verified_engine();
        let mut receipts = vec![receipt];
        // Fill the actual accepted-key/index shape through production transitions,
        // rather than substituting anonymous reservations for accepted receipts.
        for image in 1..16_384 {
            calls(&io, io.proof.test_time() + 1, 11, image);
            io.proof.test_tick();
            for _ in 0..3 {
                assert!(service(&mut engine, &mut io).is_empty());
            }
            calls(&io, io.proof.test_time() + 1, 11, image);
            for _ in 0..3 {
                assert!(service(&mut engine, &mut io).is_empty());
            }
            calls(&io, io.proof.test_time() + 1, 11, image);
            assert!(service(&mut engine, &mut io).is_empty());
            io.proof.test_tick();
            empty(&io);
            let accepted = service(&mut engine, &mut io);
            assert_eq!(
                accepted.len(),
                1,
                "each retained key has a real independently settled bracket"
            );
            receipts.extend(accepted);
        }
        assert_eq!(io.proof.usage(), (16_384, 16_384 * 14));
        let before = (
            io.samples.get(),
            io.cookie_reads.get(),
            io.health_reads.get(),
        );
        calls(&io, io.proof.test_time() + 1, 11, 16_384);
        io.proof.test_tick();
        for _ in 0..3 {
            assert!(service(&mut engine, &mut io).is_empty());
        }
        assert_eq!(
            (
                io.samples.get(),
                io.cookie_reads.get(),
                io.health_reads.get()
            ),
            before
        );
        drop(receipts);
        assert_eq!(io.proof.usage(), (0, 0));
        drop(engine);
        assert_eq!(io.proof.usage(), (0, 0));
    }
    #[test]
    fn cgroup_trace_bracket_saved_phases_share_visit_read_and_time_allowance() {
        let (mut engine, mut io) = cgroup_fixture();
        let mut children = Children(Vec::new());
        for id in 1..=9 {
            // Custody before readiness: the guard owns the child
            // across the fallible open, then moves into the fixture
            // table (whose ParkedSleep elements own kill+wait on drop).
            let guard =
                ParkedSleep::spawn_unparked(std::process::Command::new("/bin/sleep").arg("600"));
            engine
                .view_table.views
                .push(ProcessView::open(ProcessViewId::for_test(id), guard.pid()).unwrap());
            children.0.push(guard);
        }
        for _ in 0..3 {
            service(&mut engine, &mut io);
        }
        assert_eq!(engine.trace.trace_seeds.len(), 10);
        for view in &engine.view_table.views {
            let cookie = u64::from(view.pid()) + 11;
            io.cookie_by_pid.borrow_mut().insert(view.pid(), cookie);
            calls_pid(&io, view.pid(), io.proof.test_time() + 1, cookie, 0);
        }
        io.slow_sample.set(Some(ProcessViewId::for_test(0)));
        for _ in 0..12 {
            engine
                .with_trace_frame(&mut io, |engine, io, work| {
                    let progress =
                        engine.service_trace_images(io, work, |_| panic!("no upper CALL yet"));
                    assert!(progress.visited <= 32);
                    assert!(engine.trace.trace_phase_visits <= 8);
                    let state = work.state.as_ref().unwrap().lock().unwrap();
                    assert!(state.reads <= 32 && state.visits <= 32);
                    assert!(state.deadline - state.last_clock.min(state.deadline) <= 5_000_000);
                    Ok(())
                })
                .unwrap();
        }
        let complete = engine
            .trace.trace_seeds
            .values()
            .filter(|candidate| {
                io.proof
                    .test_cgroup_snapshot(candidate.body.id())
                    .is_some_and(|s| s.completed.is_some())
            })
            .count();
        assert!(
            complete >= 2,
            "an always slow early view cannot starve the later views"
        );
        for candidate in engine.trace.trace_seeds.values() {
            if let Some(state) = io.proof.test_cgroup_snapshot(candidate.body.id()) {
                assert!(state.starts <= 2);
            }
        }
        for view in &engine.view_table.views {
            calls_pid(
                &io,
                view.pid(),
                io.proof.test_time() + 1,
                u64::from(view.pid()) + 11,
                0,
            );
        }
        let mut accepted = Vec::new();
        for _ in 0..12 {
            accepted.extend(service(&mut engine, &mut io));
            io.proof.test_tick();
            empty(&io);
        }
        assert_eq!(
            accepted.len(),
            complete,
            "health and settlement phases reach every complete later candidate"
        );
        drop(accepted);
        drop(engine);
        assert_eq!(io.proof.usage(), (0, 0));
    }
    #[test]
    fn cgroup_trace_bracket_admission_retirement_cancels_pending_and_detaches_history() {
        let (mut engine, mut io, _) = cgroup_sampled();
        calls(&io, io.proof.test_time() + 1, 11, 0);
        service(&mut engine, &mut io);
        engine.view_table.views.clear();
        engine.release_view_id(ProcessViewId::for_test(0));
        assert_eq!(io.proof.usage(), (0, 0));
        let reads = (
            io.samples.get(),
            io.cookie_reads.get(),
            io.health_reads.get(),
        );
        empty(&io);
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(
            (
                io.samples.get(),
                io.cookie_reads.get(),
                io.health_reads.get()
            ),
            reads
        );

        let (mut engine, mut io, receipt) = cgroup_verified_engine();
        let key = receipt.key();
        engine.view_table.views.clear();
        engine.release_view_id(ProcessViewId::for_test(0));
        assert_eq!(io.proof.usage(), (1, 14));
        let reads = (
            io.samples.get(),
            io.cookie_reads.get(),
            io.health_reads.get(),
        );
        calls(&io, io.proof.test_time() + 1, 11, 1);
        assert!(service(&mut engine, &mut io).is_empty());
        assert_eq!(
            (
                io.samples.get(),
                io.cookie_reads.get(),
                io.health_reads.get()
            ),
            reads
        );
        assert_eq!(receipt.key(), key);
        drop(receipt);
        assert_eq!(io.proof.usage(), (0, 0));
    }
    #[test]
    fn cgroup_trace_bracket_stale_health_demand_performs_no_read_after_contradiction() {
        let (mut engine, mut io, id) = cgroup_sampled();
        let upper = io.proof.test_time() + 1;
        calls(&io, upper, 11, 0);
        io.expire_health.set(true);
        service(&mut engine, &mut io);
        assert!(io.proof.test_cgroup_snapshot(id).unwrap().arm.is_some());
        assert!(engine.trace.trace_needs_health);
        let reads = io.health_reads.get();
        exec(&io, upper, 19);
        io.expire_health.set(false);
        for _ in 0..3 {
            assert!(service(&mut engine, &mut io).is_empty());
        }
        assert_eq!(
            io.health_reads.get(),
            reads,
            "parked contradiction cannot consume a saved health demand"
        );
        assert_eq!(io.proof.usage(), (1, 0));
    }
    #[test]
    fn cgroup_trace_bracket_sample_deadline_is_fixed_and_expires_at_equality() {
        let (mut engine, mut io, id) = cgroup_sampled();
        let state = io.proof.test_cgroup_snapshot(id).unwrap();
        let (_, g, deadline, _) = io.proof.test_pending_times(std::process::id()).unwrap();
        assert!(state.first_start.unwrap() > g);
        assert_eq!(deadline, state.first_start.unwrap() + 60_000_000_000);
        io.proof.test_set_time(deadline - 2);
        calls(&io, deadline - 2, 11, 0);
        let reads = io.cookie_reads.get();
        io.proof.test_set_time(deadline);
        for _ in 0..3 {
            assert!(service(&mut engine, &mut io).is_empty());
        }
        assert!(!engine.trace.trace_seeds.contains_key(&id));
        assert_eq!(
            io.cookie_reads.get(),
            reads,
            "equality prevents confirmation before cleanup traversal"
        );
        assert!(io.proof.usage().0 <= 1);
    }
    #[test]
    fn cgroup_trace_bracket_redundant_key_preserves_original_receipt_and_interest() {
        let (mut engine, mut io, receipt) = cgroup_verified_engine();
        let original = *engine.trace.trace_by_view.get(&ProcessViewId::for_test(0)).unwrap();
        calls(&io, io.proof.test_time() + 1, 11, 1);
        io.proof.test_tick();
        for _ in 0..3 {
            service(&mut engine, &mut io);
        }
        assert_ne!(
            *engine.trace.trace_by_view.get(&ProcessViewId::for_test(0)).unwrap(),
            original
        );
        calls(&io, io.proof.test_time() + 1, 11, 0);
        for _ in 0..3 {
            service(&mut engine, &mut io);
        }
        assert_eq!(
            *engine.trace.trace_by_view.get(&ProcessViewId::for_test(0)).unwrap(),
            original
        );
        assert_eq!(io.samples.get(), 1);
        assert_eq!(io.proof.usage(), (1, 14));
        let TraceCandidateBody::Accepted(interest) = &engine.trace.trace_seeds[&original].body else {
            panic!("redirected accepted alias");
        };
        assert_eq!(
            io.proof.cgroup_interest_status(interest, &engine.view_table.views[0]),
            Ok(false)
        );
        drop(receipt);
        assert_eq!(io.proof.usage(), (0, 0));
        for _ in 0..3 {
            service(&mut engine, &mut io);
        }
        assert!(
            io.proof.usage().0 <= 1,
            "dropped receipt cannot leave an uncharged accepted-key alias"
        );
    }
