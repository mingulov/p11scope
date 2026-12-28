
    #[test]
    fn native_semantic_receipt_revalidates_readback_and_postscan_health() {
        // Exercise the actual Session readback decision, alongside the shared
        // capture's I/O-failure paths; no injected boolean may seal a receipt.
        use crate::attach::{CapturePolicy, semantic_receipt_readback_test};
        let descriptors = crate::kinds::DESCRIPTORS.to_vec();
        assert_eq!(
            semantic_receipt_readback_test(CapturePolicy::Allowlisted, Ok(descriptors.clone())),
            Ok(())
        );
        assert_eq!(
            semantic_receipt_readback_test(CapturePolicy::AggregateOnly, Ok(descriptors.clone())),
            Err(CurrentReceiptRefusal::Attachment)
        );
        assert_eq!(
            semantic_receipt_readback_test(
                CapturePolicy::Allowlisted,
                Err(anyhow::anyhow!("readback I/O"))
            ),
            Err(CurrentReceiptRefusal::Attachment)
        );
        let mut truncated = descriptors.clone();
        truncated.pop();
        assert_eq!(
            semantic_receipt_readback_test(CapturePolicy::Allowlisted, Ok(truncated)),
            Err(CurrentReceiptRefusal::Attachment)
        );
        let mut changed = descriptors;
        let positive = changed
            .iter()
            .position(|descriptor| *descriptor != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY)
            .expect("nonempty non-count descriptor inventory");
        changed[positive] = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
        assert_eq!(
            semantic_receipt_readback_test(CapturePolicy::Allowlisted, Ok(changed)),
            Err(CurrentReceiptRefusal::Attachment)
        );
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        let mut report = initial_pair(&mut capture, &mut io);
        let receipt = report.current.pop().expect("accepted original receipt");
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Ok(())
        );
        for (query_refusal, refusal) in [
            (ImageQueryRefusal::Unknown, CurrentReceiptRefusal::Epoch),
            (ImageQueryRefusal::Unstable, CurrentReceiptRefusal::Epoch),
            (ImageQueryRefusal::Deadline, CurrentReceiptRefusal::Deadline),
            (ImageQueryRefusal::Custody, CurrentReceiptRefusal::Custody),
        ] {
            let classified = crate::attach::semantic_receipt_query_refusal_test(query_refusal);
            assert_eq!(
                classified, refusal,
                "temporary current-proof refusal is not missed coverage"
            );
            io.receipt_refusal = Some(classified);
            io.health.extend([Ok(io.last_health), Ok(io.last_health)]);
            assert_eq!(
                capture.validate_current_with(&mut io, &receipt, &mut report),
                Err(refusal)
            );
            assert!(
                io.health.is_empty(),
                "post-read audit still runs after finite refusal"
            );
            assert!(!capture.coverage.image_failed && !capture.positions.exhausted);
            io.receipt_refusal = None;
            assert_eq!(
                capture.validate_current_with(&mut io, &receipt, &mut report),
                Ok(())
            );
        }
        for query_refusal in [ImageQueryRefusal::Coverage, ImageQueryRefusal::Stream] {
            let classified = crate::attach::semantic_receipt_query_refusal_test(query_refusal);
            assert_eq!(classified, CurrentReceiptRefusal::Audit);
            let mut failed_io = ScriptIo::new(NativeDomainId::mint());
            let mut failed_capture = super::capture(&failed_io);
            let mut failed_report = initial_pair(&mut failed_capture, &mut failed_io);
            let failed_receipt = failed_report.current.pop().unwrap();
            failed_io.receipt_refusal = Some(classified);
            failed_io
                .health
                .extend([Ok(failed_io.last_health), Ok(failed_io.last_health)]);
            assert_eq!(
                failed_capture.validate_current_with(
                    &mut failed_io,
                    &failed_receipt,
                    &mut failed_report
                ),
                Err(CurrentReceiptRefusal::Audit)
            );
            assert!(
                failed_io.health.is_empty(),
                "both surrounding audits succeed"
            );
            assert!(
                failed_capture.coverage.image_failed,
                "actual receipt read failure stays permanent"
            );
            failed_io.receipt_refusal = None;
            assert_eq!(
                failed_capture.validate_current_with(
                    &mut failed_io,
                    &failed_receipt,
                    &mut failed_report
                ),
                Err(CurrentReceiptRefusal::Audit)
            );
            let fault = u32::try_from(failed_io.last_health.fault).unwrap();
            failed_io.semantic_call("C_SignInit", 0, fault);
            let retry = failed_capture.tick_with(&mut failed_io).unwrap();
            assert!(retry.current.is_empty());
            assert_eq!(
                retry.calls().next().unwrap().route(),
                Route::Unknown(UnknownReason::CoverageFault)
            );
            assert_eq!(failed_capture.router.instances_minted(), 1);
        }
        io.current_image.exec_id += 1;
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Epoch)
        );
        io.current_image.exec_id -= 1;
        for epochs in [
            CompleteEpochs {
                local: 1,
                ..receipt.epochs
            },
            CompleteEpochs {
                global: 1,
                ..receipt.epochs
            },
            CompleteEpochs {
                fault: 1,
                ..receipt.epochs
            },
            CompleteEpochs {
                sticky: 1,
                ..receipt.epochs
            },
            CompleteEpochs {
                record_flags: 1,
                ..receipt.epochs
            },
        ] {
            io.receipt_epochs = Some(epochs);
            assert_eq!(
                capture.validate_current_with(&mut io, &receipt, &mut report),
                Err(CurrentReceiptRefusal::Epoch)
            );
        }
        io.receipt_epochs = None;
        io.attachment_refusal = Some(CurrentReceiptRefusal::Attachment);
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Attachment)
        );
        io.attachment_refusal = None;
        io.receipt_refusal = Some(CurrentReceiptRefusal::Epoch);
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Epoch)
        );
        io.receipt_refusal = None;
        io.health
            .extend([Ok(io.last_health), Err(scripted_health_error())]);
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Audit)
        );
        assert!(capture.coverage.image_failed, "post-read health loss is permanent");
        io.last_health.fault += 1;
        let original_pin = io.pin.clone();
        let retry = capture.refresh_with(&mut io, original_pin, 0).unwrap();
        assert!(retry.current.is_empty());
        assert_eq!(capture.router.instances_minted(), 1);

        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        io.health
            .extend([Ok(io.last_health), Err(scripted_health_error())]);
        io.semantic_call("C_SignInit", 0, 0);
        let failed = capture.tick_with(&mut io).unwrap();
        assert!(failed.current.is_empty());
        assert_eq!(
            failed.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::CoverageFault)
        );
        assert_eq!(capture.router.instances_minted(), 0);
    }

    #[test]
    fn native_semantic_physical_cut_fences_unread_and_inflight() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        let history = initial_pair(&mut capture, &mut io);
        let old_id = id(history.calls().next().unwrap().route());
        let last_position = history
            .calls()
            .filter_map(RoutedCall::position)
            .max()
            .unwrap();
        io.semantic_call("C_SignInit", 0, 0); // Completed, still unread EVENTS record.
        io.semantic_call("C_SignInit", 0, 0); // Entry was before the cut, return after it.
        io.records
            .back_mut()
            .unwrap()
            .base
            .continuity
            .return_stamp
            .fault = 1;
        let queued = io.records.len();
        let episode = gap(&capture);
        let cut = capture
            .apply_physical_gaps_with(&mut io, vec![episode])
            .unwrap();
        assert_eq!(
            io.raises, 1,
            "genuine physical gap must reach producer fault cell"
        );
        assert_eq!(capture.continuity_cuts(), 1);
        assert_eq!(barrier(&cut).domain(), io.domain);
        assert!(barrier(&cut).position().unwrap() > last_position);
        assert_eq!(cut.calls().count(), 0);
        assert_eq!(
            io.records.len(),
            queued,
            "cut neither drains EVENTS nor changes completed physical records"
        );
        assert_eq!(
            history.calls().next().unwrap().route(),
            Route::Joined(old_id)
        );
        let old = capture.tick_with(&mut io).unwrap();
        let routes: Vec<_> = old.calls().map(RoutedCall::route).collect();
        assert_eq!(
            routes,
            vec![
                Route::Unknown(UnknownReason::FaultEra),
                Route::Unknown(UnknownReason::Straddle)
            ]
        );
        assert_eq!(capture.router.instances_minted(), 1);
        io.semantic_call("C_SignInit", 0, 1);
        io.semantic_call("C_Sign", 0, 1);
        let fresh = capture.tick_with(&mut io).unwrap();
        assert_eq!(fresh.calls().count(), 2);
        assert!(
            fresh
                .calls()
                .all(|call| matches!(call.route(), Route::Joined(new) if new != old_id))
        );
        assert_eq!(capture.router.instances_minted(), 2);
    }

    #[test]
    fn native_semantic_physical_cut_coalesces_and_exhausts() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        initial_pair(&mut capture, &mut io);
        let first = gap(&capture);
        let repeat = first.test_repeat();
        let another_episode = gap(&capture);
        let other_repeat = another_episode.test_repeat();
        let cut = capture
            .apply_physical_gaps_with(&mut io, vec![first, another_episode])
            .unwrap();
        assert_eq!(
            io.raises, 1,
            "distinct new gaps in one publication coalesce"
        );
        assert_eq!(
            cut.outcomes()
                .iter()
                .filter(|item| matches!(item, TickOutcome::Invalidation(_)))
                .count(),
            1
        );
        assert_eq!(capture.continuity_cuts(), 1);
        let repeated = capture
            .apply_physical_gaps_with(&mut io, vec![repeat.test_repeat(), other_repeat])
            .unwrap();
        assert!(repeated.outcomes().is_empty());
        assert_eq!(io.raises, 1);
        io.semantic_call("C_SignInit", 0, 1);
        let healthy = capture.tick_with(&mut io).unwrap();
        assert!(matches!(
            healthy.calls().next().unwrap().route(),
            Route::Joined(_)
        ));
        capture
            .apply_physical_gaps_with(&mut io, vec![repeat])
            .unwrap();
        assert_eq!(
            io.raises, 1,
            "H0 scan alone cannot reset physical uncertainty"
        );
        // Only Task3's completed physical recovery can mint this successor episode.
        let successor = gap(&capture);
        capture
            .apply_physical_gaps_with(&mut io, vec![successor])
            .unwrap();
        assert_eq!(io.raises, 2);
        assert_eq!(capture.continuity_cuts(), 2);
    }

    #[test]
    fn native_semantic_physical_cut_requires_returned_token_readback_and_preserves_cas() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        initial_pair(&mut capture, &mut io);
        io.concurrent_raise = true;
        let episode = gap(&capture);
        let cut = capture
            .apply_physical_gaps_with(&mut io, vec![episode])
            .unwrap();
        assert_eq!(capture.continuity_cuts(), 1);
        assert_eq!(io.fault_cell.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(
            capture.fault.fault, 2,
            "readback newer than returned userspace token is another loss"
        );
        assert!(barrier(&cut).position().is_some());
        io.semantic_call("C_SignInit", 0, 2);
        assert!(matches!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Joined(_)
        ));

        for refusal in 0..3 {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = super::capture(&io);
            initial_pair(&mut capture, &mut io);
            let episode = gap(&capture);
            let repeat = episode.test_repeat();
            match refusal {
                0 => io.raise_fails = true,
                1 => io
                    .health
                    .extend([Ok(io.last_health), Err(scripted_health_error())]),
                2 => io.health.extend([Ok(io.last_health), Ok(io.last_health)]), // stale readback below CAS result
                _ => unreachable!(),
            }
            capture
                .apply_physical_gaps_with(&mut io, vec![episode])
                .unwrap();
            assert!(
                capture.coverage.image_failed || capture.positions.exhausted,
                "write/read/token failure permanently refuses"
            );
            let raises = io.raises;
            io.raise_fails = false;
            io.last_health.fault = 3;
            capture
                .apply_physical_gaps_with(&mut io, vec![repeat])
                .unwrap();
            assert_eq!(io.raises, raises, "permanent failure never retries the CAS");
            io.semantic_call("C_SignInit", 0, 3);
            let failed = capture.tick_with(&mut io).unwrap();
            assert!(failed.calls().all(|call| matches!(
                call.route(),
                Route::Unknown(UnknownReason::CoverageFault | UnknownReason::AuthorityExhausted)
            )));
            assert_eq!(capture.router.instances_minted(), 1);
        }
    }

    #[test]
    fn native_semantic_physical_cut_counter_and_position_exhaustion_never_reopen() {
        for ordinal in [false, true] {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = super::capture(&io);
            initial_pair(&mut capture, &mut io);
            let episode = gap(&capture);
            if ordinal {
                capture.positions.next_token = u64::MAX;
            } else {
                io.last_health.fault = u64::from(u32::MAX);
            }
            let failed = capture
                .apply_physical_gaps_with(&mut io, vec![episode])
                .unwrap();
            assert!(
                capture.positions.exhausted,
                "unrepresentable cut or negative position is permanent"
            );
            assert!(
                failed
                    .outcomes()
                    .iter()
                    .any(|item| matches!(item, TickOutcome::Invalidation(value)
                    if matches!(value.scope(), InvalidationScope::AuthorityExhausted)))
            );
            if !ordinal {
                assert_eq!(
                    io.fault_cell.load(std::sync::atomic::Ordering::SeqCst),
                    u64::from(u32::MAX) + 1
                );
                assert_eq!(capture.continuity_cuts(), 0);
            }
            let minted = capture.router.instances_minted();
            io.last_health.fault = u64::from(u32::MAX);
            io.semantic_call("C_SignInit", 0, u32::MAX);
            assert_eq!(
                capture
                    .tick_with(&mut io)
                    .unwrap()
                    .calls()
                    .next()
                    .unwrap()
                    .route(),
                Route::Unknown(UnknownReason::AuthorityExhausted)
            );
            assert_eq!(capture.router.instances_minted(), minted);
        }
    }

    #[test]
    fn native_semantic_physical_cut_prevalidates_all_gaps_and_costs_healthy_sibling() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        let first = initial_pair(&mut capture, &mut io);
        let first_id = id(first.calls().next().unwrap().route());
        io.semantic_call("C_SignInit", 1, 0);
        io.semantic_call("C_Sign", 1, 0);
        let sibling = capture.tick_with(&mut io).unwrap();
        let sibling_id = id(sibling.calls().next().unwrap().route());
        assert_ne!(first_id, sibling_id);
        assert_eq!(capture.router.ranges_retained(), 4);
        let valid = gap(&capture);
        let foreign = PhysicalSemanticGap::test_episode(
            NativeDomainId::mint(),
            io.current_image,
            io.pin.clone(),
        );
        assert!(
            capture
                .apply_physical_gaps_with(&mut io, vec![valid, foreign])
                .is_err()
        );
        assert_eq!(
            io.raises, 0,
            "validate entire publication before any mutation"
        );
        let rival = PhysicalSemanticGap::test_episode(
            io.domain,
            io.current_image,
            Arc::new(PidPin::open(io.pin.pid()).unwrap()),
        );
        let valid = gap(&capture);
        assert!(
            capture
                .apply_physical_gaps_with(&mut io, vec![valid, rival])
                .is_err()
        );
        assert_eq!(capture.router.ranges_retained(), 4);
        assert_eq!(capture.router.instances_minted(), 2);
        let episode = gap(&capture);
        let cut = capture
            .apply_physical_gaps_with(&mut io, vec![episode])
            .unwrap();
        assert_eq!(io.raises, 1);
        assert_eq!(barrier(&cut).domain(), io.domain);
        io.semantic_call("C_Sign", 1, 0);
        assert_eq!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Unknown(UnknownReason::FaultEra)
        );
        io.semantic_call("C_SignInit", 0, 1);
        io.semantic_call("C_Sign", 0, 1);
        io.semantic_call("C_SignInit", 1, 1);
        io.semantic_call("C_Sign", 1, 1);
        let recovery = capture.tick_with(&mut io).unwrap();
        assert_eq!(recovery.calls().count(), 4);
        assert!(recovery.calls().all(
                |call| matches!(call.route(), Route::Joined(new) if new != first_id && new != sibling_id)
            ));
        assert_eq!(capture.router.instances_minted(), 4);
    }

    /// The scans may know less than the capture: a gap about a program that
    /// was replaced meanwhile is still a gap, and a gap about a task that was
    /// released cuts nothing. Neither is refused, which would end key tracking.
    #[test]
    fn a_physical_gap_about_an_earlier_image_is_no_foreign_gap() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        initial_pair(&mut capture, &mut io);
        let earlier = gap(&capture);
        capture.tasks.bindings.get_mut(&1).unwrap().image.exec_id += 1;
        let cut = capture
            .apply_physical_gaps_with(&mut io, vec![earlier])
            .unwrap();
        assert_eq!(barrier(&cut).domain(), io.domain);
        assert_eq!((io.raises, capture.continuity_cuts()), (1, 1));
        let released = gap(&capture);
        capture.tasks.remove(1);
        let cut = capture
            .apply_physical_gaps_with(&mut io, vec![released])
            .unwrap();
        assert!(cut.outcomes().is_empty());
        assert_eq!((io.raises, capture.continuity_cuts()), (1, 1));
    }

    /// Calls made before their process ran another program can never be
    /// proven by a later scan: they end with the scan that shows the later
    /// program, and hold nobody until their deadline. A scan that shows an
    /// earlier image proves nothing about them, so they still wait.
    #[test]
    fn calls_of_an_image_the_task_left_do_not_wait_for_their_deadline() {
        for (shown, waits) in [(3, false), (1, true)] {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = super::capture(&io);
            io.output_image = Some(ImageIdentity {
                task_cookie: 1,
                exec_id: shown,
            });
            io.call_image(1, 2, 0);
            let report = capture.tick_with(&mut io).unwrap();
            assert_eq!(report.scans, 1);
            assert_eq!(report.awaited_jobs_pending, waits, "shown {shown}");
            assert_eq!(capture.work.awaiting.len(), usize::from(waits));
            assert_eq!(capture.work.jobs.len(), usize::from(waits));
            let routes: Vec<_> = report.calls().map(|call| call.route()).collect();
            assert_eq!(routes.len(), usize::from(!waits));
            assert!(
                routes
                    .iter()
                    .all(|route| matches!(route, Route::Unknown(_)))
            );
        }
    }
