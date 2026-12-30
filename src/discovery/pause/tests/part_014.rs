    /// The partial line named exactly this reason once.
    fn assert_emitted_once(coordinator: &PauseCoordinator, reason: PauseOtherReason) {
        assert_eq!(
            coordinator
                .diagnostic_emit_counts
                .get(&PauseDiagnostic::other(reason)),
            Some(&1),
            "expected one emission of {reason:?}: {:?}",
            coordinator.diagnostic_emit_counts
        );
    }

    #[test]
    fn other_reasons_render_each_beside_the_family_token() {
        let cases = [
            (PauseOtherReason::RingLossInEpoch, "ring_loss_in_epoch"),
            (
                PauseOtherReason::RingLossUnreadable,
                "ring_loss_unreadable",
            ),
            (
                PauseOtherReason::RequestWithoutRecord,
                "request_without_record",
            ),
            (PauseOtherReason::MalformedRecord, "malformed_record"),
            (
                PauseOtherReason::UnaccountedRecord,
                "unaccounted_record",
            ),
            (
                PauseOtherReason::UnexpectedDrainRecord,
                "unexpected_drain_record",
            ),
            (
                PauseOtherReason::ZeroCandidateAuthorizationLost,
                "zero_candidate_authorization_lost",
            ),
            (
                PauseOtherReason::UnknownCoalescedStatus,
                "unknown_coalesced_status",
            ),
            (PauseOtherReason::DeadlineOverflow, "deadline_overflow"),
            (
                PauseOtherReason::RecordClockInvalid,
                "record_clock_invalid",
            ),
            (
                PauseOtherReason::CoalescedWithoutWinner,
                "coalesced_without_winner",
            ),
            (
                PauseOtherReason::WinnerCoalescedStatus,
                "winner_coalesced_status",
            ),
            (
                PauseOtherReason::WinnerUnknownHelper,
                "winner_unknown_helper",
            ),
            (PauseOtherReason::TaskSetChanged, "task_set_changed"),
            (
                PauseOtherReason::TaskSampleUnreadable,
                "task_sample_unreadable",
            ),
            (
                PauseOtherReason::StoppedSnapshotsTooClose,
                "stopped_snapshots_too_close",
            ),
            (
                PauseOtherReason::ProtectedMarkerObserved,
                "protected_marker_observed",
            ),
            (
                PauseOtherReason::UnownedApplyFailed,
                "unowned_apply_failed",
            ),
            (
                PauseOtherReason::FrozenApplyFailed,
                "frozen_apply_failed",
            ),
            (
                PauseOtherReason::FrozenAttachmentsIncomplete,
                "frozen_attachments_incomplete",
            ),
            (
                PauseOtherReason::QueueNotEmptyBeforeResume,
                "queue_not_empty_before_resume",
            ),
            (PauseOtherReason::ResumeUnobserved, "resume_unobserved"),
            (
                PauseOtherReason::PostReleaseRevalidationError,
                "post_release_revalidation_error",
            ),
            (PauseOtherReason::HandBackRefused, "hand_back_refused"),
            (
                PauseOtherReason::UnservicedStopAtCleanup,
                "unserviced_stop_at_cleanup",
            ),
            (
                PauseOtherReason::EpochAuthorizationLost,
                "epoch_authorization_lost",
            ),
            (
                PauseOtherReason::RequestedWithoutEpoch,
                "requested_without_epoch",
            ),
            (
                PauseOtherReason::RequestAuthorizationChanged,
                "request_authorization_changed",
            ),
            (
                PauseOtherReason::SuccessorConsumedEarly,
                "successor_consumed_early",
            ),
            (PauseOtherReason::KeyRemovalFailed, "key_removal_failed"),
            (
                PauseOtherReason::SuccessorArmFailed,
                "successor_arm_failed",
            ),
            (
                PauseOtherReason::SuccessorArmUnknown,
                "successor_arm_unknown",
            ),
            (
                PauseOtherReason::AuthorizationUnreadable,
                "authorization_unreadable",
            ),
            (
                PauseOtherReason::RestingStateUnreached,
                "resting_state_unreached",
            ),
            (PauseOtherReason::DequeueFailed, "dequeue_failed"),
            (PauseOtherReason::IoFailed, "io_failed"),
            (PauseOtherReason::Cancelled, "cancelled"),
            (PauseOtherReason::ResumeFailed, "resume_failed"),
            (
                PauseOtherReason::ReleaseFailedRepeatedly,
                "release_failed_repeatedly",
            ),
        ];
        for (reason, token) in cases {
            let line = render_pause_diagnostic(PauseDiagnostic::other(reason));
            assert_eq!(
                line,
                format!("p11scope: pause: partial [pause_diag=other_auto_nonconfirmed:{token}]"),
                "every reason has one exact bounded rendering"
            );
            assert_eq!(line.matches("pause_diag=").count(), 1);
        }
    }

    #[test]
    fn idle_armed_ring_loss_reports_ring_loss_in_epoch() {
        let mut io = FakeIo {
            ring_losses: VecDeque::from([Ok(1)]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::RingLossInEpoch);
    }

    #[test]
    fn unreadable_ring_counter_reports_ring_loss_unreadable() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.ring_losses = VecDeque::from([Ok(0), Err("loss-read".into())]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::RingLossUnreadable);
    }

    #[test]
    fn requested_stop_without_a_record_reports_request_without_record() {
        let mut io = FakeIo {
            now: VecDeque::from([
                Ok(1),
                Ok(2),
                Ok(100),
                Ok(101),
                Ok(102),
                Ok(100 + CYCLE_NS),
            ]),
            authorization: Some(PAUSE_REQUESTED),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::RequestWithoutRecord);
    }

    #[test]
    fn malformed_record_reports_malformed_record() {
        let mut io = FakeIo {
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Malformed)), Ok(None)]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::MalformedRecord);
    }

    #[test]
    fn foreign_record_before_the_winner_reports_unaccounted_record() {
        let mut foreign = record(11, 0, false);
        foreign.pid_tgid = 42u64 << 32;
        let mut io = successful_io(vec![
            record(10, COALESCED_NO_HELPER_RC, true),
            foreign,
        ]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::UnaccountedRecord);
    }

    #[test]
    fn a_foreign_record_while_armed_applies_unowned_and_the_owned_stop_still_confirms() {
        let mut foreign = record(9, 0, false);
        foreign.pid_tgid = 42u64 << 32;
        let mut io = successful_io(vec![foreign, record(10, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();
        assert!(coordinator.armed, "the epoch survives a foreign record");
        assert_eq!(coordinator.counters(), PauseCounters::default());
        assert!(coordinator.diagnostic_emit_counts.is_empty());
        assert_eq!(io.applied.len(), 1);

        coordinator.service(&mut io).unwrap();
        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert!(coordinator.diagnostic_emit_counts.is_empty());
        assert_eq!(io.applied.len(), 2);
    }

    #[test]
    fn unexpected_causal_drain_record_reports_unexpected_drain_record() {
        let mut io = successful_io(vec![record(10, 0, false), record(11, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::UnexpectedDrainRecord);
    }

    #[test]
    fn lost_zero_candidate_authorization_reports_zero_candidate_authorization_lost() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.authorization = None;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(
            &coordinator,
            PauseOtherReason::ZeroCandidateAuthorizationLost,
        );
    }

    #[test]
    fn coalesced_record_without_status_reports_unknown_coalesced_status() {
        let mut io = successful_io(vec![record(10, COALESCED_NO_HELPER_RC, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::UnknownCoalescedStatus);
    }

    #[test]
    fn overflowing_cycle_deadline_reports_deadline_overflow() {
        let mut io = successful_io(vec![record(u64::MAX, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::DeadlineOverflow);
    }

    #[test]
    fn reversed_dequeue_clocks_report_record_clock_invalid() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.now = VecDeque::from([Ok(20), Ok(19)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::RecordClockInvalid);
    }

    #[test]
    fn coalesced_record_without_a_winner_reports_coalesced_without_winner() {
        let mut io = successful_io(vec![record(10, COALESCED_NO_HELPER_RC, true)]);
        io.now = VecDeque::from([Ok(10), Ok(11), Ok(12), Ok(13), Ok(10 + CYCLE_NS + 100)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::CoalescedWithoutWinner);
    }

    #[test]
    fn winner_with_coalesced_status_reports_winner_coalesced_status() {
        let mut io = successful_io(vec![record(10, 0, true)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::WinnerCoalescedStatus);
    }

    #[test]
    fn winner_with_an_unknown_helper_result_reports_winner_unknown_helper() {
        let mut io = successful_io(vec![record(10, 5, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::WinnerUnknownHelper);
    }

    #[test]
    fn changed_task_set_reports_task_set_changed() {
        let unreachable: BTreeMap<u32, u8> = [(41, b'T'), (42, b'Z')].into_iter().collect();
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.states = VecDeque::from([Ok(unreachable)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::TaskSetChanged);
    }

    #[test]
    fn unreadable_task_sample_reports_task_sample_unreadable() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.states = VecDeque::from([Err("tasks".into())]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::TaskSampleUnreadable);
    }

    #[test]
    fn stopped_snapshots_too_close_report_stopped_snapshots_too_close() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.now = VecDeque::from([Ok(10), Ok(11), Ok(100), Ok(100)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::StoppedSnapshotsTooClose);
    }

    #[test]
    fn protected_marker_reports_protected_marker_observed() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.marker = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::ProtectedMarkerObserved);
    }

    #[test]
    fn failed_unowned_apply_reports_unowned_apply_failed() {
        let mut io = FakeIo {
            fail_apply: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.pending_records.push(record(1, 0, false));

        coordinator.service_requested(&mut io, 1000).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::UnownedApplyFailed);
    }

    #[test]
    fn failed_frozen_apply_reports_frozen_apply_failed() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fail_apply = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::FrozenApplyFailed);
    }

    #[test]
    fn incomplete_frozen_attachments_report_frozen_attachments_incomplete() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.required_complete = false;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(
            &coordinator,
            PauseOtherReason::FrozenAttachmentsIncomplete,
        );
    }

    #[test]
    fn nonempty_queue_before_resume_reports_queue_not_empty_before_resume() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.queue = VecDeque::from([
            Ok(Some(DiscoveryItem::Record(record(10, 0, false)))),
            Ok(None),
            Ok(Some(DiscoveryItem::Record(record(11, 0, false)))),
            Ok(None),
        ]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(
            &coordinator,
            PauseOtherReason::QueueNotEmptyBeforeResume,
        );
    }

    #[test]
    fn unobserved_resume_reports_resume_unobserved() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.same_generation_results = VecDeque::from([Ok(true), Ok(false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::ResumeUnobserved);
    }

    #[test]
    fn failed_post_release_revalidation_reports_post_release_revalidation_error() {
        let mut io = FakeIo {
            revalidation_error: Some("revalidation".into()),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.revalidate_after_release(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(
            &coordinator,
            PauseOtherReason::PostReleaseRevalidationError,
        );
    }

    #[test]
    fn refused_hand_back_reports_hand_back_refused() {
        let owner = crate::discovery::loader::LoaderContextId::from_case_id(1);
        let mut io = FakeIo {
            authorization: Some(PAUSE_ARMED),
            refuses_hand_back: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.armed = true;
        coordinator.terminal_batch = Some(TerminalBatch::empty(TerminalAuthority {
            owner,
            exports: Vec::new(),
        }));

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(!error.lifecycle(), "the capture goes on: {error}");
        assert_eq!(coordinator.counters().partial, 1);
        assert_emitted_once(&coordinator, PauseOtherReason::HandBackRefused);
    }

    #[test]
    fn unserviced_stop_at_cleanup_reports_unserviced_stop_at_cleanup() {
        let mut io = FakeIo {
            queue: VecDeque::from([
                Ok(Some(DiscoveryItem::Record(record(10, 0, false)))),
                Ok(None),
            ]),
            authorization: Some(PAUSE_REQUESTED),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.cleanup(&mut io).unwrap();

        // Cleanup never disarms the policy, so only the counters pin here.
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_emitted_once(
            &coordinator,
            PauseOtherReason::UnservicedStopAtCleanup,
        );
    }

    #[test]
    fn lost_armed_authorization_reports_epoch_authorization_lost() {
        let mut io = FakeIo::default();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::EpochAuthorizationLost);
    }

    #[test]
    fn requested_without_epoch_reports_requested_without_epoch() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::RequestedWithoutEpoch);
    }

    #[test]
    fn changed_request_authorization_reports_request_authorization_changed() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.authorization = Some(PAUSE_ARMED);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.epoch.authorization_consumed = true;

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(
            &coordinator,
            PauseOtherReason::RequestAuthorizationChanged,
        );
    }

    #[test]
    fn early_consumed_successor_reports_successor_consumed_early() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.epoch.successor_installed = true;
        coordinator.epoch.successor_unresolved = true;

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::SuccessorConsumedEarly);
    }

    #[test]
    fn failed_key_removal_reports_key_removal_failed() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fail_remove = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::KeyRemovalFailed);
    }

    #[test]
    fn failed_successor_arm_reports_successor_arm_failed() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fail_arm = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::SuccessorArmFailed);
    }

    #[test]
    fn unknown_successor_arm_reports_successor_arm_unknown() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.arm_leaves = Some(999);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::SuccessorArmUnknown);
    }

    #[test]
    fn unreadable_authorization_reports_authorization_unreadable() {
        let mut io = FakeIo {
            fail_read: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::AuthorizationUnreadable);
    }

    #[test]
    fn unreached_resting_state_reports_resting_state_unreached() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.resume_authorization = Some(Some(PAUSE_ARMED));
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.successors_left = 0;

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_emitted_once(&coordinator, PauseOtherReason::RestingStateUnreached);
    }

    #[test]
    fn failed_dequeue_records_dequeue_failed() {
        let mut io = FakeIo {
            queue: VecDeque::from([Err("dequeue".into())]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        let error = match coordinator.timed_dequeue(&mut io, Some(CYCLE_NS)) {
            Err(error) => error,
            Ok(_) => panic!("a failed dequeue must fail"),
        };

        let cause = error.cause();
        coordinator
            .fail_cycle(&mut io, cause, error.message(), true)
            .unwrap_err();

        assert_eq!(
            coordinator.pending_diagnostic,
            Some(PauseDiagnostic::other(PauseOtherReason::DequeueFailed))
        );
    }

    #[test]
    fn failed_arm_io_records_io_failed() {
        let mut io = FakeIo {
            same_generation_results: VecDeque::from([Err("generation".into())]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        let error = coordinator.arm(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(
            coordinator.pending_diagnostic,
            Some(PauseDiagnostic::other(PauseOtherReason::IoFailed))
        );
    }

    #[test]
    fn cancelled_cycle_records_cancelled() {
        let mut io = FakeIo {
            cancelled: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        coordinator
            .service_requested(&mut io, 1000)
            .unwrap_err();

        assert_eq!(
            coordinator.pending_diagnostic,
            Some(PauseDiagnostic::other(PauseOtherReason::Cancelled))
        );
    }

    #[test]
    fn failed_resume_records_resume_failed() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fail_resume = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(
            coordinator.pending_diagnostic,
            Some(PauseDiagnostic::other(PauseOtherReason::ResumeFailed))
        );
    }

    #[test]
    fn repeated_release_failure_records_release_failed_repeatedly() {
        let mut io = FakeIo {
            fail_resume: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.release_owed = true;
        coordinator.release_failures = MAX_RELEASE_FAILURES;

        let error = coordinator.service_disarm_backlog(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert!(error.to_string().contains(MSG_RELEASE_FAILED_REPEATEDLY));
        assert_eq!(
            coordinator.pending_diagnostic,
            Some(PauseDiagnostic::other(
                PauseOtherReason::ReleaseFailedRepeatedly
            ))
        );
    }
