
    #[test]
    fn auto_arm_failure_with_unproven_disarm_retries_until_proven() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_remove: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);

        // Doubt resumes even though the removal failed, and the debt stays.
        assert!(io.events.contains(&"remove"));
        assert!(io.events.contains(&"resume"));
        assert!(io.resumed);
        assert!(coordinator.disarm_owed);
        assert_eq!(io.arm_failed_notes, 1);
        // The next disabled pass retries the removal and releases any
        // stop that landed meanwhile, then clears the debt.
        io.fail_remove = false;
        io.events.clear();
        io.resumed = false;
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert_eq!(io.events, ["remove", "resume"]);
        assert!(io.resumed);
        assert!(!coordinator.disarm_owed);
        // Proven: further passes are silent.
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(io.events.is_empty());
    }

    #[test]
    fn auto_arm_failure_with_unreadable_map_resumes_and_owes_disarm() {
        let mut io = FakeIo {
            same_generation: false,
            fail_read: true,
            fail_remove: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);

        // An unreadable map is doubt: remove attempted, child released,
        // debt kept until a removal proves the kernel clean.
        assert!(io.events.contains(&"remove"));
        assert!(io.events.contains(&"resume"));
        assert!(io.resumed);
        assert!(coordinator.disarm_owed);
        assert_eq!(io.arm_failed_notes, 1);
    }

    #[test]
    fn auto_arm_failure_with_failing_release_owes_release_and_gaps() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_resume: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);

        // The removal proved the kernel clean, but the release failed
        // with the child alive: only the release debt stays, with the
        // named gap beside the arm-failure row.
        assert_eq!(io.events, ["read", "remove", "resume"]);
        assert!(!io.resumed);
        assert!(!coordinator.disarm_owed);
        assert!(coordinator.release_owed);
        assert_eq!(io.arm_failed_notes, 1);
        assert_eq!(io.release_unproven_notes, 1);
        // The next disabled pass retries the release alone (the map is
        // already proven clean), then clears the debt.
        io.fail_resume = false;
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert_eq!(io.events, ["resume"]);
        assert!(io.resumed);
        assert!(!coordinator.release_owed);
        assert_eq!(io.release_unproven_notes, 1);
        // Proven: further passes are silent.
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(io.events.is_empty());
    }

    #[test]
    fn auto_arm_failure_with_failing_release_and_dead_child_owes_no_release() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_resume: true,
            original_exited: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);

        // The child was already gone: nothing is owed, so no signal, no
        // debt and no release row — only the arm-failure row names the
        // incident.
        assert_eq!(io.events, ["read", "remove"]);
        assert!(!coordinator.disarm_owed);
        assert!(!coordinator.release_owed);
        assert_eq!(io.arm_failed_notes, 1);
        assert_eq!(io.release_unproven_notes, 0);
        // Nothing owed: the next pass is silent.
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(io.events.is_empty());
    }

    #[test]
    fn disarm_backlog_with_failing_release_retries_until_proven_or_gone() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_resume: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.release_owed);

        // Every pass retries the release while the child lives; each
        // failure re-files the row (deduped downstream to one).
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert_eq!(io.events, ["resume"]);
        assert!(coordinator.release_owed);
        assert_eq!(io.release_unproven_notes, 2);
        // A gone child settles the debt silently: the release is moot,
        // and no further signal is attempted.
        io.original_exited = true;
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(io.events.is_empty());
        assert!(!coordinator.release_owed);
        assert_eq!(io.release_unproven_notes, 2);
        // Settled: further passes are silent.
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(io.events.is_empty());
    }

    #[test]
    fn disarm_backlog_protective_resume_failure_owes_release() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_remove: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.disarm_owed);
        assert!(!coordinator.release_owed);
        assert_eq!(io.release_unproven_notes, 0);

        // The doubted key earns a protective resume on every pass; when
        // that fails with the child alive, the release becomes debt too.
        io.fail_resume = true;
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert_eq!(io.events, ["remove", "resume"]);
        assert!(coordinator.disarm_owed);
        assert!(coordinator.release_owed);
        assert_eq!(io.release_unproven_notes, 1);
    }

    #[test]
    fn disarm_backlog_release_liveness_doubt_still_retries_the_release() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_resume: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.release_owed);

        // An unreadable liveness read is doubt, not a death: the pass
        // still attempts the release instead of settling the debt.
        io.fail_resume = false;
        io.fail_original_exited = true;
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert_eq!(io.events, ["resume"]);
        assert!(io.resumed);
        assert!(!coordinator.release_owed);
    }

    #[test]
    fn auto_arm_failure_with_failing_release_and_unreadable_liveness_owes_release() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_resume: true,
            fail_original_exited: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);

        // Doubt at the first attempt owes exactly like a live child: the
        // liveness read failed, so the release cannot be moot.
        assert_eq!(io.events, ["read", "remove", "resume"]);
        assert!(!coordinator.disarm_owed);
        assert!(coordinator.release_owed);
        assert_eq!(io.arm_failed_notes, 1);
        assert_eq!(io.release_unproven_notes, 1);
        // A later proven release clears the debt.
        io.fail_resume = false;
        io.fail_original_exited = false;
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert_eq!(io.events, ["resume"]);
        assert!(io.resumed);
        assert!(!coordinator.release_owed);
        assert_eq!(io.release_unproven_notes, 1);
    }

    #[test]
    fn disarm_backlog_release_failures_escalate_to_lifecycle_after_bound() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_resume: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.release_owed);
        assert_eq!(coordinator.release_failures, 1);
        assert_eq!(io.release_unproven_notes, 1);

        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.release_owed);
        assert_eq!(coordinator.release_failures, 2);
        assert_eq!(io.release_unproven_notes, 2);

        // The third consecutive live failure ends the capture with a
        // lifecycle error instead of leaving the child stopped forever.
        io.events.clear();
        let error = coordinator.arm(&mut io).unwrap_err();
        assert!(error.lifecycle());
        assert_eq!(
            error.messages,
            vec![
                "owned child release failed repeatedly; ending the capture so the child is not left stopped".to_owned(),
                "resume".to_owned(),
            ],
            "the lifecycle error names the bound and preserves the final release failure"
        );
        assert!(coordinator.release_owed);
        assert_eq!(coordinator.release_failures, MAX_RELEASE_FAILURES);
        assert_eq!(io.release_unproven_notes, 3);
        assert!(io.events.contains(&"resume"));
        assert_eq!(
            coordinator.counters(),
            PauseCounters {
                attempts: 2,
                confirmed: 0,
                partial: 1,
                unavailable: 0,
            },
            "the escalation opens its own attempt before the run loop closes it"
        );

        coordinator.note_failed_cycle(false);
        assert_eq!(
            coordinator.counters(),
            PauseCounters {
                attempts: 2,
                confirmed: 0,
                partial: 2,
                unavailable: 0,
            },
            "the run loop closes the escalation attempt as its own partial"
        );
        assert_eq!(coordinator.refusal(), Some(PauseRefusal::Refused));
        assert!(coordinator.counters().valid());
    }

    #[test]
    fn terminal_cleanup_honours_release_debt_with_a_final_resume() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_resume: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.release_owed);

        io.fail_resume = false;
        io.events.clear();
        io.resumed = false;
        coordinator.cleanup(&mut io).unwrap();
        assert!(io.events.contains(&"resume"));
        assert!(io.resumed);
        assert!(!coordinator.release_owed);
        assert_eq!(coordinator.release_failures, 0);
    }

    #[test]
    fn terminal_cleanup_release_liveness_doubt_still_resumes() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_resume: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.release_owed);

        io.fail_resume = false;
        io.fail_original_exited = true;
        io.resumed = false;
        io.events.clear();
        coordinator.cleanup(&mut io).unwrap();
        assert!(io.resumed);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
        assert!(!coordinator.release_owed);
        assert_eq!(coordinator.release_failures, 0);
    }

    #[test]
    fn terminal_cleanup_settles_release_debt_silently_when_the_child_is_gone() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_resume: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.release_owed);

        io.original_exited = true;
        io.events.clear();
        coordinator.cleanup(&mut io).unwrap();
        assert!(!io.events.contains(&"resume"));
        assert!(!coordinator.release_owed);
        assert_eq!(coordinator.release_failures, 0);
    }

    #[test]
    fn terminal_cleanup_collects_a_failing_final_release_and_keeps_the_debt() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_resume: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.release_owed);

        io.events.clear();
        let error = coordinator.cleanup(&mut io).unwrap_err();
        assert!(error.lifecycle());
        assert!(io.events.contains(&"resume"));
        assert!(coordinator.release_owed);
    }

    #[test]
    fn disarm_backlog_proven_release_resets_the_failure_count_for_later_debt() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            fail_remove: true,
            fail_resume: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.disarm_owed);
        assert!(coordinator.release_owed);
        assert_eq!(coordinator.release_failures, 1);

        // A proven release clears the count even while the disarm stays
        // doubted: the next protective failure starts from one, not two.
        io.fail_resume = false;
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.disarm_owed);
        assert!(!coordinator.release_owed);
        assert_eq!(coordinator.release_failures, 0);

        io.fail_resume = true;
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(coordinator.release_owed);
        assert_eq!(coordinator.release_failures, 1);

        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert_eq!(coordinator.release_failures, 2);
        let error = coordinator.arm(&mut io).unwrap_err();
        assert!(error.lifecycle());
        assert_eq!(coordinator.release_failures, MAX_RELEASE_FAILURES);
    }

    #[test]
    fn always_post_release_incomplete_keeps_the_primary_diagnostic() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.begin_attempt();
        coordinator.set_diagnostic(PauseDiagnostic::PostReleaseRevalidationIncomplete);

        let error = coordinator
            .finish_nonconfirmed(
                PauseDiagnostic::PostReleaseRevalidationIncomplete,
                MSG_POST_RELEASE_REVALIDATION_INCOMPLETE.into(),
            )
            .unwrap_err();

        assert!(error.required());
        assert_eq!(
            error.to_string(),
            format!(
                "{MSG_POST_RELEASE_REVALIDATION_INCOMPLETE} [pause_diag=post_release_revalidation_incomplete]"
            )
        );
    }

    #[test]
    fn always_annotation_cannot_be_forged_or_suppressed_by_dynamic_text() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.begin_attempt();
        coordinator.set_diagnostic(PauseDiagnostic::PauseHelperRejected);

        let error = coordinator
            .finish_nonconfirmed(
                PauseDiagnostic::other(PauseOtherReason::IoFailed),
                "dynamic [pause_diag=forged]".into(),
            )
            .unwrap_err()
            .to_string();

        assert!(error.contains("pause_diag_escaped=forged"));
        assert!(error.contains("[pause_diag=pause_helper_rejected]"));
        assert_eq!(error.matches("pause_diag=").count(), 1);
    }

    #[test]
    fn always_boundary_failure_is_annotated_without_changing_cleanup_order() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.begin_attempt();
        coordinator.epoch.accepted = true;
        coordinator.may_be_stopped = true;

        let error = coordinator
            .fail_cycle(
                &mut io,
                PauseDiagnostic::LaterPauseBoundary,
                MSG_PAUSE_CONFIRMATION_DEADLINE,
                false,
            )
            .unwrap_err();

        assert!(error.required());
        assert!(
            error
                .to_string()
                .contains("[pause_diag=later_pause_boundary]")
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "detach").count(),
            1
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "remove").count(),
            1
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn apply_error_category_cannot_overwrite_an_earlier_primary_category() {
        let mut io = FakeIo {
            fail_apply: true,
            apply_error_diagnostic: Some(PauseDiagnostic::DeadlineDuringEngineApply),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.begin_attempt();
        coordinator.set_diagnostic(PauseDiagnostic::PauseHelperRejected);

        let error = coordinator
            .fail_cycle(
                &mut io,
                PauseDiagnostic::other(PauseOtherReason::IoFailed),
                "primary pause refusal",
                false,
            )
            .unwrap_err();

        assert!(error.required());
        assert!(
            error
                .to_string()
                .contains("[pause_diag=pause_helper_rejected]")
        );
        assert_eq!(error.to_string().matches("pause_diag=").count(), 1);
    }

    #[test]
    fn failure_cleanup_apply_category_cannot_overwrite_primary_fallback() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            fail_terminal_apply: true,
            apply_error_diagnostic: Some(PauseDiagnostic::DeadlineBeforeEngineApply),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.epoch.accepted = true;
        coordinator.may_be_stopped = true;

        let error = coordinator
            .fail_cycle(
                &mut io,
                PauseDiagnostic::LaterPauseBoundary,
                "primary pause refusal",
                false,
            )
            .unwrap_err();

        assert!(error.required());
        assert!(
            error
                .to_string()
                .contains("[pause_diag=later_pause_boundary]")
        );
        assert_eq!(error.to_string().matches("pause_diag=").count(), 1);
        let detach = io.events.iter().position(|event| *event == "detach");
        let apply = io.events.iter().position(|event| *event == "account");
        let remove = io.events.iter().position(|event| *event == "remove");
        let resume = io.events.iter().position(|event| *event == "resume");
        assert!(
            apply.unwrap() < remove.unwrap()
                && remove.unwrap() < resume.unwrap()
                && resume.unwrap() < detach.unwrap()
        );
    }

    #[test]
    fn successful_failure_cleanup_apply_adopts_its_typed_category() {
        let mut io = FakeIo {
            apply_outcome_diagnostic: Some(PauseDiagnostic::DeadlineDuringEngineApply),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());

        let error = coordinator
            .terminal_cleanup_with_cause(&mut io, vec!["lifecycle".into()], false, true)
            .unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(
            coordinator.pending_diagnostic,
            Some(PauseDiagnostic::DeadlineDuringEngineApply)
        );
        assert!(io.events.contains(&"account"));
    }

    #[test]
    fn terminal_preserves_required_failure_and_cleanup_errors() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fail_apply = true;
        io.apply_error_diagnostic = Some(PauseDiagnostic::DeadlineDuringEngineApply);
        io.fail_detach = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.required());
        assert!(error.lifecycle());
        assert!(
            error
                .to_string()
                .contains("[pause_diag=deadline_during_engine_apply]")
        );
        assert!(error.to_string().contains("apply"));
        assert!(error.to_string().contains("detach"));
        assert!(io.events.contains(&"account"));
        assert!(io.events.contains(&"remove"));
        assert!(io.events.contains(&"resume"));
    }

    #[test]
    fn terminal_preserves_rejected_helper_and_cleanup_errors() {
        let mut io = successful_io(vec![record(10, -libc::EPERM as i64, false)]);
        io.fail_detach = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.required());
        assert!(error.lifecycle());
        assert!(error.to_string().contains("rejected SIGSTOP"));
        assert!(
            error
                .to_string()
                .contains("[pause_diag=pause_helper_rejected]")
        );
        assert!(error.to_string().contains("detach"));
        assert!(io.events.contains(&"account"));
        assert!(io.events.contains(&"remove"));
    }

    #[test]
    fn terminal_preserves_required_prearm_and_cleanup_errors() {
        let mut io = FakeIo {
            same_generation: false,
            fail_detach: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());

        let error = coordinator.arm(&mut io).unwrap_err();

        assert!(error.required());
        assert!(error.lifecycle());
        assert!(error.to_string().contains("generation changed"));
        assert!(error.to_string().contains("detach"));
        assert!(io.events.contains(&"account"));
        assert!(io.events.contains(&"remove"));
    }

    #[test]
    fn ring_loss_is_rechecked_after_drain_and_immediately_before_resume() {
        for losses in [
            VecDeque::from([Ok(0), Ok(0), Ok(1)]),
            VecDeque::from([Ok(0), Ok(0), Ok(0), Ok(1)]),
        ] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            io.ring_losses = losses;
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.ring_loss_baseline = io.ring_loss().unwrap();
            coordinator.arm_for_test();

            coordinator.service(&mut io).unwrap();

            assert_eq!(coordinator.counters(), PauseCounters::partial(1));
            assert_eq!(
                io.events.iter().filter(|event| **event == "resume").count(),
                1
            );
        }
    }

    #[test]
    fn no_winner_failure_cleanup_has_one_fixed_item_budget() {
        let sibling = record(10, COALESCED_NO_HELPER_RC, true);
        let mut io = successful_io(Vec::new());
        io.queue = std::iter::repeat_n(Ok(Some(DiscoveryItem::Record(sibling))), 500)
            .chain(std::iter::once(Ok(None)))
            .collect();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert!(
            io.events
                .iter()
                .filter(|event| **event == "dequeue")
                .count()
                <= 128
        );
        assert_eq!(io.authorization, None);
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
    }

    #[test]
    fn initial_armed_or_absent_clears_only_unconsumed_resume_debt() {
        // An ARMED observation still refutes the unproven stop belief, but
        // the removal itself cannot prove no hook won inside it, so it
        // protectively resumes; an absent key has nothing to doubt.
        for (authorization, resumes) in [(Some(PAUSE_ARMED), 1), (None, 0)] {
            let mut io = FakeIo {
                authorization,
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.begin_attempt();
            coordinator.may_be_stopped = true;

            coordinator.cleanup(&mut io).unwrap();

            assert_eq!(
                io.events.iter().filter(|event| **event == "resume").count(),
                resumes,
                "{authorization:?}"
            );
        }

        // A zero candidate over an *intact* arm is refuted, not debt: ARMED is
        // proof the kernel never consumed it. Only a candidate no arm explains
        // keeps the protective resume. Either way the cleanup removal itself
        // cannot prove no hook won inside it, so it protectively resumes too.
        for (authorization, resumes) in [(Some(PAUSE_ARMED), 1), (None, 1)] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            io.authorization = authorization;
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();
            coordinator.service(&mut io).unwrap();
            coordinator.cleanup(&mut io).unwrap();
            assert_eq!(
                io.events.iter().filter(|event| **event == "resume").count(),
                resumes,
                "{authorization:?}"
            );
        }
    }

    #[test]
    fn malformed_auto_epoch_is_partial_not_lifecycle() {
        let mut io = FakeIo {
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Malformed)), Ok(None)]),
            authorization: Some(PAUSE_REQUESTED),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    /// The helper refused the stop, so the key that could not be deleted
    /// hides none: the cycle is partial and only the removal stays owed.
    #[test]
    fn a_rejected_stop_with_an_undeletable_key_is_partial() {
        let mut io = successful_io(vec![record(10, -libc::EPERM as i64, false)]);
        io.fail_remove = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(!io.events.contains(&"resume"));
        assert!(coordinator.disarm_owed);
        io.fail_remove = false;
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert_eq!(io.authorization, None);
        assert!(!coordinator.disarm_owed);
    }

    #[test]
    fn malformed_requested_cleanup_drains_removes_protectively_resumes_and_detaches() {
        let mut io = FakeIo {
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Malformed)), Ok(None)]),
            authorization: Some(PAUSE_REQUESTED),
            fail_detach: true,
            fail_remove: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();
        let error = coordinator.cleanup(&mut io).unwrap_err();
        assert!(error.lifecycle());
        assert_eq!(
            io.events,
            [
                "dequeue", "dequeue", "account", "read", "remove", "resume", "detach"
            ],
            "cleanup must retain failures without short-circuiting before resume"
        );
        assert!(!coordinator.cleaned);
        io.fail_detach = false;
        io.fail_remove = false;
        // G4: the failed cleanup discovered the unserviced stop (REQUESTED
        // opened the owner), so the successful retry still closes it
        // unconfirmed — `always` refuses — instead of reporting success.
        let retry = coordinator.cleanup(&mut io).unwrap_err();
        assert!(
            retry.required(),
            "the retry refuses the unserviced stop: {retry}"
        );
        assert!(!retry.lifecycle(), "{retry}");
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            2,
            "the key still said that a hook used it, so the retry releases again"
        );
        assert!(coordinator.cleaned);
    }

    /// F-25: the capture can end (operator stop, `--duration`) after the
    /// kernel consumed an arm and before the capture tick that would have
    /// serviced it. The helper's SIGSTOP still holds the child, so terminal
    /// cleanup resumes it — and the owner that cleanup opens never confirmed,
    /// so it must close like every other unconfirmed owner: `auto` counts it
    /// partial, `always` refuses. It is never rendered as a confirmed stop.
    #[test]
    fn an_unserviced_stop_at_shutdown_is_resumed_and_never_reported_confirmed() {
        for policy in [PausePolicy::Auto, PausePolicy::Always] {
            let mut io = FakeIo {
                queue: VecDeque::from([
                    Ok(Some(DiscoveryItem::Record(record(10, 0, false)))),
                    Ok(None),
                ]),
                authorization: Some(PAUSE_REQUESTED),
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
            coordinator.arm_for_test();

            let result = coordinator.cleanup(&mut io);

            assert_eq!(
                io.events,
                [
                    "dequeue", "dequeue", "account", "read", "remove", "resume", "detach"
                ],
                "{policy:?}: the held child is resumed once, after removal"
            );
            assert_eq!(io.authorization, None, "{policy:?}");
            assert_eq!(coordinator.counters().confirmed, 0, "{policy:?}");
            match policy {
                PausePolicy::Auto => {
                    result.expect("an auto owner that never confirmed is a partial attempt");
                    assert_eq!(coordinator.counters(), PauseCounters::partial(1));
                    assert_eq!(coordinator.counters().status(), PauseStatus::Partial);
                }
                PausePolicy::Always => {
                    let error = result.expect_err("always never reports an unconfirmed stop");
                    assert!(error.required(), "{error}");
                    assert!(!error.lifecycle(), "{error}");
                    assert_eq!(
                        error.to_string(),
                        format!(
                            "{MSG_UNSERVICED_AT_CLEANUP} [pause_diag=other_auto_nonconfirmed:unserviced_stop_at_cleanup]"
                        )
                    );
                }
                PausePolicy::Never => unreachable!(),
            }
        }
    }
