
        // P1: a failed publication before any collection resolves to the
        // terminal failure gap without replaying the failed poll.
        #[test]
        fn retained_block_p1_resolves_like_sync() {
            for between_passes in [false, true] {
                let log = Log::default();
                let mut driver = if between_passes {
                    let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Fail]);
                    driver.pending_on_tick = Some(1);
                    driver.stop_on_emission = false;
                    driver.interval = Duration::from_secs(60);
                    driver
                } else {
                    let mut driver = Driver::new(&log, false, &[Poll::Fail]);
                    driver.pending = true;
                    driver
                };
                let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
                driver.assert_retained(&outcome);
                assert_eq!(
                    error_text(&outcome),
                    Some("original publication failure".into())
                );
                let run = outcome.retained.as_ref().unwrap();
                assert_eq!(run.block, Some(RetainedBlock::Publication));
                assert!(matches!(run.pass, RetainedPass::BeforeCollection));
                assert_eq!(run.completed_passes, u64::from(between_passes));
                assert_eq!(run.discarded_collections, 0);
                if between_passes {
                    assert_ne!((driver.collected_ptr, driver.report_ptr), (0, 0));
                    assert_eq!(
                        (driver.scene.scans, driver.applies, driver.emissions),
                        (1, 1, 1),
                        "the completed pass stays counted once"
                    );
                } else {
                    assert_eq!((driver.collected_ptr, driver.report_ptr), (0, 0));
                }
                let polls = driver.changes.len();
                assert_eq!(polls, if between_passes { 2 } else { 1 });

                driver.arm_dispose(&[
                    DisposeStep::CommitPoll,
                    DisposeStep::FinishBegin,
                    DisposeStep::FinishPoll,
                ]);
                assert!(driver.dispose_armed);
                let now = Instant::now();
                let mut outcome = slice(&mut driver, outcome, now, 1);
                assert_eq!(
                    outcome.retained.as_ref().unwrap().block,
                    Some(RetainedBlock::Publication)
                );
                assert_eq!((driver.dispose_calls, driver.dispose_commit_polls), (1, 1));
                assert!(driver.publication_pending());
                outcome = slice(&mut driver, outcome, now, 1);
                assert_eq!(
                    outcome.retained.as_ref().unwrap().block,
                    Some(RetainedBlock::Publication)
                );
                assert_eq!((driver.dispose_calls, driver.dispose_finish_begins), (2, 1));
                outcome = slice(&mut driver, outcome, now, 1);
                let run = outcome.retained.as_ref().unwrap();
                assert_eq!(run.block, None);
                assert!(matches!(
                    run.pass,
                    RetainedPass::Terminal {
                        phase: RetainedTerminalPhase::FailureGap
                    }
                ));
                assert_eq!((driver.dispose_calls, driver.dispose_finish_polls), (3, 1));
                assert!(driver.dispose_script.is_empty());
                assert!(!driver.publication_pending());
                assert_eq!(driver.changes.len(), polls, "the failed poll never replays");
                assert_eq!(
                    error_text(&outcome),
                    Some("original publication failure".into())
                );
                assert_eq!(run.discarded_collections, 0);

                let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
                assert_eq!(
                    error_text(&outcome),
                    Some("original publication failure".into())
                );
                assert!(outcome.zero_pass.is_none());
                assert_eq!(
                    outcome.stopped.as_ref().unwrap().summary.passes,
                    u64::from(between_passes)
                );
                assert_eq!(
                    driver.changes.len(),
                    polls + 1,
                    "only the final commit polls again"
                );

                let twin_log = Log::default();
                let (twin, _) = if between_passes {
                    sync_emit_fail(
                        &twin_log,
                        false,
                        &[Poll::Published],
                        "original publication failure",
                    )
                } else {
                    let mut twin = Driver::new(&twin_log, false, &[]);
                    let outcome = drive_initial(
                        &mut twin,
                        ScriptedLane::new(&twin_log),
                        windows(),
                        Some(anyhow!("original publication failure")),
                    );
                    assert!(outcome.retained.is_none());
                    (outcome, twin)
                };
                assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
                assert_eq!(error_text(&outcome), error_text(&twin));
                assert_eq!(
                    outcome.stopped.as_ref().unwrap().events,
                    twin.stopped.as_ref().unwrap().events
                );
                assert_eq!(
                    outcome.stopped.as_ref().unwrap().summary.passes,
                    twin.stopped.as_ref().unwrap().summary.passes
                );
            }
        }

        // P2: a failed publication over an unapplied collection discards that
        // collection (the failure path still drops unapplied work), then
        // reports the failure gap.
        #[test]
        fn retained_block_p2_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Fail]);
            driver.pending_on_collect = true;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(run.pass, RetainedPass::Collected { .. }));
            assert_eq!(driver.changes, [false]);
            assert_eq!((driver.scene.scans, driver.applies), (1, 0));

            driver.arm_dispose(&[DisposeStep::CommitPoll, DisposeStep::FinishPoll]);
            let now = Instant::now();
            let mut outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            assert_eq!((driver.dispose_calls, driver.dispose_commit_polls), (1, 1));
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(run.discarded_collections, 1);
            assert_eq!(driver.changes, [false], "the failed poll never replays");
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert!(outcome.zero_pass.is_none());
            assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 0);

            let twin_log = Log::default();
            let mut twin = Driver::new(&twin_log, false, &[]);
            let twin = drive_initial(
                &mut twin,
                ScriptedLane::new(&twin_log),
                windows(),
                Some(anyhow!("original publication failure")),
            );
            assert!(twin.retained.is_none());
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );
        }

        // P3: a failed first commit resolves to the failure gap; the applied
        // report stays the same object and the commit never replays.
        #[test]
        fn retained_block_p3_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Fail]);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            let RetainedPass::Applied { report, phase } = &run.pass else {
                panic!("retain the exact applied report");
            };
            assert_eq!(*phase, AppliedPassPhase::FirstCommitAttempted);
            assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
            assert_eq!((driver.scene.scans, driver.applies), (1, 1));
            assert_eq!(driver.changes.len(), 1);

            driver.arm_dispose(&[DisposeStep::CommitPoll, DisposeStep::FinishPoll]);
            let now = Instant::now();
            let mut outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(driver.changes.len(), 1, "the failed commit never replays");
            assert_eq!(driver.applies, 1, "no report is applied twice");
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(run.discarded_collections, 0);

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 1);

            let twin_log = Log::default();
            let (twin, _) = sync_emit_fail(
                &twin_log,
                false,
                &[Poll::Published],
                "original publication failure",
            );
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );
            assert_eq!(
                outcome.stopped.as_ref().unwrap().summary.passes,
                twin.stopped.as_ref().unwrap().summary.passes
            );
        }

        // P4: a failed scoped-receipts commit resolves to the failure gap;
        // scoped completion ran exactly once and never runs again.
        #[test]
        fn retained_block_p4_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, true, &[Poll::Published, Poll::Pending, Poll::Fail]);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            let RetainedPass::Applied { report, phase } = &run.pass else {
                panic!("retain the exact applied report");
            };
            assert_eq!(*phase, AppliedPassPhase::ScopedReceiptsAttempted);
            assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
            assert_eq!((driver.finishes, driver.changes.len()), (1, 3));

            driver.arm_dispose(&[DisposeStep::CommitPoll, DisposeStep::FinishPoll]);
            let now = Instant::now();
            let mut outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(driver.changes.len(), 3, "the failed commit never replays");
            assert_eq!(driver.finishes, 1, "scoped completion never reruns");
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );

            let twin_log = Log::default();
            let (twin, _) = sync_emit_fail(
                &twin_log,
                true,
                &[Poll::Published, Poll::Published],
                "original publication failure",
            );
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );
        }

        // P5: a failed pass emission resolves to the failure gap; the pass
        // stays counted once and the emission never replays.
        #[test]
        fn retained_block_p5_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Pending]);
            driver.stop_after_poll = Some(1);
            let mut outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.polls.push_back(Poll::Published);
            for _ in 0..8 {
                if matches!(
                    outcome.retained.as_ref().unwrap().pass,
                    RetainedPass::Applied {
                        phase: AppliedPassPhase::ReadyToEmit,
                        ..
                    }
                ) {
                    break;
                }
                outcome = slice(&mut driver, outcome, Instant::now(), 1);
            }
            let outcome = slice_with(
                &mut driver,
                outcome,
                Instant::now(),
                1,
                &mut |driver, point| {
                    assert!(matches!(point, Publish::Pass { .. }));
                    driver.emissions += 1;
                    Err(anyhow!("partial pass output failed"))
                },
            );
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            let RetainedPass::Applied { report, phase } = &run.pass else {
                panic!("retain the same report on output failure");
            };
            assert_eq!(*phase, AppliedPassPhase::EmissionAttempted);
            assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
            assert_eq!(run.completed_passes, 1);
            assert_eq!(driver.emissions, 1);
            assert_eq!(
                error_text(&outcome),
                Some("partial pass output failed".into())
            );

            driver.arm_dispose(&[DisposeStep::CommitPoll, DisposeStep::FinishPoll]);
            let now = Instant::now();
            let mut outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(run.completed_passes, 1, "the pass stays counted once");
            assert_eq!(driver.emissions, 1, "the failed emission never replays");
            assert_eq!(
                error_text(&outcome),
                Some("partial pass output failed".into())
            );

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("partial pass output failed".into())
            );
            assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 1);

            let twin_log = Log::default();
            let (twin, _) = sync_emit_fail(
                &twin_log,
                false,
                &[Poll::Published],
                "partial pass output failed",
            );
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );
        }

        // P6: a scoped-startup gap without a collection control records its
        // own first error, then reports the failure gap. The loop cannot
        // reach this state on its own (entering the phase needs a cancelled
        // control, blocking needs none, and cancellation is sticky), so the
        // test plants the blocked state the loop arm describes.
        #[test]
        fn retained_block_p6_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, true, &[Poll::Published]);
            let mut outcome = before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
            let now = Instant::now();
            for _ in 0..8 {
                if matches!(
                    outcome.retained.as_ref().unwrap().pass,
                    RetainedPass::Terminal {
                        phase: RetainedTerminalPhase::ScopedStartupGap,
                    }
                ) {
                    break;
                }
                outcome = slice(&mut driver, outcome, now, 1);
            }
            let (mut run, error) = retained(outcome);
            assert!(error.is_none());
            assert!(run.control.as_ref().unwrap().check().is_err());
            run.control = None;
            run.block = Some(RetainedBlock::Publication);
            let mut outcome = ClassicOutcome {
                stopped: None,
                error,
                zero_pass: None,
                retained: Some(run),
            };

            driver.arm_dispose(&[]);
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(driver.dispose_calls, 1);
            assert_eq!(
                error_text(&outcome),
                Some("scoped startup gap without collection control".into())
            );
            assert_eq!(driver.changes.len(), 1, "no callback replays");
            assert_eq!(run.completed_passes, 0);
            assert_eq!(run.discarded_collections, 0);

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("scoped startup gap without collection control".into())
            );
            assert_eq!(gap_subjects(&log), ["gap:inventory capture failed"]);
            assert!(outcome.zero_pass.is_none());
            assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 0);
        }

        // P7: a failed scoped-startup commit resolves to the failure gap.
        #[test]
        fn retained_block_p7_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, true, &[Poll::Published, Poll::Fail]);
            let outcome = before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
            let now = Instant::now();
            let outcome = pump_until_block_or_final(&mut driver, outcome, now, &mut publish);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::ScopedStartupCommitAttempted,
                }
            ));
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(driver.changes.len(), 2);
            assert_eq!(run.completed_passes, 0);

            driver.arm_dispose(&[DisposeStep::CommitPoll, DisposeStep::FinishPoll]);
            let mut outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(driver.changes.len(), 2, "the failed commit never replays");
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(
                gap_subjects(&log),
                [
                    "gap:cgroup collection cancelled before launch",
                    "gap:inventory capture failed",
                ]
            );
            assert!(outcome.zero_pass.is_none());
        }

        // P8: a failed retiring publication resolves back to the native stop,
        // where the set error makes the error disposition admissible.
        #[test]
        fn retained_block_p8_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Fail]);
            driver.pending = true;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(run.pass, RetainedPass::BeforeCollection));

            driver.arm_dispose(&[]);
            let now = Instant::now();
            let outcome = slice(&mut driver, outcome, now, 1);
            assert!(matches!(
                outcome.retained.as_ref().unwrap().pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            let outcome =
                pump_until_block_or_final(&mut driver, outcome, now, &mut |driver, point| {
                    if matches!(point, Publish::Retiring { .. }) {
                        Err(anyhow!("retiring publish failed"))
                    } else {
                        publish(driver, point)
                    }
                });
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::RetiringAttempted,
                }
            ));
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into()),
                "the first error is kept"
            );

            driver.arm_dispose(&[DisposeStep::CommitPoll]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop
                }
            ));
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(gap_subjects(&log), ["gap:inventory capture failed"]);

            let twin_log = Log::default();
            let mut twin = Driver::new(&twin_log, false, &[]);
            let lane = NativeLane::start(ScriptedLane::new(&twin_log), &mut twin, windows(), None)
                .map_err(|(_, reason)| reason)
                .unwrap();
            let stop = || false;
            let clock = LoopClock {
                deadline: None,
                stop: &stop,
                second_stop: &|| false,
                now: &Instant::now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: NO_COLLECTION_TICK,
            };
            let twin = run_classic_finalizing(
                &mut twin,
                Some(lane),
                &clock,
                Some(anyhow!("original publication failure")),
                &mut |_, point| {
                    if matches!(point, Publish::Retiring { .. }) {
                        Err(anyhow!("retiring publish failed"))
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(twin.retained.is_none());
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );
        }

        // P9: a failed final commit resolves to the stop emission when a
        // native owner or a zero-pass diagnostic remains, else completes.
        #[test]
        fn retained_block_p9_resolves_like_sync() {
            // Native owner: emit the stop after disposal.
            let log = Log::default();
            let mut driver =
                Driver::new(&log, false, &[Poll::Published, Poll::Pending, Poll::Fail]);
            let outcome = before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
            let now = Instant::now();
            let outcome = pump_until_block_or_final(&mut driver, outcome, now, &mut publish);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FinalCommitAttempted,
                }
            ));
            assert!(matches!(run.native, Some(RetainedNative::Stopped(_))));
            assert_eq!(driver.changes.len(), 3);
            driver.arm_dispose(&[DisposeStep::FinishPoll]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::EmitStop
                }
            ));
            assert_eq!(driver.changes.len(), 3, "the failed commit never replays");
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
            assert!(outcome.zero_pass.is_some());

            let twin_log = Log::default();
            let mut twin = Driver::new(&twin_log, false, &[]);
            twin.commit_failures
                .push_back("original publication failure");
            twin.stop.set(true);
            let twin_outcome = drive(&mut twin, ScriptedLane::new(&twin_log), windows());
            assert!(twin_outcome.retained.is_none());
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin_outcome));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin_outcome.stopped.as_ref().unwrap().events
            );

            // Best effort: no native owner but a zero-pass diagnostic keeps
            // the terminal error on its own channel and still emits the stop.
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Fail]);
            let outcome = before_collection(&mut driver, None, None);
            let outcome = pump_until_block_or_final(&mut driver, outcome, now, &mut publish);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FinalCommitAttempted,
                }
            ));
            assert!(run.native.is_none());
            assert!(error_text(&outcome).is_none());
            assert_eq!(
                run.terminal_callback_error.as_ref().unwrap().to_string(),
                "original publication failure"
            );
            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::EmitStop
                }
            ));
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(outcome.retained.is_none());
            assert!(error_text(&outcome).is_none());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
            assert!(outcome.zero_pass.is_some());
            assert!(outcome.stopped.is_none());

            // Neither owner nor diagnostic: complete at once.
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Fail]);
            let outcome = before_collection(&mut driver, None, Some(anyhow!("first run failure")));
            let outcome = pump_until_block_or_final(&mut driver, outcome, now, &mut publish);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FinalCommitAttempted,
                }
            ));
            assert!(run.native.is_none());
            assert_eq!(error_text(&outcome), Some("first run failure".into()));
            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::Complete
                }
            ));
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(error_text(&outcome), Some("first run failure".into()));
            assert_eq!(gap_subjects(&log), ["gap:inventory capture failed"]);
            assert!(outcome.zero_pass.is_none());
            assert!(outcome.stopped.is_none());
        }
