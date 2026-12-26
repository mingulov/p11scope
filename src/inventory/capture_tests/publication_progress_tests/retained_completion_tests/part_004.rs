
        // A task the latest pass enumerated stays silent at stop: the
        // diff reports only what the latest completed pass missed.
        #[test]
        fn stop_diff_stays_silent_for_enumerated_tasks() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            driver.stopped_pids = vec![PID];
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(
                driver
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .all(|gap| gap.subject != STOP_DIFF_GAP_SUBJECT),
                "an enumerated task live at stop stays silent: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // A post-pass exec newcomer is named once, by the exec gap: the
        // stop diff never double-reports a pid the exec set already holds.
        #[test]
        fn stop_diff_skips_exec_newcomers() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            driver.stopped_pids = vec![9];
            let mut lane = ScriptedLane::new(&log);
            lane.staged_execs.push_back(vec![9]);
            let outcome = drive(&mut driver, lane, windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(
                has_post_pass_gap(&driver.scene, &[9]),
                "the exec gap names the newcomer: {:?}",
                driver.scene.gap_subjects(),
            );
            assert!(
                driver
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .all(|gap| gap.subject != STOP_DIFF_GAP_SUBJECT),
                "the stop diff never double-reports an exec newcomer: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // A stop-time enumeration that lost members says so: late
        // starters among the unlisted are invisible, never silently
        // covered.
        #[test]
        fn stop_diff_reports_lost_enumeration_members() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            driver.stopped_pids = vec![PID];
            driver.stop_lost = 3;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == STOP_ENUMERATION_LOST_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("lost stop-time enumeration members must mark incomplete coverage");
            assert!(
                reason.starts_with("3 /proc member(s)"),
                "the gap counts the unlisted members, got: {reason}"
            );
        }

        // A repeated terminal disclosure stays silent: the stop diff
        // fires once.
        #[test]
        fn stop_diff_fires_once_across_repeated_terminal_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            driver.stopped_pids = vec![99];
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            let diff_gaps = || {
                driver
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .filter(|gap| gap.subject == STOP_DIFF_GAP_SUBJECT)
                    .count()
            };
            let fired = diff_gaps();
            assert_eq!(fired, 1, "the stop diff fires at the stop");
            let _ = diff_gaps;
            // A repeat restates newcomers and loss alike, yet stages
            // nothing: the latch covers the loss mark too.
            let restaged = driver.scene.coordinator.note_post_pass_newcomers(&[99], 7);
            assert!(!restaged, "a repeated terminal call stages nothing");
            let rerun = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .filter(|gap| gap.subject == STOP_DIFF_GAP_SUBJECT)
                .count();
            assert_eq!(rerun, 1, "a repeated terminal call stays silent");
            assert!(
                driver
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .all(|gap| gap.subject != STOP_ENUMERATION_LOST_SUBJECT),
                "the latch covers the loss mark too: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Twin: the same pid hooking twice as one task (a re-exec keeps
        // its task ticket) counts once — tickets dedupe re-execs while
        // separating reuse.
        #[test]
        fn post_pass_exec_same_ticket_reexec_counts_once() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_ticketed_execs
                .push_back(vec![(9, 101), (9, 101)]);
            let outcome = drive(&mut driver, lane, windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == POST_PASS_GAP_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("a re-execing newcomer must mark unknown coverage");
            assert!(
                reason.starts_with("calls of 1 process(es) may be missing"),
                "one task counts once, got: {reason}"
            );
            assert!(
                reason.contains("pids 9"),
                "the gap names the pid, got: {reason}"
            );
        }

        // Twin: a stop with no post-pass EXEC hooks leaves no coverage
        // mark — the disclosure fires only when newcomers exist.
        #[test]
        fn post_pass_exec_free_stop_marks_no_coverage_gap() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(outcome.stopped.is_some(), "the terminal path completes");
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                !has_any_post_pass_gap(&driver.scene),
                "a stop with no post-pass EXECs must not mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // A provider-free newcomer (checked clean in its discarded pass)
        // with a post-pass EXEC hook gets only the "unknown" coverage
        // mark, never the provider-loss mark.
        #[test]
        fn provider_free_post_pass_exec_gets_only_unknown_wording() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.joiner = Some((8, 800, 2));
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_execs.push_back(vec![8]);
            let outcome = drive(&mut driver, lane, windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(outcome.stopped.is_some(), "the terminal path completes");
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(8).is_none(),
                "the discarded pass never admits its joiner"
            );
            assert!(
                has_post_pass_gap(&driver.scene, &[8]),
                "a provider-free post-pass newcomer must mark unknown coverage: {:?}",
                driver.scene.gap_subjects(),
            );
            assert!(
                !has_stop_discard_gap(&driver.scene),
                "a provider-free newcomer must not mark provider loss: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // S1: a failed scoped completion keeps its mutated report without
        // retry, notes the scoped gap once, then reports the failure gap.
        #[test]
        fn retained_block_s1_resolves_like_sync() {
            for planted_attempted in [false, true] {
                let log = Log::default();
                let mut driver = Driver::new(&log, true, &[Poll::Published]);
                driver.fail_finish = true;
                let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
                driver.assert_retained(&outcome);
                assert_eq!(
                    error_text(&outcome),
                    Some("completion failed after mutating the original report".into())
                );
                let (mut run, error) = retained(outcome);
                let RetainedPass::Applied { report, phase } = &run.pass else {
                    panic!("retain the exact applied report");
                };
                assert_eq!(*phase, AppliedPassPhase::ScopedCompletionFailed);
                assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
                assert_eq!(report.scan_callers, 73);
                assert_eq!((driver.finishes, driver.changes.len()), (1, 1));
                if planted_attempted {
                    // The same mutated report under the attempted phase: the
                    // loop arm describes both, the sync path retains Failed.
                    let RetainedPass::Applied { phase, .. } = &mut run.pass else {
                        unreachable!();
                    };
                    *phase = AppliedPassPhase::ScopedCompletionAttempted;
                }
                let (scans, applies, emissions) =
                    (driver.scene.scans, driver.applies, driver.emissions);
                let outcome = ClassicOutcome {
                    stopped: None,
                    error,
                    zero_pass: None,
                    retained: Some(run),
                };

                driver.arm_dispose(&[]);
                let now = Instant::now();
                let outcome = slice(&mut driver, outcome, now, 1);
                let run = outcome.retained.as_ref().unwrap();
                assert_eq!(run.block, None);
                assert!(matches!(
                    run.pass,
                    RetainedPass::Terminal {
                        phase: RetainedTerminalPhase::FailureGap
                    }
                ));
                assert_eq!(driver.finishes, 1, "scoped completion never reruns");
                assert_eq!(
                    (driver.scene.scans, driver.applies, driver.emissions),
                    (scans, applies, emissions),
                    "no new pass work starts"
                );
                assert_eq!(
                    error_text(&outcome),
                    Some("completion failed after mutating the original report".into())
                );

                let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
                assert_eq!(
                    error_text(&outcome),
                    Some("completion failed after mutating the original report".into())
                );
                assert_eq!(
                    gap_subjects(&log),
                    [
                        "gap:scoped completion failed",
                        "gap:inventory capture failed"
                    ]
                );
            }
        }

        // N1: a native stop with no admissible disposition waits for the
        // sampled stop, gates the host once, then stops like the synchronous
        // cancelled unscoped startup. The selection-failed state cannot arise
        // from the loop on its own (an error-free retention always sampled a
        // stop), so the test plants the block the loop arm describes.
        #[test]
        fn retained_block_n1_resolves_like_sync() {
            fn drive_to_native_stop(log: &Log) -> (ClassicOutcome<ScriptedLane>, Driver, Instant) {
                let mut driver = Driver::new(log, false, &[Poll::Published]);
                let mut outcome =
                    before_collection(&mut driver, Some(ScriptedLane::new(log)), None);
                let now = Instant::now();
                for _ in 0..16 {
                    let run = outcome.retained.as_ref().unwrap();
                    if matches!(
                        run.pass,
                        RetainedPass::Terminal {
                            phase: RetainedTerminalPhase::NativeStop,
                        }
                    ) {
                        assert!(matches!(run.native, Some(RetainedNative::Live(_))));
                        return (outcome, driver, now);
                    }
                    outcome = slice(&mut driver, outcome, now, 1);
                }
                panic!("the retained run never reached its native stop");
            }

            // A stop requested while blocked resolves within one hook.
            let log = Log::default();
            let (outcome, mut driver, now) = drive_to_native_stop(&log);
            let (mut run, error) = retained(outcome);
            assert!(error.is_none());
            run.block = Some(RetainedBlock::Native);
            run.stop_cause = None;
            driver.stop.set(false);
            let mut outcome = ClassicOutcome {
                stopped: None,
                error,
                zero_pass: None,
                retained: Some(run),
            };
            driver.arm_dispose(&[]);
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(
                run.block,
                Some(RetainedBlock::Native),
                "no sampled stop waits"
            );
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert!(matches!(run.native, Some(RetainedNative::Live(_))));
            assert_eq!(driver.dispose_calls, 1);
            assert_eq!(driver.host_stops, 1);
            driver.stop.set(true);
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None, "one hook resolves the sampled stop");
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert_eq!(run.stop_cause, Some(ZeroPassCause::OperatorStop));
            assert_eq!(driver.host_stops, 1, "the gated host stops once");
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
            assert_eq!(outcome.zero_pass.as_ref().unwrap().discarded, 0);

            let twin_log = Log::default();
            let (twin, _) = sync_unscoped_zero_pass_stop(&twin_log);
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.zero_pass.as_ref().unwrap().cause,
                twin.zero_pass.as_ref().unwrap().cause
            );
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );

            // An already sampled stop with a planted block resolves at once.
            let log = Log::default();
            let (outcome, mut driver, now) = drive_to_native_stop(&log);
            let (mut run, error) = retained(outcome);
            run.block = Some(RetainedBlock::Native);
            let outcome = ClassicOutcome {
                stopped: None,
                error,
                zero_pass: None,
                retained: Some(run),
            };
            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert_eq!(driver.host_stops, 1);
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);

            // An ungated host is gated exactly once on resolution.
            let log = Log::default();
            let (outcome, mut driver, now) = drive_to_native_stop(&log);
            let (mut run, error) = retained(outcome);
            run.block = Some(RetainedBlock::Native);
            run.host_stopped = false;
            let outcome = ClassicOutcome {
                stopped: None,
                error,
                zero_pass: None,
                retained: Some(run),
            };
            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(run.host_stopped);
            assert_eq!(driver.host_stops, 2, "the host gate runs once here");
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
        }

        // N2: a refused native stop admission records its own first error,
        // then stops through the error disposition. A scoped clock deadline
        // retains the run without cancelling its collection control, so the
        // scoped disposition is selected but refused.
        #[test]
        fn retained_block_n2_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, true, &[Poll::Published]);
            driver.pending = true;
            let mut lane = ScriptedLane::new(&log);
            lane.scope_coverage = CaptureScopeCoverage::Cgroup;
            let started = NativeLane::start(lane, &mut driver, windows(), None)
                .map_err(|(_, reason)| reason)
                .unwrap();
            let stop = || false;
            let clock = LoopClock {
                deadline: Some(Instant::now() - Duration::from_secs(1)),
                stop: &stop,
                second_stop: &|| false,
                now: &Instant::now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: NO_COLLECTION_TICK,
            };
            let outcome =
                run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, _| {
                    panic!("a deadline retention cannot emit")
                });
            driver.assert_retained(&outcome);
            assert!(error_text(&outcome).is_none());
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.stop_cause, Some(ZeroPassCause::Deadline));
            assert!(run.control.as_ref().unwrap().check().is_ok());
            assert!(matches!(run.pass, RetainedPass::BeforeCollection));

            let now = Instant::now();
            let outcome = pump_until_block_or_final(&mut driver, outcome, now, &mut publish);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Native));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert!(matches!(run.native, Some(RetainedNative::Live(_))));
            assert!(run.control.as_ref().unwrap().check().is_ok());

            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert_eq!(
                error_text(&outcome),
                Some("native stop admission refused".into())
            );
            assert_eq!(driver.changes.len(), 1, "no callback replays");

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("native stop admission refused".into())
            );
            // The admission error lands after the failure-gap phase passed,
            // so only the earlier zero-pass diagnostic is streamed.
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
            assert_eq!(
                outcome.zero_pass.as_ref().unwrap().cause,
                ZeroPassCause::Deadline
            );
            assert!(outcome.stopped.is_some());
        }

        // N3: a complete phase with a live native owner returns to the native
        // stop instead of dropping the capture. The loop cannot reach this
        // state on its own (completion only follows a stopped native owner),
        // so the test plants the blocked state the loop arm describes.
        #[test]
        fn retained_block_n3_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published]);
            let mut outcome = before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
            let now = Instant::now();
            for _ in 0..16 {
                if matches!(
                    outcome.retained.as_ref().unwrap().pass,
                    RetainedPass::Terminal {
                        phase: RetainedTerminalPhase::NativeStop,
                    }
                ) {
                    break;
                }
                outcome = slice(&mut driver, outcome, now, 1);
            }
            let (mut run, error) = retained(outcome);
            assert!(error.is_none());
            assert!(matches!(run.native, Some(RetainedNative::Live(_))));
            run.pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::Complete,
            };
            run.block = Some(RetainedBlock::Native);
            let outcome = ClassicOutcome {
                stopped: None,
                error,
                zero_pass: None,
                retained: Some(run),
            };

            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert!(matches!(run.native, Some(RetainedNative::Live(_))));
            assert_eq!(driver.dispose_calls, 1);

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
            assert!(outcome.stopped.is_some());
            assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 0);
        }

        // The suspension gate only latches: no commit, emission or poll runs
        // inside the hook. (The joint commit/finish/wound-down counters do
        // not exist on this driver's API yet; they arrive with the real
        // joint driver.)
        #[test]
        fn prompt_gate_latches_without_terminal_io() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Fail]);
            driver.pending_on_tick = Some(1);
            driver.stop_on_emission = false;
            driver.interval = Duration::from_secs(60);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert_eq!(driver.suspended, 1, "retention latches the gate once");
            assert_eq!(driver.legacy_commits, 0);
            assert_eq!(driver.legacy_stops, 0);
            // Positive controls: the spies do observe ordinary loop I/O.
            assert_eq!(driver.changes.len(), 2);
            assert_eq!(driver.emissions, 1);

            let (commits, emissions, polls) = (
                driver.legacy_commits,
                driver.emissions,
                driver.changes.len(),
            );
            driver.on_publication_suspended();
            assert_eq!(driver.suspended, 2);
            assert_eq!(driver.legacy_commits, commits, "no commit inside the hook");
            assert_eq!(driver.emissions, emissions, "no emission inside the hook");
            assert_eq!(driver.changes.len(), polls, "no poll inside the hook");
        }

        // A failing disposal keeps the block and never overwrites the first
        // error; a later disposal still resolves the same owners.
        #[test]
        fn dispose_error_keeps_block_and_first_error() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Pending]);
            driver.pending_on_collect = true;
            driver.stop_after_poll = Some(1);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Collected));
            assert!(error_text(&outcome).is_none());

            driver.arm_dispose(&[DisposeStep::Fail]);
            let now = Instant::now();
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Collected));
            assert_eq!(
                error_text(&outcome),
                Some("scripted dispose failure".into())
            );
            assert_eq!(driver.dispose_calls, 1);

            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(run.discarded_collections, 1);
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("scripted dispose failure".into())
            );
            assert_eq!(gap_subjects(&log), ["gap:inventory capture failed"]);

            // A retained first error survives a later disposal failure.
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Fail]);
            driver.pending = true;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            driver.arm_dispose(&[DisposeStep::Fail]);
            let outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into()),
                "the first error is kept"
            );
            driver.arm_dispose(&[]);
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert!(outcome.retained.is_none());
        }
