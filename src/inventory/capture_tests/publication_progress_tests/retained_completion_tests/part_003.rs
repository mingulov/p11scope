
        // P10: a failed stop emission completes; the failed emission never
        // replays and a best-effort diagnostic keeps its own channel.
        #[test]
        fn retained_block_p10_resolves_like_sync() {
            // Native owner with a failed stop emission.
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Published]);
            let outcome = before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
            let now = Instant::now();
            let outcome =
                pump_until_block_or_final(&mut driver, outcome, now, &mut |driver, point| {
                    if matches!(point, Publish::Stop { .. }) {
                        driver.scene.note("diagnostic-output-attempt");
                        Err(anyhow!("partial stop output failed"))
                    } else {
                        publish(driver, point)
                    }
                });
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::EmitStopAttempted,
                }
            ));
            assert!(matches!(run.native, Some(RetainedNative::Stopped(_))));
            assert_eq!(
                error_text(&outcome),
                Some("partial stop output failed".into())
            );
            let stops = entries(&log)
                .iter()
                .filter(|line| *line == "diagnostic-output-attempt")
                .count();
            assert_eq!(stops, 1);

            driver.arm_dispose(&[DisposeStep::CommitPoll]);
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
            assert_eq!(
                error_text(&outcome),
                Some("partial stop output failed".into())
            );
            assert_eq!(
                entries(&log)
                    .iter()
                    .filter(|line| *line == "diagnostic-output-attempt")
                    .count(),
                1,
                "the failed stop emission never replays"
            );
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);

            let twin_log = Log::default();
            let mut twin = Driver::new(&twin_log, false, &[]);
            twin.stop.set(true);
            let lane = NativeLane::start(ScriptedLane::new(&twin_log), &mut twin, windows(), None)
                .map_err(|(_, reason)| reason)
                .unwrap();
            let stop = Rc::clone(&twin.stop);
            let clock = LoopClock {
                deadline: None,
                stop: &|| stop.get(),
                second_stop: &|| false,
                now: &Instant::now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: NO_COLLECTION_TICK,
            };
            let twin =
                run_classic_finalizing(&mut twin, Some(lane), &clock, None, &mut |_, point| {
                    if matches!(point, Publish::Stop { .. }) {
                        Err(anyhow!("partial stop output failed"))
                    } else {
                        Ok(())
                    }
                });
            assert!(twin.retained.is_none());
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );

            // Best effort: no native owner, zero-pass diagnostic, the stop
            // emission failure stays on the terminal channel.
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Published]);
            let outcome = before_collection(&mut driver, None, None);
            let outcome =
                pump_until_block_or_final(&mut driver, outcome, now, &mut |driver, point| {
                    if matches!(point, Publish::Stop { .. }) {
                        Err(anyhow!("partial diagnostic output failed"))
                    } else {
                        publish(driver, point)
                    }
                });
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::EmitStopAttempted,
                }
            ));
            assert!(run.native.is_none());
            assert!(error_text(&outcome).is_none());
            assert_eq!(
                run.terminal_callback_error.as_ref().unwrap().to_string(),
                "partial diagnostic output failed"
            );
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
            assert!(outcome.retained.is_none());
            assert!(error_text(&outcome).is_none());
            assert!(outcome.zero_pass.is_some());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
        }

        // C1: an unapplied collection on the retained path is still
        // discarded, then the zero-pass gap accounts it — while the
        // synchronous zero-pass stop keeps its collection scan-only
        // instead (P1-2). The twin below pins that divergence: the
        // retained path needs its own lifecycle design for a kept pass.
        #[test]
        fn retained_block_c1_discards_while_sync_keeps_scan_only() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Pending]);
            driver.pending_on_collect = true;
            driver.stop_after_poll = Some(1);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert!(error_text(&outcome).is_none());
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Collected));
            let RetainedPass::Collected {
                collected,
                scan_now_ns,
            } = &run.pass
            else {
                panic!("retain the exact unapplied collection");
            };
            assert!(*scan_now_ns > 0);
            let CollectedPass::Legacy(Ok(catalog)) = collected else {
                panic!("the original catalog must remain owned");
            };
            assert_eq!(catalog.processes.as_ptr() as usize, driver.collected_ptr);
            assert_eq!((driver.scene.scans, driver.applies), (1, 0));
            assert_eq!(driver.changes.len(), 1);

            driver.arm_dispose(&[]);
            let now = Instant::now();
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::ZeroPassGap,
                }
            ));
            assert_eq!(run.discarded_collections, 1);
            assert_eq!(driver.dispose_calls, 1);
            assert_eq!(driver.applies, 0, "the collection is never applied");
            assert_eq!(driver.changes.len(), 1, "no callback replays");

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            let zero = outcome.zero_pass.unwrap();
            assert_eq!(zero.cause, ZeroPassCause::OperatorStop);
            assert_eq!(zero.discarded, 1);
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);

            // The synchronous twin keeps its collection scan-only
            // instead of discarding: it publishes one pass and names
            // stopped-before-attach, never the zero-pass gap.
            let twin_log = Log::default();
            let mut twin = Driver::new(&twin_log, false, &[]);
            twin.stop_in_collector = true;
            let twin = drive(&mut twin, ScriptedLane::new(&twin_log), windows());
            assert!(
                twin.retained.is_none(),
                "the mid-pass stop still finalizes synchronously"
            );
            assert!(
                twin.zero_pass.is_none(),
                "the sync twin keeps its pass instead"
            );
            assert_eq!(
                twin.stopped.as_ref().unwrap().summary.passes,
                1,
                "the sync twin publishes its kept pass"
            );
            assert_eq!(
                gap_subjects(&twin_log),
                [format!("gap:{STOPPED_BEFORE_ATTACH_SUBJECT}")],
                "the sync twin names stopped-before-attach, not zero-pass"
            );
            assert_eq!(error_text(&outcome), error_text(&twin));
        }

        const STOP_DISCARD_GAP_SUBJECT: &str = "live inventory transaction";
        const STOP_DISCARD_GAP_REASON: &str = "a process mapping a provider was dropped before it was admitted, while the capture was stopping; its calls were not observed";

        fn has_stop_discard_gap(scene: &Scene) -> bool {
            scene.coordinator.registry().gaps().iter().any(|gap| {
                gap.subject == STOP_DISCARD_GAP_SUBJECT && gap.reason == STOP_DISCARD_GAP_REASON
            })
        }

        fn has_old_newcomer_wording(scene: &Scene) -> bool {
            scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .any(|gap| gap.reason.contains("a new process"))
        }

        const POST_PASS_GAP_SUBJECT: &str = "discovery coverage ended before stop";

        const STOP_DIFF_GAP_SUBJECT: &str = "processes missed by the latest scan";

        const STOP_ENUMERATION_LOST_SUBJECT: &str = "stop-time enumeration incomplete";

        const DROPPED_COVERAGE_SUBJECT: &str = "dropped collection coverage";

        fn post_pass_gap_reason(pids: &[u32]) -> String {
            format!(
                "calls of {} process(es) may be missing: they started after the last completed pass and were not scanned; their provider mappings are unknown (pids {})",
                pids.len(),
                pids.iter()
                    .map(|pid| pid.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }

        fn has_post_pass_gap(scene: &Scene, pids: &[u32]) -> bool {
            let reason = post_pass_gap_reason(pids);
            scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .any(|gap| gap.subject == POST_PASS_GAP_SUBJECT && gap.reason == reason)
        }

        fn has_any_post_pass_gap(scene: &Scene) -> bool {
            scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .any(|gap| gap.subject == POST_PASS_GAP_SUBJECT)
        }

        // A stop that lands between collection and apply drops a catalog
        // that already holds a provider newcomer (pid 8 joins scan 2 with
        // decoded provider tables, then scan 2 discards). The dropped
        // newcomer must leave a named gap: its calls were not observed.
        // The joiner never admits and the completed pass still publishes.
        #[test]
        fn stop_discard_with_provider_newcomer_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.joiner = Some((8, 800, 2));
            driver.scene.joiner_tables = true;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(
                outcome.zero_pass.is_none(),
                "one pass completed before the stop"
            );
            assert!(outcome.stopped.is_some(), "the terminal path completes");
            assert_eq!(driver.host_stops, 1, "the F9 gate remains once-only");
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(8).is_none(),
                "the discarded pass never admits its joiner"
            );
            assert!(
                has_stop_discard_gap(&driver.scene),
                "a provider newcomer dropped at stop must mark unobserved calls: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Twin: the same discarded pass with a provider-free joiner (no
        // decoded tables) leaves no mark — nothing provider-related was
        // dropped.
        #[test]
        fn stop_discard_with_provider_free_newcomer_marks_no_gap() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.joiner = Some((8, 800, 2));
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(
                outcome.zero_pass.is_none(),
                "one pass completed before the stop"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(8).is_none(),
                "the discarded pass never admits its joiner"
            );
            assert!(
                !has_stop_discard_gap(&driver.scene),
                "a checked-clean newcomer dropped at stop must not mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Twin: a discarded pass with no newcomer at all leaves no mark.
        #[test]
        fn stop_discard_without_newcomer_marks_no_gap() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(
                outcome.zero_pass.is_none(),
                "one pass completed before the stop"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                !has_stop_discard_gap(&driver.scene),
                "a newcomer-free discard must not mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // The maps-match arm: a joiner attributed to the pinned provider
        // by exact maps identity (no decode of its own) is still a
        // provider newcomer when its pass discards.
        #[test]
        fn stop_discard_with_maps_matched_newcomer_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.joiner = Some((8, 800, 2));
            driver.scene.joiner_maps_matched = true;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(8).is_none(),
                "the discarded pass never admits its joiner"
            );
            assert!(
                has_stop_discard_gap(&driver.scene),
                "a maps-matched provider newcomer dropped at stop must mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Retained C1: a stop during a pending publication retains the
        // unapplied collection, and disposal drops it. A provider
        // newcomer in that dropped catalog marks like the sync seam.
        #[test]
        fn retained_c1_discard_with_provider_newcomer_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Pending]);
            driver.scene.joiner = Some((8, 800, 1));
            driver.scene.joiner_tables = true;
            driver.pending_on_collect = true;
            driver.stop_after_poll = Some(1);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Collected));

            driver.arm_dispose(&[]);
            let now = Instant::now();
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::ZeroPassGap,
                }
            ));
            assert_eq!(run.discarded_collections, 1);

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            assert_eq!(outcome.zero_pass.as_ref().unwrap().discarded, 1);
            assert!(
                has_stop_discard_gap(&driver.scene),
                "a provider newcomer dropped at retained disposal must mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Retained P2: a failed publication with an unapplied collection
        // drops the collection at disposal. Same mark, same newcomer.
        #[test]
        fn retained_p2_discard_with_provider_newcomer_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Fail]);
            driver.scene.joiner = Some((8, 800, 1));
            driver.scene.joiner_tables = true;
            driver.pending_on_collect = true;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(run.pass, RetainedPass::Collected { .. }));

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
                    phase: RetainedTerminalPhase::FailureGap,
                }
            ));
            assert_eq!(run.discarded_collections, 1);

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert!(
                has_stop_discard_gap(&driver.scene),
                "a provider newcomer dropped at failed disposal must mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // The interfaces arm: a joiner decoded only through a provider
        // interface (no tables) is still a provider newcomer when its
        // pass discards, and the mark no longer claims it is new.
        #[test]
        fn stop_discard_with_interfaces_only_newcomer_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.joiner = Some((8, 800, 2));
            driver.scene.joiner_interfaces = true;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(8).is_none(),
                "the discarded pass never admits its joiner"
            );
            assert!(
                has_stop_discard_gap(&driver.scene),
                "an interfaces-only provider newcomer dropped at stop must mark: {:?}",
                driver.scene.gap_subjects(),
            );
            assert!(
                !has_old_newcomer_wording(&driver.scene),
                "the mark must not claim the process is new: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // An old process that an applied pass left unadmitted
        // (`NotSelected` past the cap) but a discarded pass scans with
        // provider tables: the drop still marks, without "new".
        #[test]
        fn stop_discard_with_unadmitted_old_member_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.source.spawn(9, 900);
            driver.scene.straggler = Some((9, 900));
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(9).is_none(),
                "the applied pass never admitted the capped-out member"
            );
            assert!(
                has_stop_discard_gap(&driver.scene),
                "an old-but-unadmitted provider member dropped at stop must mark: {:?}",
                driver.scene.gap_subjects(),
            );
            assert!(
                !has_old_newcomer_wording(&driver.scene),
                "the mark must not claim the old member is new: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // An old process that every pass leaves unscanned (`NotSelected`
        // past the cap, never admitted) and that the discarded pass also
        // never scans: the drop names its pid, so an in-window process
        // enumerated only in a discarded collection is never silent.
        #[test]
        fn stop_discard_with_unscanned_old_member_names_its_pid() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.source.spawn(9, 900);
            driver.scene.straggler = Some((9, 900));
            driver.scene.straggler_status =
                Some(crate::inspect_system::MemberStatus::NotSelected { loss: None });
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(9).is_none(),
                "no pass ever admitted the capped-out member"
            );
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == DROPPED_COVERAGE_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("an unscanned member dropped at stop must mark its pid");
            assert!(
                reason.contains("pids 9"),
                "the gap must name the unscanned pid, got: {reason}"
            );
        }

        // Twin: a selected-but-unreadable member in the discarded pass
        // is unscanned too — its member gaps drop with the catalog, so
        // the drop names its pid the same way.
        #[test]
        fn stop_discard_with_unreadable_old_member_names_its_pid() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.source.spawn(9, 900);
            driver.scene.straggler = Some((9, 900));
            driver.scene.straggler_status = Some(crate::inspect_system::MemberStatus::Unreadable {
                reason: "pin failed".into(),
            });
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(9).is_none(),
                "no pass ever admitted the unreadable member"
            );
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == DROPPED_COVERAGE_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("an unreadable member dropped at stop must mark its pid");
            assert!(
                reason.contains("pids 9"),
                "the gap must name the unreadable pid, got: {reason}"
            );
        }

        // Twin: a discarded pass whose members all scanned or already
        // admitted leaves no dropped-coverage mark — the disclosure
        // fires only for unscanned never-admitted members.
        #[test]
        fn stop_discard_with_scanned_members_marks_no_dropped_coverage() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .all(|gap| gap.subject != DROPPED_COVERAGE_SUBJECT),
                "a clean discard must not mark dropped coverage: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Twin: an applied pass records its scanned members' task
        // identities for next-pass freshness; a discarded scan records
        // nothing (its outcomes never applied).
        #[test]
        fn applied_pass_records_scanned_tasks_for_freshness() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            let freshness: Vec<(u32, Option<u64>)> = driver
                .scene
                .coordinator
                .scan_freshness_for_test()
                .iter()
                .copied()
                .collect();
            assert_eq!(
                freshness,
                vec![(PID, Some(START))],
                "the applied pass scanned pid 7; the discarded scan adds nothing"
            );
        }

        // EXEC hooks for never-admitted pids that drain after the last
        // completed pass: two newcomers (one hooks twice) leave one
        // coverage gap naming two unknown processes.
        #[test]
        fn post_pass_exec_newcomers_mark_unknown_coverage() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_execs.push_back(vec![9, 10, 9]);
            let outcome = drive(&mut driver, lane, windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(outcome.stopped.is_some(), "the terminal path completes");
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(9).is_none()
                    && driver.scene.coordinator.adapter().live_id(10).is_none(),
                "post-pass newcomers are never admitted"
            );
            assert!(
                has_post_pass_gap(&driver.scene, &[9, 10]),
                "two post-pass EXEC newcomers must mark unknown coverage: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // The post-pass coverage mark names the unscanned processes,
        // not just their count: two newcomers (one hooks twice) leave
        // one gap listing both pids.
        #[test]
        fn post_pass_exec_newcomers_name_their_pids() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_execs.push_back(vec![9, 10, 9]);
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
                .expect("two post-pass EXEC newcomers must mark unknown coverage");
            assert!(
                reason.contains("pids 9, 10"),
                "the gap must name the unscanned pids, got: {reason}"
            );
        }

        // The pid list is bounded: twelve newcomers name ten and count
        // the rest, so a fork storm cannot flood the report.
        #[test]
        fn post_pass_exec_newcomers_bound_a_long_pid_list() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_execs.push_back((20..32).collect::<Vec<u32>>());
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
                .expect("twelve post-pass EXEC newcomers must mark unknown coverage");
            assert!(
                reason.starts_with("calls of 12 process(es) may be missing"),
                "the count stays exact, got: {reason}"
            );
            assert!(
                reason.contains("pids 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, and 2 more"),
                "the list names ten and counts the rest, got: {reason}"
            );
        }

        // Twin: the same pid hooking as two tasks (pid reuse: the first
        // exits, the number is reused) counts twice — the producer task
        // ticket, not the pid number, is the counted identity.
        #[test]
        fn post_pass_exec_reused_pid_counts_each_task() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_ticketed_execs
                .push_back(vec![(9, 101), (9, 102)]);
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
                .expect("two post-pass tasks must mark unknown coverage");
            assert!(
                reason.starts_with("calls of 2 process(es) may be missing"),
                "each reused task counts, got: {reason}"
            );
            assert!(
                reason.contains("pids 9"),
                "the gap names the reused pid, got: {reason}"
            );
        }

        // A process live at stop that no completed pass ever enumerated
        // is a stop-diff newcomer: the terminal disclosure names it, so
        // a starter that never execs cannot stay invisible.
        #[test]
        fn stop_diff_names_a_never_enumerated_live_process() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            driver.stopped_pids = vec![PID, 99];
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == STOP_DIFF_GAP_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("a never-enumerated live process must mark unknown coverage");
            assert!(
                reason.contains("(pids 99)"),
                "the gap names exactly the newcomer, got: {reason}"
            );
        }

        // A task the first pass enumerated but the latest missed still
        // reports: enumeration memory keeps the latest pass only, so
        // the gap names the latest completed pass, never every pass.
        #[test]
        fn stop_diff_names_a_task_only_the_latest_pass_missed() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(3);
            driver.scene.leaver = Some((99, START + 1, 2));
            driver.stopped_pids = vec![PID, 99];
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (3, 2));
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == STOP_DIFF_GAP_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("a task the latest pass missed must mark unknown coverage");
            assert!(
                reason.contains("not enumerated by the latest completed pass"),
                "the gap names the latest pass, got: {reason}"
            );
            assert!(
                reason.contains("(pids 99)"),
                "the gap names exactly the leaver, got: {reason}"
            );
        }
