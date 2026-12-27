
#[test]
fn settle_joint_finish_single_poll_completes() {
    // Healthy twin: a finish that publishes on its first poll
    // settles in one step, like the post-retirement hook.
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Published(
        BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    driver.settle_joint_finish();
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Published,
        "one poll publishes"
    );
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane")
            .finish_poll_calls_for_test(),
        1,
        "the poll ran once through the lane"
    );
}

#[test]
fn settle_joint_finish_escalates_on_second_signal() {
    // Healthy twin: a second operator signal holds the begun
    // finish for exit instead of stepping it: the run is leaving.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    driver.stop_mut().set_second_signal(Some(&|| true));
    driver.settle_joint_finish();
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "the second signal holds the finish for exit"
    );
    assert!(driver.seat().is_empty(), "the held lane leaves the driver");
}

#[test]
fn settle_joint_finish_ignores_unbegun_and_legacyless() {
    // Healthy twin: unbegun finishes and drivers without a Joint
    // lane are untouched; the post-retirement hook owns those.
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
        driver.seat_mut().set_finish(JointFinishDriver::NotBegun);
        driver.settle_joint_finish();
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::NotBegun,
            "an unbegun finish stays unbegun"
        );
        assert_eq!(
            driver.spies().joint_step_calls, 0,
            "nothing steps an unbegun finish"
        );
    }
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.seat_mut().unseat();
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        driver.settle_joint_finish();
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Polling,
            "no lane means no finish to settle"
        );
        assert_eq!(driver.spies().joint_step_calls, 0, "nothing steps without a lane");
    }
}

#[test]
fn scan_stop_settles_begun_joint_finish() {
    // The scan-fallback (lane == None) post-loop path must drive a
    // begun Joint finish exactly like the native-lane path: the
    // stop begins it (Polling), the settle drains every poll, and
    // the terminal consume reaps a Published lane instead of
    // stranding a Polling one.
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_queue_for_test(vec![
        Ok(JointCommitProgress::Pending),
        Ok(JointCommitProgress::Published(BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        })),
    ]);
    driver.seat_mut().install(lane);
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    assert!(outcome.retained.is_none(), "the stopped scan run finalizes");
    assert!(outcome.error.is_none(), "the stop carries no error");
    assert!(outcome.zero_pass.is_some(), "a zero-pass stop is reported");
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Published,
        "the scan path settles the begun finish"
    );
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane")
            .finish_poll_calls_for_test(),
        2,
        "both polls ran through the lane"
    );
}

#[test]
fn scan_stop_settle_escalation_publishes_held_gap() {
    // Scan-path twin: a second operator signal during the settle
    // holds the begun finish for exit, and the held gap publishes
    // with the stop instead of stranding a Polling finish.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.seat_mut().install(lane);
    driver.stop_mut().set_second_signal(Some(&|| true));
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    assert!(outcome.retained.is_none(), "the stopped scan run finalizes");
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "the second signal holds the scan-path finish"
    );
    assert!(driver.seat().is_empty(), "the held lane leaves the driver");
    let held = committed_gaps_by_subject(&mut driver, "joint finish held for exit");
    assert_eq!(held.len(), 1, "the held gap publishes with the stop");
    assert_eq!(
        held[0].1, "second stop during joint finish",
        "the gap names the escalation"
    );
}

#[test]
fn settle_joint_finish_bound_abandons_never_latching_finish() {
    // A begun finish whose polls never latch (sticky Pending, no
    // disposition) still ends within an explicit wall bound: at
    // the bound it abandons with its own settle-bound gap (total
    // time, never "without progress": the settle measures no
    // progress) and its own held cause (never "second stop": no
    // second signal happened). The short test bound stands in
    // for the production settle backstop.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    let started = Instant::now();
    driver.settle_joint_finish_with_bound(Duration::from_millis(120));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the settle ends within the bound"
    );
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "the bound abandons a never-latching finish"
    );
    assert!(driver.seat().is_empty(), "the held lane leaves the driver");
    assert_eq!(
        driver.joint_first_error().get(),
        Some("joint finish settle bound reached"),
        "the bound keeps its own cause, not a second stop"
    );
    driver.commit(false).expect("the stop commit runs");
    let stalled = committed_gaps_by_subject(&mut driver, "joint finish settle bound reached");
    assert_eq!(stalled.len(), 1, "the bound discloses the wedge");
    assert!(
        stalled[0].1.contains("did not complete within")
            && stalled[0]
                .1
                .contains("settle polls; abandoning the finish for exit"),
        "the gap words total time, never progress it never measured: {:?}",
        stalled[0].1
    );
    let held = committed_gaps_by_subject(&mut driver, "joint finish held for exit");
    assert_eq!(held.len(), 1, "the escalation discloses the hold");
    assert_eq!(
        held[0].1, "joint finish settle bound reached",
        "the held gap names the bound cause, not a second stop"
    );
    let machine_trips = committed_gaps_by_subject(&mut driver, "joint finish made no progress");
    assert!(
        machine_trips.is_empty(),
        "the settle never borrows the machine trip's gap: {:?}",
        machine_trips
    );
}

#[test]
fn settle_joint_finish_latch_mid_settle_abandons() {
    // A finish that latches mid-settle (Pending, then a refused
    // poll) ends Abandoned with the lane held and the first error
    // kept: the next step observes the latch and abandons.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_queue_for_test(vec![
        Ok(JointCommitProgress::Pending),
        Err(crate::inventory_semantics::SemanticRefusal::Unavailable),
    ]);
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    driver.settle_joint_finish();
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "the mid-settle latch abandons the finish"
    );
    assert!(driver.seat().is_empty(), "the held lane leaves the driver");
    assert_eq!(
        driver.joint_first_error().get(),
        Some("joint finish disposition required"),
        "the first error is kept"
    );
    assert_eq!(
        driver.spies().joint_step_calls, 3,
        "Pending, refusal, then the latch-observing step"
    );
}

#[test]
fn normal_first_stop_finish_refusal_returns_nonzero_without_retained_publication() {
    for (refused, prior_winding_error) in [(false, false), (false, true), (true, false)] {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        if prior_winding_error {
            driver.joint_first_error_mut().pose("earlier promotion winding refusal");
        }
        if refused {
            let mut lane = joint_lane(WindDownIo::completing(), false);
            lane.set_scripted_finish_begin_for_test(Some(Ok(())));
            lane.set_scripted_finish_poll_queue_for_test(vec![Err(
                crate::inventory_semantics::SemanticRefusal::Unavailable,
            )]);
            driver.seat_mut().install(lane);
            driver.coordinator_mut().note_scope_gap(
                "global native retirement".into(),
                "original static ownership remains uncertain; replacement admission is blocked"
                    .into(),
            );
        }
        driver.stop_mut().set_second_signal(Some(&|| false));
        assert!(!driver.stop().suspended());
        assert_eq!(driver.seat().finish(), JointFinishDriver::NotBegun);
        let stop_now = || true;
        let clock = super::tests::consume_clock(&stop_now);
        let outcome: ClassicOutcome<FacadeLane> =
            run_classic_finalizing(&mut driver, None, &clock, None, &mut |_, _| Ok(()));
        assert!(
            outcome.retained.is_none(),
            "the actual normal stop finalized"
        );
        assert!(!driver.stop().suspended(), "no posed retained publication");
        let (stopped, error, zero_pass) =
            driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        assert!(stopped.is_none(), "no native completion was manufactured");
        assert!(
            zero_pass.is_some(),
            "the informational pass-zero fact stays"
        );
        if refused {
            assert_eq!(driver.seat().finish(), JointFinishDriver::Abandoned);
            assert!(
                driver.seat().is_empty(),
                "uncertain custody is held for exit"
            );
            assert_eq!(driver.spies().joint_begin_calls, 1);
            assert_eq!(driver.spies().joint_step_calls, 2, "no second signal or backstop");
        }
        let terminal = combine_semantic_terminal_errors(error, Ok(()));
        assert_eq!(
            terminal.is_err(),
            refused,
            "a refused normal first stop must return its terminal error"
        );
        if let Err(error) = terminal {
            assert_eq!(crate::run::failure_exit_code(&error), 1);
        }
        if prior_winding_error {
            assert_eq!(
                driver.joint_first_error().get(),
                Some("earlier promotion winding refusal"),
                "a normal stop without terminal abandonment leaves the prior refusal alone"
            );
        }
    }
}

#[test]
fn terminal_finish_refusal_completes_first_stop_without_second_signal_or_backstop() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    struct TerminalWriter {
        bytes: Vec<u8>,
        fail: bool,
        report: PathBuf,
        drops: Rc<Cell<usize>>,
        order: Rc<RefCell<Vec<&'static str>>>,
    }
    impl std::io::Write for TerminalWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            assert_eq!(self.drops.get(), 0, "custody survives output attempts");
            assert!(
                self.report.exists(),
                "the independent report committed first"
            );
            self.order.borrow_mut().push("stdout attempted");
            if self.fail {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // The separate actual-worker regression owns Refused, the original
    // ticket and replacement refusal. This composed consumer proof maps
    // that failure through the existing substituted Finish seam; it does
    // not construct a Session/Q/native domain or a native completion.
    for (refused, normal) in [(true, false), (false, false), (true, true), (false, true)] {
        for json in [true, false] {
            for stdout_fails in [false, true] {
                let case = format!(
                    "refused={refused}, normal={normal}, json={json}, stdout_fails={stdout_fails}"
                );
                let mut coordinator = coordinator();
                let mut stream_state = StreamState::new();
                // Production installs this opening view before any
                // refusal/publication staging. A pending final must reuse
                // it instead of taking a fresh read through the guard.
                stream_state.last_stream_view = Some(Arc::new(Presentation::capture(
                    &coordinator,
                    "system",
                    1,
                    1,
                    0,
                )));
                let headless = headless_display();
                let mut driver = driver_with_display(&mut coordinator, headless.display);
                let drops = Rc::new(Cell::new(0));
                let custody = if refused {
                    let mut io = WindDownIo::completing();
                    io.drop_spy = Some(Rc::clone(&drops));
                    let counts = (
                        Rc::clone(&io.submits),
                        Rc::clone(&io.polls),
                        Rc::clone(&io.completes),
                    );
                    let mut lane = joint_lane(io, false);
                    if normal {
                        lane.set_scripted_finish_begin_for_test(Some(Ok(())));
                    }
                    lane.set_scripted_finish_poll_queue_for_test(vec![Err(
                        crate::inventory_semantics::SemanticRefusal::Unavailable,
                    )]);
                    driver.seat_mut().install(lane);
                    if !normal {
                        driver.seat_mut().set_finish(JointFinishDriver::Polling);
                    }
                    driver.coordinator_mut().note_scope_gap(
                            "global native retirement".into(),
                            "original static ownership remains uncertain; replacement admission is blocked".into(),
                        );
                    Some(counts)
                } else {
                    None
                };
                driver.stop_mut().set_second_signal(Some(&|| false));
                let stop_now = || normal;
                let clock = super::tests::consume_clock(&stop_now);
                let mut publish = |driver: &mut ClassicDriver<'_>, point: Publish<'_>| {
                    match point {
                        Publish::Pass { now_ns, .. } | Publish::Stop { now_ns, .. } => {
                            let _ =
                                stream_view_guarded(driver, &mut stream_state, "system", 1, now_ns);
                        }
                        Publish::Retiring { .. } => {}
                    }
                    Ok(())
                };
                let mut outcome = if normal {
                    assert!(!driver.stop().suspended());
                    assert_eq!(driver.seat().finish(), JointFinishDriver::NotBegun);
                    run_classic_finalizing(&mut driver, None, &clock, None, &mut publish)
                } else {
                    super::tests::retain_with_cause(
                        &mut driver,
                        crate::inventory_capture::ZeroPassCause::OperatorStop,
                        None,
                    )
                };
                if normal {
                    assert!(outcome.retained.is_none(), "real normal first stop: {case}");
                    assert!(!driver.stop().suspended(), "no posed retained publication: {case}");
                }
                if refused && !normal {
                    let run = outcome
                        .retained
                        .as_mut()
                        .expect("the stop retains its owner");
                    assert_eq!(
                        run.stop_cause,
                        Some(crate::inventory_capture::ZeroPassCause::OperatorStop)
                    );
                    // The existing I2 disposal row: same run and owners,
                    // never a fabricated completion receipt.
                    run.block = Some(RetainedBlock::Publication);
                }
                let (stopped, error, zero_pass) =
                    driver.consume_outcome(outcome, &clock, &mut publish);
                assert!(stopped.is_none(), "no native completion: {case}");
                let zero = zero_pass.expect("the scan-only fixture completed zero passes");
                assert_eq!(
                    zero.cause,
                    crate::inventory_capture::ZeroPassCause::OperatorStop
                );
                assert_eq!(zero.discarded, 0);
                assert!(
                    zero.stderr_line()
                        .contains("stopped with 0 completed passes")
                );
                if refused {
                    assert_eq!(driver.seat().finish(), JointFinishDriver::Abandoned);
                    assert!(driver.seat().is_empty(), "the lane is held for exit");
                    assert_eq!(driver.spies().joint_step_calls, 2, "no signal or backstop: {case}");
                    assert!(
                        error.as_ref().is_some_and(|error| error
                            .to_string()
                            .contains("joint finish disposition required")),
                        "the consumer returned its original failure: {case}"
                    );
                } else {
                    assert!(error.is_none(), "healthy zero-pass twin: {case}");
                }

                // Read the real guarded publication. In particular, do
                // not use the gaps() helper: it publishes staged registry
                // work and would hide a missing terminal publication.
                let presentation = final_view_guarded(&driver, &stream_state, "system", 1, 2);
                let directory = tempfile::tempdir().unwrap();
                std::fs::set_permissions(
                    directory.path(),
                    std::os::unix::fs::PermissionsExt::from_mode(0o700),
                )
                .unwrap();
                let report = directory.path().join("terminal.json");
                let sink = AtomicFile::create(&report).unwrap();
                let order = Rc::new(RefCell::new(Vec::new()));
                let mut stdout = TerminalWriter {
                    bytes: Vec::new(),
                    fail: stdout_fails,
                    report: report.clone(),
                    drops: Rc::clone(&drops),
                    order: Rc::clone(&order),
                };
                let output = crate::inventory_capture::finish_native(
                    stopped,
                    |native| {
                        assert!(native.is_none(), "no detach/drain evidence: {case}");
                        order.borrow_mut().push("output begins");
                        let output = finish_output(
                            Some(sink),
                            &mut EventLogState::new(None),
                            &mut stream_state,
                            &presentation,
                            json,
                            false,
                            &mut WriterStdout(&mut stdout),
                            native,
                            None,
                        );
                        order.borrow_mut().push("output returned");
                        output
                    },
                    &|| {
                        assert_eq!(order.borrow().last(), Some(&"output returned"));
                        assert!(report.exists());
                        assert_eq!(drops.get(), 0, "no release before output: {case}");
                        order.borrow_mut().push("outputs attempted");
                        false
                    },
                    &mut |_| panic!("no invented detach progress: {case}"),
                    |_| panic!("no stopped native owner to release: {case}"),
                );
                assert_eq!(output.report_committed, Some(true), "{case}");
                assert_eq!(output.exit_code(), i32::from(stdout_fails), "{case}");
                assert_eq!(order.borrow().last(), Some(&"outputs attempted"));
                assert!(order.borrow().contains(&"stdout attempted"), "{case}");
                if stdout_fails {
                    assert!(
                        output.failures().iter().any(|failure| {
                            failure.contains("stdout failed") && failure.contains("accepted 0 of")
                        }),
                        "the independent sink failure is disclosed: {case}"
                    );
                }
                let bytes = std::fs::read(&report).unwrap();
                let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(document["observation"]["passes"], 0);
                for field in ["lane", "settlement", "retirement", "attach", "lifecycle"] {
                    assert!(
                        document["observation"].get(field).is_none(),
                        "no native completion receipt: {field}, {case}"
                    );
                }
                assert_ne!(
                    document["observation"]["semantic_capture"]["final_drain"],
                    true
                );
                assert_ne!(
                    document["observation"]["semantic_capture"]["stop_quiescence"],
                    "quiesced"
                );
                let gaps = document["gaps"].as_array().unwrap();
                assert!(
                    gaps.iter().any(|gap| {
                        gap["subject"] == crate::inventory_capture::ZERO_PASS_GAP_SUBJECT
                    }),
                    "the actual report retains the pass-0 fact: {case}"
                );
                for subject in [
                    "global native retirement",
                    "joint finish abandoned for exit",
                ] {
                    assert_eq!(
                        gaps.iter().any(|gap| gap["subject"] == subject),
                        refused,
                        "uncertainty is reported exactly when present: {subject}, {case}"
                    );
                }
                if refused {
                    assert!(gaps.iter().any(|gap| {
                            gap["subject"] == "global native retirement"
                                && gap["reason"].as_str().unwrap().contains(
                                    "original static ownership remains uncertain; replacement admission is blocked"
                                )
                        }));
                }
                assert!(
                    gaps.iter().all(|gap| {
                        gap["subject"] != "joint finish settle bound reached"
                            && !gap["reason"]
                                .as_str()
                                .unwrap()
                                .contains("second stop during joint finish")
                    }),
                    "no second signal/backstop: {case}"
                );
                if !stdout_fails {
                    if json {
                        assert_eq!(stdout.bytes, bytes, "both sinks agree: {case}");
                    } else {
                        // Concise text carries the PARTIAL coverage, the
                        // gap summary (F1: plain subjects with counts),
                        // and the `-v` hint; per-gap `gap [` lines stay
                        // verbose-only (the JSON above pins every gap).
                        // The zero-pass subject is always present here;
                        // the other two subjects vary by case (refused
                        // vs clean stop), so only the always-present one
                        // is pinned in concise.
                        let text = String::from_utf8(stdout.bytes).unwrap();
                        assert!(
                            text.contains("coverage: partial"),
                            "concise zero-pass coverage: {case}: {text}"
                        );
                        assert!(
                            text.contains(crate::cli::VERBOSE_HINT),
                            "concise zero-pass hint: {case}: {text}"
                        );
                        assert!(
                            text.contains("gaps: "),
                            "concise gap summary present: {case}: {text}"
                        );
                        assert!(
                            text.contains(crate::inventory_capture::ZERO_PASS_GAP_SUBJECT),
                            "concise gap summary names the zero-pass gap: {case}: {text}"
                        );
                        assert!(
                            !text.contains("gap ["),
                            "per-gap lines stay verbose-only: {case}: {text}"
                        );
                    }
                }
                // The command combines its primary error AFTER output;
                // a truthful pass-0 disclosure cannot make it successful.
                let terminal = combine_semantic_terminal_errors(error, Ok(()));
                let status = match &terminal {
                    Err(error) => crate::run::failure_exit_code(error),
                    Ok(()) => output.exit_code(),
                };
                assert_eq!(terminal.is_err(), refused, "{case}");
                assert_eq!(status, i32::from(refused || stdout_fails), "{case}");
                if let Some((submits, polls, completes)) = custody {
                    assert_eq!(submits.get(), 0, "no terminal cleanup invented");
                    assert_eq!(polls.get(), 0, "no detach join attempted");
                    assert_eq!(completes.get(), 0, "no native completion minted");
                }
                assert_eq!(
                    drops.get(),
                    0,
                    "uncertain custody survives final output: {case}"
                );
            }
        }
    }
}

/// Nonzero live-derived stop counts for the disclosure twins: the
/// live-run shape (a burst collected, refresh scans refused),
/// scripted because substituted lanes carry no live Session.
/// Shed stays real and is noted per test.
fn scripted_nonzero_stop_counts() -> crate::inventory_semantics::ScriptedStopCounts {
    use crate::attach::image_query::ImageQueryRefusal;
    let mut refusal_counts = [0u64; 12];
    for _ in 0..10 {
        crate::inventory_semantics::count_scan_refusals(
            &mut refusal_counts,
            &[ImageQueryRefusal::Unknown],
        );
    }
    for _ in 0..2 {
        crate::inventory_semantics::count_scan_refusals(
            &mut refusal_counts,
            &[ImageQueryRefusal::Custody],
        );
    }
    crate::inventory_semantics::ScriptedStopCounts {
        refusal_counts,
        collected_calls: 68,
        joined_calls: 5,
        scan_refusals: 12,
        overflow_refusals: 0,
    }
}

/// The stop line the disclosure twins expect: scripted
/// collected/joined/refused, real shed, no bound callers in the
/// scene.
fn expected_stop_line() -> String {
    crate::inventory_semantics::semantic_stop_line(68, 0, 7, 0, 0, 12, 0, 0, 0, 0)
}

#[test]
fn semantic_stop_counts_carry_ring_loss_as_lost() {
    // Ring loss rides the stop line as its own `lost` term in
    // records, never folded into the shed call count: the
    // conservation identity stays collected == joined + shed.
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
    lane.note_shed_calls(7);
    lane.note_events_ring_loss(11);
    let mut coordinator = coordinator();
    let counts = SemanticStopCounts::read(&mut lane, &mut coordinator);
    assert_eq!(counts.shed, 7, "shed counts drained calls only");
    assert_eq!(counts.lost, 11, "ring loss reads as lost records");
    assert_eq!(
        crate::inventory_semantics::semantic_stop_line(68, 0, 7, 11, 0, 12, 3, 2, 1, 0),
        "p11scope: semantic calls: collected 68, joined 0, shed 7, lost 11, bindings 0, refused 12, \
             hook misses 3, eras 2, instances 1, no key operation 0"
    );
}

/// The deferred unarmed-retry rows' repeats, after a publish.
fn unarmed_retry_rows(coordinator: &mut InventoryCoordinator<OsProcessSource>) -> Vec<u64> {
    coordinator.registry_mut().publish();
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats())
        .filter(|(gap, _)| {
            gap.subject == crate::inventory_present::JOINT_BIRTH_DEFERRED_SUBJECT
                && gap.reason == crate::inventory_present::JOINT_BIRTH_RETRY_FULL_REASON
        })
        .map(|(_, repeats)| *repeats)
        .collect()
}

/// Every stop path reads its counts through the one reader, which
/// first drains the lane's undisclosed unarmed-at-cap tally: the
/// funnel (read by the stop line just after) and the counted row
/// carry the exact count, and a second read adds nothing.
#[test]
fn semantic_stop_counts_drain_the_unarmed_retry_tally() {
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.pose_retry_unarmed_for_test(37);
    let mut coordinator = coordinator();
    let _ = SemanticStopCounts::read(&mut lane, &mut coordinator);
    assert_eq!(coordinator.joint_birth_funnel().retry_unarmed_at_cap, 37);
    assert_eq!(unarmed_retry_rows(&mut coordinator), vec![37]);
    let _ = SemanticStopCounts::read(&mut lane, &mut coordinator);
    assert_eq!(
        coordinator.joint_birth_funnel().retry_unarmed_at_cap,
        37,
        "drained once, never double counted"
    );
    assert_eq!(unarmed_retry_rows(&mut coordinator), vec![37]);
}

/// The final dispatcher drains a still-seated lane's tally (one
/// that armed past its stop disclosure, or never reached one)
/// with one commit, before the final view; an empty tally commits
/// nothing.
#[test]
fn final_dispatcher_drains_a_seated_lane_unarmed_tally() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.spies().commit_calls, 0, "nothing to drain commits nothing");
    driver
        .seat_mut()
        .lane_mut()
        .expect("seated")
        .pose_retry_unarmed_for_test(9);
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.spies().commit_calls, 1, "the unarmed leg commits once");
    assert_eq!(
        driver.coordinator().joint_birth_funnel().retry_unarmed_at_cap,
        9
    );
    assert_eq!(
        committed_unarmed_retry_rows(driver.coordinator()),
        vec![9],
        "the final commit itself published the row"
    );
}

/// A failed final unarmed commit is named, never silent: the
/// commit error stages as its own gap and the row stays staged
/// (nothing claims it published).
#[test]
fn final_dispatcher_names_a_failed_unarmed_commit() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.pose_retry_unarmed_for_test(9);
    driver.seat_mut().install(lane);
    fail_next_classic_commit_for_test("posed final commit failure");
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.spies().commit_calls, 1, "the unarmed leg tried once");
    assert!(
        committed_unarmed_retry_rows(driver.coordinator()).is_empty(),
        "a failed commit published nothing"
    );
    assert_eq!(
        driver
            .coordinator()
            .registry()
            .staged_scope_gaps_for_test()
            .into_iter()
            .filter(|(subject, _)| subject == "unarmed retry disclosure commit failed")
            .map(|(_, reason)| reason)
            .collect::<Vec<_>>(),
        vec!["posed final commit failure".to_string()],
        "the failed commit is named with its error"
    );
    assert_eq!(
        unarmed_retry_rows(driver.coordinator_mut()),
        vec![9],
        "the row stays staged for a later commit"
    );
}

/// The deferred unarmed-retry rows' repeats already committed:
/// reads the published registry without publishing.
fn committed_unarmed_retry_rows(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<u64> {
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats())
        .filter(|(gap, _)| {
            gap.subject == crate::inventory_present::JOINT_BIRTH_DEFERRED_SUBJECT
                && gap.reason == crate::inventory_present::JOINT_BIRTH_RETRY_FULL_REASON
        })
        .map(|(_, repeats)| *repeats)
        .collect()
}

/// Committed gaps for one subject on a bare coordinator, read
/// without publishing.
fn committed_subject_count(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> usize {
    coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == subject)
        .count()
}

/// Where the cross-module terminal fixture seats its lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalSeatForTest {
    /// The seated lane, its finish begun (Polling).
    Seated,
    /// A Joint promotion winding, its finish begun (Polling).
    Winding,
    /// No lane: the publication stands with no owner (the lane is
    /// held for exit beside the driver).
    Orphan,
}

/// The operator line a drop-path abandon warns.
pub(crate) fn drop_abandon_line_for_test() -> String {
    ClassicDriver::held_live_publication_line(None, true).expect("an abandon is owed a line")
}
