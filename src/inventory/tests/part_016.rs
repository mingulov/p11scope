#[test]
fn failed_startup_commit_failure_stages_named_gap() {
    // The failed-startup commit failure stages its named gap while
    // the guarded final still renders the prior view (never abort).
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let prior = Presentation::capture(&coordinator, "system", 1, 2, 1);
    coordinator.pose_pending_joint_publication_for_test();
    assert!(
        coordinator.publication_pending(),
        "the posed publication pends"
    );
    let dir = private_tempdir();
    let report_path = dir.path().join("report.json");
    let events_path = dir.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    let finalized = std::cell::Cell::new(false);
    finish_failed_startup_guarded(
        coordinator.publication_pending(),
        Some(&prior),
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        None,
    );
    assert!(finalized.get(), "outputs were attempted");
    let failures: Vec<(String, String)> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "failed startup terminal commit failed")
        .collect();
    assert_eq!(
        failures,
        vec![(
            "failed startup terminal commit failed".to_string(),
            "an unfinished Joint publication must resume its original frame".to_string()
        )],
        "the failed startup commit stages its named gap"
    );
}

#[test]
fn abandon_unfinished_joint_publication_without_pending_work_is_a_quiet_noop() {
    // Healthy twin: with no unfinished publication the abandon is
    // a quiet no-op (no gap, nothing cleared), and the later plain
    // commit succeeds.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    assert!(
        lane.take_joint_frame_for_abandon().is_none(),
        "a substituted lane holds no frame to abandon"
    );
    assert!(
        !coordinator.publication_pending(),
        "the bare coordinator pends nothing"
    );
    coordinator.abandon_unfinished_joint_publication(&mut lane, None, "test noop".to_string());
    assert!(
        !coordinator.publication_pending(),
        "the no-op clears nothing"
    );
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .all(|(subject, _)| subject != "unfinished joint publication abandoned"),
        "the no-op stages no abandon gap"
    );
    coordinator
        .commit_batch(false)
        .expect("a later plain commit succeeds");
}

#[test]
fn hold_joint_lane_for_exit_abandons_a_pending_publication_before_its_abandon_commit() {
    // The exit hold abandons the coordinator's unfinished Joint
    // publication before its abandon commit: the prepared physical
    // work publishes, the abandon stages its named gap, and the
    // later plain commit succeeds instead of refusing past the wedge.
    let mut coordinator = coordinator();
    coordinator.pose_pending_joint_publication_for_test();
    assert!(
        coordinator.publication_pending(),
        "the pose stands in for the wedge"
    );
    let lane = joint_lane(WindDownIo::completing(), false);
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test wedge",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        !coordinator.publication_pending(),
        "the hold abandons the unfinished publication"
    );
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .any(|(subject, _)| subject == "unfinished joint publication abandoned"),
        "the abandon stages its named gap"
    );
    coordinator
        .commit_batch(false)
        .expect("a later plain commit succeeds past the abandoned publication");
}

#[test]
fn hold_joint_lane_for_exit_drains_a_pending_staged_disposal() {
    // The exit hold settles a pending staged disposal before its
    // terminal commits: the drain disposes the staged heads, the
    // void's history loss discloses exactly like a machine
    // completion, no abandon gap stages, no instance is lost, and
    // the departed fold proceeds past the hold (no permanent
    // deferral). Gap strings are pinned by literal, like the
    // fold-deferral twin.
    let mut coordinator = coordinator();
    let id = coordinator.pose_staged_disposal_for_test();
    assert!(
        coordinator.registry().staged_disposal_pending(),
        "premise: the pose leaves a disposal pending"
    );
    let lane = joint_lane(WindDownIo::completing(), false);
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test exit",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        !coordinator.registry().staged_disposal_pending(),
        "the hold drains the pending disposal"
    );
    let mut gaps = coordinator.registry().staged_scope_gaps_for_test();
    gaps.extend(
        coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone())),
    );
    assert_eq!(
        gaps.iter()
            .filter(
                |(subject, reason)| subject == "Joint key operations unavailable; retained S1"
                    && reason == "joint_void_ingest_break_loss_history_loss"
            )
            .count(),
        1,
        "the drained void discloses its history loss exactly once: {gaps:?}"
    );
    assert!(
        gaps.iter()
            .all(|(subject, _)| subject != "staged disposal abandoned for exit"),
        "a drained disposal stages no abandon gap: {gaps:?}"
    );
    assert!(
        gaps.iter()
            .all(|(subject, _)| subject != "staged disposal instance retired mid-disposal"),
        "no instance is lost across the exit drain: {gaps:?}"
    );
    assert!(
        coordinator
            .registry_mut()
            .take_instance_for_fold(id)
            .is_some(),
        "the departed fold proceeds past the settled disposal"
    );
}

#[test]
fn complete_final_joint_lane_settles_a_pending_staged_disposal() {
    // Defense in depth beside the hold twin above: the wound-down
    // release settles a pending staged disposal before releasing
    // the lane shell. Unreachable through the machine, which
    // publishes only past a drained disposal; the settle is a
    // no-op then. The posed disposal proves the release drains
    // rather than orphaning it.
    let mut coordinator = coordinator();
    let id = coordinator.pose_staged_disposal_for_test();
    assert!(
        coordinator.registry().staged_disposal_pending(),
        "premise: the pose leaves a disposal pending"
    );
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    assert!(
        matches!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        ),
        "the completing detach joins"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(lane);
    driver.complete_final_joint_lane();
    assert!(
        driver.seat().is_empty(),
        "the handoff releases the lane shell"
    );
    assert!(
        !driver.coordinator().registry().staged_disposal_pending(),
        "the release drains the pending disposal"
    );
    assert!(
        driver
            .coordinator_mut()
            .registry_mut()
            .take_instance_for_fold(id)
            .is_some(),
        "the departed fold proceeds past the settled disposal"
    );
}

#[test]
fn exit_disposal_settle_abandons_past_its_poll_bound() {
    // The exit settle abandons what its poll bound cannot drain:
    // with zero polls the posed disposal abandons at once. The
    // void's history loss still discloses exactly once (the
    // machine never completed) beside the named abandon gap, and
    // the departed fold proceeds past the abandon.
    let mut coordinator = coordinator();
    let id = coordinator.pose_staged_disposal_for_test();
    coordinator.settle_staged_disposal_for_exit(0);
    assert!(
        !coordinator.registry().staged_disposal_pending(),
        "the zero-bound settle abandons the disposal"
    );
    let gaps = coordinator.registry().staged_scope_gaps_for_test();
    assert_eq!(
        gaps.iter()
            .filter(
                |(subject, reason)| subject == "Joint key operations unavailable; retained S1"
                    && reason == "joint_void_ingest_break_loss_history_loss"
            )
            .count(),
        1,
        "the abandoned void still discloses its history loss once: {gaps:?}"
    );
    assert_eq!(
            gaps.iter()
                .filter(|(subject, reason)| subject == "staged disposal abandoned for exit"
                    && reason
                        == "the exit hold stopped a void disposal before it disposed every staged call; the remaining calls' preserved completions are lost")
                .count(),
            1,
            "the abandon stages its named gap exactly once: {gaps:?}"
        );
    assert!(
        coordinator
            .registry_mut()
            .take_instance_for_fold(id)
            .is_some(),
        "the departed fold proceeds past the abandoned disposal"
    );
}

#[test]
fn exit_disposal_settle_without_disposal_is_quiet() {
    // The exit settle without a disposal stages nothing: no
    // history-loss gap for a void that never happened.
    let mut coordinator = coordinator();
    assert!(!coordinator.registry().staged_disposal_pending());
    coordinator.settle_staged_disposal_for_exit(EXIT_STAGED_DISPOSAL_SETTLE_POLLS);
    assert!(
        !coordinator.registry().staged_disposal_pending(),
        "no disposal appears from the settle"
    );
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .is_empty(),
        "a quiet settle stages no gap"
    );
}

#[test]
fn scripted_decoder_total_answers_without_a_live_drain() {
    // The posed retained-decoder total stands in for a live
    // drain's terminal total, so the release snapshot and tail
    // fallback run unprivileged.
    let mut lane = joint_lane(WindDownIo::completing(), false);
    assert_eq!(
        lane.joint_decoder_malformed(),
        None,
        "an unposed substituted lane reads unknown"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(0));
    assert_eq!(
        lane.joint_decoder_malformed(),
        Some(0),
        "the posed healthy zero answers"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(3));
    assert_eq!(
        lane.joint_decoder_malformed(),
        Some(3),
        "the posed positive answers exactly"
    );
    lane.set_scripted_decoder_malformed_for_test(None);
    assert_eq!(
        lane.joint_decoder_malformed(),
        None,
        "posing no drain reads unknown again"
    );
}

#[test]
fn complete_final_joint_lane_retains_the_decoder_total_for_the_tail() {
    // The healthy wound-down path hands the live session away
    // before the verbose tails print: the release snapshots the
    // posed healthy zero while the drain still reads, so the
    // tails prove zero instead of unknown.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    assert!(
        matches!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        ),
        "the completing detach joins"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(0));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(lane);
    driver.complete_final_joint_lane();
    assert!(
        driver.seat().is_empty(),
        "the handoff releases the lane shell"
    );
    assert_eq!(
        driver.coordinator().joint_decoder_diagnosis(),
        Some(0),
        "the release retains the posed healthy zero"
    );
}

#[test]
fn complete_final_joint_lane_refused_take_keeps_the_old_decoder_total() {
    // A refused take stores nothing: the coordinator keeps its
    // older snapshot while the posed readable total waits on
    // the held lane, and the retry stores the new total only
    // after the transfer hands the session away (codex fix3
    // residual).
    let mut coordinator = coordinator();
    coordinator.note_joint_decoder_malformed(Some(7));
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    lane.set_scripted_decoder_malformed_for_test(Some(1));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(lane);
    driver.complete_final_joint_lane();
    let held = driver.seat().lane().expect("the refused lane stays seated");
    assert_eq!(
        held.joint_decoder_malformed(),
        Some(1),
        "the posed total stays readable on the held lane"
    );
    assert_eq!(
        driver.coordinator().joint_decoder_diagnosis(),
        Some(7),
        "the refused take keeps the older snapshot"
    );
    {
        let (seat, coordinator, _) = driver.step_parts();
        let lane = seat.lane_mut().expect("the refused lane stays seated");
        let wound = lane.poll_wound_down(coordinator, &mut std::io::sink());
        assert!(
            matches!(wound, Ok(true)),
            "the completing detach joins on retry"
        );
    }
    driver.complete_final_joint_lane();
    assert!(
        driver.seat().is_empty(),
        "the retry hands the session off and releases the lane"
    );
    assert_eq!(
        driver.coordinator().joint_decoder_diagnosis(),
        Some(1),
        "the retry stores the new total only after transfer"
    );
}

#[test]
fn complete_final_joint_lane_not_ready_take_keeps_the_old_decoder_total() {
    // A not-ready take (framed lane) stores nothing either: the
    // older snapshot stands until the frame clears and the
    // retry transfers (codex fix3 residual).
    let mut coordinator = coordinator();
    coordinator.note_joint_decoder_malformed(Some(7));
    let mut lane = joint_lane(WindDownIo::completing(), true);
    assert!(
        matches!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        ),
        "the completing detach joins"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(2));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(lane);
    driver.complete_final_joint_lane();
    let held = driver.seat().lane().expect("the framed lane stays seated");
    assert!(
        held.has_joint_frame(),
        "the take leaves the framed lane finishable"
    );
    assert_eq!(
        held.joint_decoder_malformed(),
        Some(2),
        "the posed total stays readable on the held lane"
    );
    assert_eq!(
        driver.coordinator().joint_decoder_diagnosis(),
        Some(7),
        "the not-ready take keeps the older snapshot"
    );
    driver
        .seat_mut()
        .lane_mut()
        .expect("the framed lane stays seated")
        .set_test_joint_frame(false);
    driver.complete_final_joint_lane();
    assert!(
        driver.seat().is_empty(),
        "the retry hands the session off and releases the lane"
    );
    assert_eq!(
        driver.coordinator().joint_decoder_diagnosis(),
        Some(2),
        "the retry stores the new total only after transfer"
    );
}

#[test]
fn hold_joint_lane_for_exit_retains_the_decoder_total_for_the_tail() {
    // Every abandon/disposition path funnels through the exit
    // hold, which consumes the lane: the hold snapshots the
    // posed positive at entry, before the live drain is gone.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_decoder_malformed_for_test(Some(3));
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test hold",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        coordinator.joint_decoder_diagnosis(),
        Some(3),
        "the hold retains the posed positive exactly"
    );
}

/// Scripted stash counters for the interrupted-Finish hold tests:
/// split insert/mismatch reads plus the terminal tuple read, with
/// failure poses. All other lane I/O uses quiet defaults (the
/// hold under test runs no ticks, drains, or terminal cleanup).
#[derive(Default)]
struct HoldStashStub {
    insert: std::collections::VecDeque<u64>,
    insert_fail: std::collections::VecDeque<bool>,
    mismatch: std::collections::VecDeque<u64>,
    mismatch_fail: std::collections::VecDeque<bool>,
    tuple: std::collections::VecDeque<(u64, u64)>,
    tuple_fail: std::collections::VecDeque<bool>,
}

impl crate::inventory_semantics::LaneTestIo for HoldStashStub {
    fn length_stash_insert_loss(&mut self) -> Option<u64> {
        self.insert.pop_front()
    }

    fn length_stash_insert_loss_fails(&mut self) -> bool {
        self.insert_fail.pop_front().unwrap_or(false)
    }

    fn length_stash_mismatch_loss(&mut self) -> Option<u64> {
        self.mismatch.pop_front()
    }

    fn length_stash_mismatch_loss_fails(&mut self) -> bool {
        self.mismatch_fail.pop_front().unwrap_or(false)
    }

    fn length_stash_loss(&mut self) -> Option<(u64, u64)> {
        self.tuple.pop_front()
    }

    fn length_stash_loss_fails(&mut self) -> bool {
        self.tuple_fail.pop_front().unwrap_or(false)
    }

    fn validate_current(
        &mut self,
        _receipt: &crate::semantic_capture::CurrentPartitionReceipt,
        _report: &mut crate::semantic_capture::TickReport,
    ) -> Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
        Ok(())
    }

    fn tick(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        ))
    }

    fn refresh(
        &mut self,
        pin: std::sync::Arc<crate::process::PidPin>,
        _slot: u32,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<crate::process::PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        Ok((Vec::new(), pin))
    }

    fn has_pending_evidence(&self) -> bool {
        false
    }

    fn finish(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> crate::inventory_semantics::SemanticBatch {
        crate::inventory_semantics::SemanticBatch::scripted(domain, Vec::new(), 0)
    }

    fn quiescent(&mut self) -> bool {
        true
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        Some([(0, 0), (0, 0)])
    }

    fn drain_events_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }

    fn drain_discovery_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }
}

/// The run takes the places a `--manifest` names before its first scan: here
/// no process has the library, so nothing else could have found them.
#[test]
fn inventory_takes_the_places_of_a_manifest_without_a_process() {
    let dir = private_tempdir();
    let library = dir.path().join("private-tail.so");
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("crates/discover/tests/fixture/version_matrix.c");
    let built = std::process::Command::new("gcc")
        .args(["-shared", "-fPIC", "-DCAPACITY_UNIQUE=32"])
        .arg(source)
        .arg("-o")
        .arg(&library)
        .status()
        .unwrap();
    assert!(built.success());
    let manifest = dir.path().join("tail.json");
    let helper = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "discovery::engine::tests::lifecycle_manifest_helper_entrypoint",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("P11SCOPE_TEST_DISCOVERY_PROVIDER", &library)
        .env("P11SCOPE_TEST_DISCOVERY_MANIFEST", &manifest)
        .output()
        .unwrap();
    assert!(helper.status.success(), "{helper:?}");
    let mut stdout = Vec::new();
    super::native_preparation_test::with(
        |_, _, _, _| Err(anyhow::anyhow!("no capture in this test")),
        || {
            run_with_terminal_budget(
                InspectScope::Pid(std::process::id()),
                &[library],
                &[],
                &[manifest],
                &[],
                &HookRegistry::builtin(),
                true,
                Some(1),
                None,
                inventory_endpoint_budget(None).unwrap(),
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                CaptureMode::Auto,
                crate::attach::BackendSelection::Singles,
                None,
                false,
                &|| false,
                &|| false,
                false,
                &mut WriterStdout(&mut stdout),
                &DashboardIo::stdio(),
                DiagnosticRequest::disabled(),
                None,
                &|| Ok(crate::attach::MultiCapableHost::for_test()),
                None,
                None,
                false,
                false,
                false,
                None,
            )
        },
    )
    .unwrap();
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        document["budgets"]["inventory_endpoints"]["occupied"], 32,
        "{document:#}"
    );
}
