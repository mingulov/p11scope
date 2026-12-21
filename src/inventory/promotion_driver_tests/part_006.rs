
#[test]
fn joint_stop_disposition_abandon_discloses_once() {
    use crate::inventory_semantics::SemanticRefusal;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A disposition-required hold discloses exactly once, before
    // the abandon commit: both gaps are already committed when
    // the hold returns, with no further publish.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "begin Ok reaches Polling"
    );
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "disposition holds through the finite stop"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(
        committed_gaps_by_subject(&mut driver, "joint finish abandoned for exit").len(),
        1,
        "the abandon recorded once"
    );
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(
        scans.len(),
        1,
        "the disclosure ran before the abandon commit published it"
    );
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "exactly one stop line"
    );
    // A further hook reaps nothing further.
    driver.on_lane_stopped();
    assert!(
        take_warned_for_test().is_empty(),
        "the line printed once: a further hook warns nothing more"
    );
    assert_eq!(
        committed_gaps_by_subject(&mut driver, "semantic scan refused").len(),
        1,
        "the gap records once"
    );
}

#[test]
fn joint_stop_wound_down_failure_discloses_once() {
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A Published finish whose detach fails holds with the same
    // one disclosure. The lane is finished, so no abandon batch
    // is admitted — but the counts are still disclosed.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    let mut lane = joint_lane(io, false);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Published(
        BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "begin Ok reaches Polling"
    );
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "the poll publishes"
    );
    let _ = driver
        .semantic
        .as_mut()
        .expect("lane")
        .finish_semantic_stop();
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the failed detach abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    // No abandon commit runs here (a finished lane admits no
    // abandon batch), so both gaps stage until the final publish
    // — while the line already printed, before that commit.
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "exactly one stop line, before the final commit"
    );
    let published = gaps(&mut driver);
    assert_eq!(
        published
            .iter()
            .filter(|(subject, _)| subject == "joint wound-down failed")
            .count(),
        1,
        "the wound-down failure records once"
    );
    assert!(
        published
            .iter()
            .all(|(subject, _)| subject != "joint finish abandoned for exit"),
        "a finished lane admits no abandon batch"
    );
    let scans: Vec<(String, String)> = published
        .into_iter()
        .filter(|(subject, _)| subject == "semantic scan refused")
        .collect();
    assert_eq!(scans.len(), 1, "the counts are still disclosed once");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
    assert!(
        take_warned_for_test().is_empty(),
        "the publish warns nothing further"
    );
}

#[test]
fn joint_second_stop_while_polling_abandons_once_and_discloses() {
    use crate::inventory_semantics::SemanticRefusal;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // Exit while a finish is Polling: the second stop escalates
    // to the typed exit — the abandon runs once and the stop
    // disclosure still prints. A repeat escalation is a no-op
    // (the lane is held; a second abandon would refuse per the
    // abandon contract).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "begin Ok reaches Polling"
    );
    // The disposition admits the abandon at the hold.
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure before the exit"
    );
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second stop escalates"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the first error is kept"
    );
    let abandons = committed_gaps_by_subject(&mut driver, "joint finish abandoned for exit");
    assert_eq!(abandons.len(), 1, "the abandon ran once");
    assert_eq!(
        abandons[0].1, "joint finish disposition required",
        "the abandon records its reason"
    );
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(
        scans.len(),
        1,
        "the disclosure ran before the abandon commit published it"
    );
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the stop disclosure still prints"
    );
    driver.on_stop_requested();
    assert!(
        take_warned_for_test().is_empty(),
        "a repeat escalation warns nothing more"
    );
    assert_eq!(
        committed_gaps_by_subject(&mut driver, "semantic scan refused").len(),
        1,
        "a repeat escalation records nothing more"
    );
}

#[test]
fn joint_stop_without_refusals_prints_line_without_gap() {
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // Zero refusals on the Joint path: no gap, the line still
    // prints (match legacy).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Published(
        BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    driver.on_lane_stopped();
    let _ = driver
        .semantic
        .as_mut()
        .expect("lane")
        .finish_semantic_stop();
    // The seal drains before the completion, as in production: a
    // framed take stays not-ready and the lane never completes.
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_lane_stopped();
    assert!(driver.semantic.is_none(), "the wound-down lane completes");
    assert_eq!(
        take_warned_for_test(),
        vec![crate::inventory_semantics::semantic_stop_line(
            0, 0, 0, 0, 0, 0, 0, 0, 0
        )],
        "the line still prints with zero counts"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    assert!(
        committed_gaps_by_subject(&mut driver, "semantic scan refused").is_empty(),
        "zero refusals record no gap"
    );
}

#[test]
fn legacy_stop_without_refusals_prints_line_without_gap() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // Zero refusals on the legacy path: no gap, the line still
    // prints. Passes before and after the refactor.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::completing()));
    driver.on_stop_requested();
    driver.on_lane_stopped();
    assert_eq!(
        take_warned_for_test(),
        vec![crate::inventory_semantics::semantic_stop_line(
            0, 0, 0, 0, 0, 0, 0, 0, 0
        )],
        "the line still prints with zero counts"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    assert!(
        committed_gaps_by_subject(&mut driver, "semantic scan refused").is_empty(),
        "zero refusals record no gap"
    );
}

#[test]
fn joint_winding_complete_discloses_once() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A Joint promotion wind-down that completes discloses the
    // lane once, like its hold twin: the finished lane's counts
    // are read before the take hands the session away.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure at wind-down start"
    );
    // The seal drains before the completion, as in production.
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the completed winding discloses once"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("a commit publishes the staged gap");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
    driver.on_tick();
    assert!(
        take_warned_for_test().is_empty(),
        "a further tick discloses nothing more"
    );
}

/// A shell lane over a scripted subset, without substituted I/O:
/// no live session, so its stop counts are unreadable.
fn shell_lane_for_wind_down() -> crate::inventory_semantics::AttestedSemanticLane {
    use crate::discovery::identity::PinnedObjectId;
    let slot = crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
        object: PinnedObjectId(0),
        object_path: "/stub-provider.so".into(),
        file_offset: 0x1200,
        names: vec!["C_SignInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    };
    let subset =
        crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset::scripted(
            crate::plan::AttachPlan::from_slots(vec![slot]),
            crate::discovery::identity::PinnedObjects::empty(),
            std::collections::BTreeMap::from([(
                PinnedObjectId(0),
                std::collections::BTreeSet::from([0]),
            )]),
        );
    crate::inventory_semantics::AttestedSemanticLane::start(
        subset,
        &Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("shell lane starts")
}

/// Stop counts for the final lane twin, distinct from the
/// winding lane's in every field.
fn distinct_final_stop_counts() -> crate::inventory_semantics::ScriptedStopCounts {
    use crate::attach::image_query::ImageQueryRefusal;
    let mut refusal_counts = [0u64; 12];
    for _ in 0..3 {
        crate::inventory_semantics::count_scan_refusals(
            &mut refusal_counts,
            &[ImageQueryRefusal::Unknown],
        );
    }
    crate::inventory_semantics::ScriptedStopCounts {
        refusal_counts,
        collected_calls: 11,
        joined_calls: 3,
        scan_refusals: 5,
        overflow_refusals: 0,
    }
}

/// The stop line the final-lane twin expects: its own scripted
/// collected/joined/refused, its own real shed, no bound callers.
fn expected_final_stop_line() -> String {
    crate::inventory_semantics::semantic_stop_line(11, 3, 4, 0, 0, 5, 0, 0, 0)
}

#[test]
fn joint_stop_during_winding_discloses_once() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A stop while A's promotion finish still winds discloses A's
    // stop counts before the final commit: the drop hold stays
    // silent, so the stop path is the winding lane's only honest
    // disclosure.
    let mut coordinator = coordinator();
    let headless = headless_display();
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), true);
        let counts = scripted_nonzero_stop_counts();
        lane.set_scripted_stop_counts_for_test(Some(counts));
        lane.note_shed_calls(7);
        driver.semantic = Some(lane);
        install_promotion_for_wind_down(&mut driver);
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        assert!(
            take_warned_for_test().is_empty(),
            "no disclosure at wind-down start"
        );
        driver.on_stop_requested();
        assert_eq!(
            take_warned_for_test(),
            vec![expected_stop_line()],
            "the stop discloses the winding lane once"
        );
        driver
            .coordinator
            .commit_batch(false)
            .expect("the final commit runs");
        let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
        assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
        assert_eq!(
            scans[0].1,
            crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
                .expect("nonzero refusals name a reason"),
            "the gap carries the winding lane's per-reason counts"
        );
        // A further stop and the lane-stop hook disclose nothing
        // more; the driver drops below with the winding held.
        driver.on_stop_requested();
        driver.on_lane_stopped();
        assert!(
            take_warned_for_test().is_empty(),
            "the winding lane discloses exactly once"
        );
    }
    assert!(
        take_warned_for_test().is_empty(),
        "the drop hold stays silent"
    );
}

#[test]
fn joint_stop_during_winding_reversed_order_discloses_once() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A bare lane stop before the stop request discloses the
    // winding lane; the later stop request must not disclose it
    // again: the stop disclosure stays once-only from any stop
    // path, in any order.
    let mut coordinator = coordinator();
    let headless = headless_display();
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), true);
        let counts = scripted_nonzero_stop_counts();
        lane.set_scripted_stop_counts_for_test(Some(counts));
        lane.note_shed_calls(7);
        driver.semantic = Some(lane);
        install_promotion_for_wind_down(&mut driver);
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        assert!(
            take_warned_for_test().is_empty(),
            "no disclosure at wind-down start"
        );
        driver.on_lane_stopped();
        assert_eq!(
            take_warned_for_test(),
            vec![expected_stop_line()],
            "the bare lane stop discloses the winding lane once"
        );
        driver.on_stop_requested();
        assert!(
            take_warned_for_test().is_empty(),
            "the stop request discloses nothing more"
        );
        driver
            .coordinator
            .commit_batch(false)
            .expect("the final commit runs");
        let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
        assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
        assert_eq!(
            scans[0].1,
            crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
                .expect("nonzero refusals name a reason"),
            "the gap carries the winding lane's per-reason counts"
        );
        let held = committed_gaps_by_subject(&mut driver, "promotion wind-down held for exit");
        assert_eq!(held.len(), 1, "the held-for-exit gap records once");
        // A further lane stop discloses nothing more; the driver
        // drops below with the winding held.
        driver.on_lane_stopped();
        assert!(
            take_warned_for_test().is_empty(),
            "the winding lane discloses exactly once"
        );
    }
    assert!(
        take_warned_for_test().is_empty(),
        "the drop hold stays silent"
    );
}

#[test]
fn joint_stop_during_winding_tick_after_stop_discloses_once() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A tick after the stop still reaps the winding join, but the
    // join must not disclose the lane again: the stop already
    // did. Production never ticks past the stop; the disclosed
    // flag keeps even a stray tick silent.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure at wind-down start"
    );
    driver.on_stop_requested();
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the stop discloses the winding lane once"
    );
    // The seal drains before the completion, as in production.
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert!(
        take_warned_for_test().is_empty(),
        "the stray tick discloses nothing more for the stopped winding"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the winding lane's per-reason counts"
    );
    let held = committed_gaps_by_subject(&mut driver, "promotion wind-down held for exit");
    assert_eq!(held.len(), 1, "the held-for-exit gap records once");
}

#[test]
fn joint_stop_during_winding_disposition_tick_after_stop_discloses_once() {
    use crate::inventory_semantics::SemanticRefusal;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A disposition latched on the winding lane before the stop, then
    // a stray tick past the stop: the tick's exit hold must not
    // disclose the lane's counts again — the stop already did.
    // Production never ticks past the stop; the disclosed flag keeps
    // even a stray tick silent on the hold path too.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure at wind-down start"
    );
    assert_eq!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .finish,
        JointFinishDriver::Polling,
        "the scripted begin leaves the winding finish polling"
    );
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    driver.on_stop_requested();
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the stop discloses the winding lane once"
    );
    driver.on_tick();
    assert!(
        take_warned_for_test().is_empty(),
        "the stray tick discloses nothing more for the stopped winding"
    );
    assert_eq!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .finish,
        JointFinishDriver::Abandoned,
        "the stray tick holds the winding lane for exit"
    );
    assert!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .lane
            .is_none(),
        "the hold takes the winding lane"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the winding lane's per-reason counts"
    );
    let held = committed_gaps_by_subject(&mut driver, "promotion wind-down held for exit");
    assert_eq!(held.len(), 1, "the held-for-exit gap records once");
}

#[test]
fn joint_stop_during_winding_after_join_discloses_nothing_more() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A winding that already handed its session off disclosed at
    // the join; a later stop must not print its counts again.
    // After the take the lane reads zeros, so a second line would
    // invent them.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    // The seal drains before the completion, as in production.
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the join discloses once"
    );
    driver.on_stop_requested();
    assert!(
        take_warned_for_test().is_empty(),
        "the stop discloses nothing more for a joined winding"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "still exactly one scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap still carries the join's per-reason counts"
    );
}

#[test]
fn joint_stop_winding_and_final_lane_both_disclose_once() {
    use crate::inventory_semantics::SemanticRefusal;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A stop with A's finish winding and B seated discloses both
    // lanes, each once with its own counts: A at the stop, B at
    // its exit hold.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane_a = joint_lane(WindDownIo::completing(), true);
    let counts_a = scripted_nonzero_stop_counts();
    lane_a.set_scripted_stop_counts_for_test(Some(counts_a));
    lane_a.note_shed_calls(7);
    driver.semantic = Some(lane_a);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    let mut lane_b = joint_lane(WindDownIo::completing(), false);
    let counts_b = distinct_final_stop_counts();
    lane_b.set_scripted_stop_counts_for_test(Some(counts_b));
    lane_b.note_shed_calls(4);
    lane_b.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane_b);
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure before the stop"
    );
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "the final lane begins at the stop"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the stop discloses the winding lane once"
    );
    // The disposition admits B's abandon at the exit hold.
    driver
        .semantic
        .as_mut()
        .expect("final lane")
        .note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second stop escalates the final lane"
    );
    assert!(driver.semantic.is_none(), "the final lane is held");
    assert_eq!(
        take_warned_for_test(),
        vec![expected_final_stop_line()],
        "the exit hold discloses the final lane once, with its own counts"
    );
    // Neither lane discloses twice.
    driver.on_lane_stopped();
    driver.on_stop_requested();
    assert!(
        take_warned_for_test().is_empty(),
        "neither lane discloses twice"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 2, "one scan-refusal gap per lane");
    let mut reasons: Vec<String> = scans.into_iter().map(|(_, reason)| reason).collect();
    reasons.sort();
    let mut expected = vec![
        crate::inventory_semantics::scan_refusals_gap_reason(&counts_a.refusal_counts)
            .expect("A refused"),
        crate::inventory_semantics::scan_refusals_gap_reason(&counts_b.refusal_counts)
            .expect("B refused"),
    ];
    expected.sort();
    assert_eq!(
        reasons, expected,
        "each gap carries its own lane's per-reason counts"
    );
}
