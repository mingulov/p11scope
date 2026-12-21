
#[test]
fn joint_winding_retire_refused_then_ok_retries_without_reaping() {
    // A refused retire retains its proof; the retry retires on
    // the drained seal without reaping the wound-down again. The
    // hold is staged h9 ledger work (the seal drain); the frame
    // is already gone, as in production past the take.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let io = WindDownIo::completing();
    let polls = Rc::clone(&io.polls);
    driver.semantic = Some(joint_lane(io, true));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, mint_polls, _) =
        CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish runs"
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
        .set_test_joint_frame(false);
    driver
        .coordinator
        .joint_capture_mut()
        .ledger_mut()
        .charge(7, 64)
        .expect("one h9 entry stages");
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "a refused retire holds A with its proof retained"
    );
    assert_eq!(polls.get(), 1, "the wind-down reaped once");
    assert_eq!(
        mint_polls.load(Ordering::SeqCst),
        1,
        "the refused proof minted once"
    );
    // The seal drains; the retry retires on the retained proof.
    driver
        .coordinator
        .joint_capture_mut()
        .ledger_mut()
        .release(7, 64);
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the drained retry retires A"
    );
    assert!(
        !driver.coordinator.promotion_finish(),
        "the flag clears only after A's retire"
    );
    assert_eq!(
        polls.get(),
        1,
        "the joined retry never re-polls the wound-down"
    );
    assert_eq!(
        mint_polls.load(Ordering::SeqCst),
        1,
        "the retained proof is reused, never re-polled"
    );
}

#[test]
fn foreign_completion_for_another_domain_reports_without_debug_id() {
    use crate::attach::capture::NativeDomainId;
    // A completion for another domain with no live finalizer
    // state is genuinely foreign: one gap, worded without the
    // opaque domain id (NativeDomainId is equality-only; no
    // Display exists and numeric access is journal-only).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let foreign = NativeDomainId::try_mint().expect("domain mints");
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(foreign)));
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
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
        driver.retiring_domain(),
        Some(domain),
        "the foreign proof holds A"
    );
    let failures: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "selected promotion completion failed")
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "the foreign completion reports exactly once: {:?}",
        gaps(&mut driver)
    );
    assert_eq!(
        failures[0].1, "foreign completion for a domain with no live finalizer state",
        "the gap words the foreign domain without a Debug id"
    );
    assert!(
        !failures[0].1.contains("NativeDomainId"),
        "no Debug domain id leaks: {:?}",
        failures[0].1
    );
}

#[test]
fn own_domain_completion_without_live_finalizer_stays_silent() {
    // A's own late completion with no live finalizer state is
    // not foreign: no gap fires, and the drained winding
    // clears like the lane-less tail instead of holding: no
    // production path can make a finalizer for A's domain
    // live again (the slot stays empty until B installs, B
    // waits behind the retire, and the joined winding stages
    // nothing), so holding would block B silently forever.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    let domain = install_promotion_for_wind_down(&mut driver);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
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
        driver.retiring_domain(),
        None,
        "A clears once drained with no live finalizer"
    );
    assert!(
        !driver.coordinator.promotion_finish(),
        "the clear releases B's gate"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|(subject, _)| subject != "selected promotion completion failed"),
        "A's own domain never reports a foreign completion: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn promotion_wind_down_scopes_promotion_finish_to_a() {
    for _ in 0..3 {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        assert!(
            !driver.coordinator.promotion_finish(),
            "the flag starts clear"
        );
        let (source, _, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.completion_source = Some(Box::new(source));
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        assert!(
            driver.coordinator.promotion_finish(),
            "the flag sets before A's begin"
        );
        // A's frame still held: the retire holds with the flag set.
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "A holds while its frame stays live"
        );
        assert!(
            driver.coordinator.promotion_finish(),
            "the flag stays set until A retires"
        );
        // The frame drains; A retires and clears the flag.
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
        assert_eq!(driver.retiring_domain(), None, "A retires once drained");
        assert!(
            !driver.coordinator.promotion_finish(),
            "the flag clears only after A's retire"
        );
        assert_eq!(
            driver.coordinator.engine_collected_finish_calls(),
            0,
            "no promotion finish enters the Engine"
        );
        // B is seated after A retires (installing B needs native
        // preparation, which the privileged loop covers; the unit
        // test pins the flag discipline around B's finish).
        driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
        driver.on_stop_requested();
        assert!(
            !driver.coordinator.promotion_finish(),
            "B's later final finish runs with the flag clear"
        );
        assert_eq!(driver.joint_finish, JointFinishDriver::Published);
        assert_eq!(
            driver.coordinator.engine_collected_finish_calls(),
            0,
            "no view ID is retained across the promotion"
        );
    }
}

#[test]
fn stop_during_promotion_finish_discloses_once() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (io, gate) = WindDownIo::gated();
    let polls = Rc::clone(&io.polls);
    driver.semantic = Some(joint_lane(io, true));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish runs"
    );
    // A stop during the finish keeps it and discloses once.
    driver.on_stop_requested();
    {
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("A's finish is kept");
        assert!(winding.joint, "A keeps its promotion finish");
        assert_eq!(winding.finish, JointFinishDriver::Published);
        assert!(winding.lane.is_some(), "A's lane is kept");
    }
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "terminal stop during promotion")
        .collect();
    assert_eq!(
        stops.len(),
        1,
        "exactly one terminal-stop gap: {:?}",
        gaps(&mut driver)
    );
    assert_eq!(
        stops[0].1, "process exits after the last inventory scan were not retired at the stop",
        "the gap carries the exact reason"
    );
    // The kept finish still completes: polls continue, the join
    // retires, and no second gap appears.
    driver.on_tick();
    assert!(polls.get() >= 1, "the kept finish still polls");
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
    release_gate(&gate);
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the kept finish still retires"
    );
    driver.on_stop_requested();
    assert_eq!(
        gaps(&mut driver)
            .iter()
            .filter(|(subject, _)| subject == "terminal stop during promotion")
            .count(),
        1,
        "a second stop discloses nothing further"
    );
}

#[test]
fn stop_during_legacy_winding_holds_lane_and_records_one_gap() {
    // A stop during a legacy wind-down never reaps it (no ticks
    // follow the stop): the driver holds the lane for exit
    // instead of dropping it, and the stop path records exactly
    // one gap before the final commit publishes it.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let drops = Rc::new(Cell::new(0));
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let (io, _gate) = WindDownIo::gated();
        let mut io = io;
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(wind_down_lane(io));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        let (source, _, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.completion_source = Some(Box::new(source));
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "the gated detach holds the winding"
        );
        driver.on_stop_requested();
        let holds: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "promotion wind-down held for exit")
            .collect();
        assert_eq!(
            holds.len(),
            1,
            "exactly one unjoined-winding gap: {:?}",
            gaps(&mut driver)
        );
        assert_eq!(
            holds[0].1, "stop during a legacy wind-down; the lane is held for exit",
            "the gap names the unjoined legacy winding"
        );
        // The driver drops here with the winding still held.
    }
    assert_eq!(drops.get(), 0, "a hold, not a drop");
}

#[test]
fn stop_during_joint_winding_holds_lane_and_records_one_gap() {
    // The Joint twin: a stop during A's promotion finish holds
    // the winding lane for exit with exactly one gap (beside the
    // pre-existing terminal-stop-during-promotion disclosure).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let drops = Rc::new(Cell::new(0));
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let (io, _gate) = WindDownIo::gated();
        let mut io = io;
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(joint_lane(io, true));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        let (source, _, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.completion_source = Some(Box::new(source));
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "the gated finish holds the winding"
        );
        driver.on_stop_requested();
        let holds: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "promotion wind-down held for exit")
            .collect();
        assert_eq!(
            holds.len(),
            1,
            "exactly one unjoined-winding gap: {:?}",
            gaps(&mut driver)
        );
        assert_eq!(
            holds[0].1, "stop during a Joint promotion finish; the lane is held for exit",
            "the gap names the unjoined Joint winding"
        );
        // The driver drops here with the winding still held.
    }
    assert_eq!(drops.get(), 0, "a hold, not a drop");
}

#[test]
fn legacy_h3_staged_lane_winds_down_and_retires_on_cancel() {
    use crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal;
    // A legacy lane (no Joint seam) whose finalized batch staged
    // seal evidence still winds down and retires on cancel: the
    // shared gate does not hold h3, and the legacy retire drops
    // it with the namespace.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::completing()));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert_eq!(driver.retiring_domain(), Some(domain));
    // The terminal commit staged h3: the seal-drained retire
    // holds on it while the shared gate does not.
    assert!(
        !driver.coordinator.joint_domain_has_pending_work(domain),
        "h3 does not hold the shared wind-down gate"
    );
    let lane = driver
        .retiring
        .as_ref()
        .expect("retiring")
        .winding
        .as_ref()
        .expect("winding")
        .lane
        .as_ref()
        .expect("lane");
    assert!(!lane.has_joint_frame(), "a legacy lane stays frameless");
    let (completion, refusal) = driver
        .coordinator
        .retire_joint_domain_with_lane(lane, SessionNativeCompletion::scripted(domain))
        .expect_err("h3 is staged");
    assert_eq!(refusal, JointRetireRefusal::PendingWork);
    assert_eq!(completion.domain(), domain);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the legacy lane retires with its h3 dropped"
    );
    driver
        .coordinator
        .stage_semantic_batch(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            9,
        ));
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
        "the retired domain stays refused: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn held_joint_lane_keeps_its_summary() {
    // A held final lane leaves no seat, but its summary stays:
    // the hold snapshots the seated lane and the run serves it.
    // A later hold overwrites with its own lane.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    let mut lane = joint_lane(io, false);
    lane.mark_startup_failed();
    let seated = lane.semantic_summary();
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the failed detach holds"
    );
    assert!(driver.semantic.is_none(), "the hold takes the seat");
    assert_eq!(
        driver.semantic_summary(),
        seated,
        "the hold serves the seated summary, not the default"
    );
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    let lane = joint_lane(io, false);
    let reseated = lane.semantic_summary();
    assert_ne!(reseated, seated, "the second lane reads distinctly");
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    driver.on_lane_stopped();
    assert_eq!(
        driver.semantic_summary(),
        reseated,
        "the later hold overwrites with its own lane"
    );
}

#[test]
fn completed_joint_lane_keeps_its_summary() {
    // A completed final lane releases its seat, but the run
    // still serves the seated summary past the handoff.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.mark_startup_failed();
    let seated = lane.semantic_summary();
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    // The seal drains before the completion, as in production.
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_lane_stopped();
    assert!(
        driver.semantic.is_none(),
        "the joined detach completes the lane"
    );
    assert_eq!(
        driver.semantic_summary(),
        seated,
        "the completion serves the seated summary, not the default"
    );
}

#[test]
fn joint_wind_down_skips_staged_gate_and_begins() {
    // A Joint lane with staged evidence winds down and begins
    // its finish at once; the retire gate handles pending work,
    // so staged work never wedges the wind-down behind B.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    driver.semantic_staged = true;
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert_eq!(
        driver.joint_begin_calls, 1,
        "the Joint finish begins despite staged work"
    );
    assert!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish runs"
    );
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "the Joint lane winds down"
    );
}

#[test]
fn legacy_wind_down_holds_while_staged() {
    // The legacy gate is untouched: staged work keeps the
    // validating lane until the normal staged path commits it.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = wind_down_lane(WindDownIo::completing());
    lane.finish_semantic_stop();
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.semantic_staged = true;
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the legacy lane holds its staged work"
    );
    assert!(driver.semantic.is_some(), "the validating lane is kept");
    assert!(
        !driver.coordinator.promotion_finish(),
        "no promotion finish runs"
    );
    assert_eq!(driver.joint_begin_calls, 0, "nothing begins");
}

#[test]
fn second_signal_at_lane_stop_escalates_the_begun_finish() {
    // The second operator signal reaches the driver at the lane
    // stop: a begun-but-unfinished Joint finish escalates to the
    // typed exit instead of stepping on.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.second_signal = Some(&|| true);
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second signal escalates the begun finish"
    );
    assert!(driver.semantic.is_none(), "the escalation holds its lane");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("second stop during joint finish"),
        "the escalation keeps its cause"
    );
    assert_eq!(
        gaps(&mut driver)
            .iter()
            .filter(|(subject, _)| subject == "joint finish held for exit")
            .count(),
        1,
        "the escalation discloses its hold: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn lane_stop_without_second_signal_steps_the_begun_finish() {
    // Control: without a second signal the lane stop steps the
    // begun finish normally instead of escalating.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.second_signal = Some(&|| false);
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "no signal means no escalation"
    );
    assert!(driver.semantic.is_some(), "the polling lane is kept");
    assert!(
        driver.joint_first_error.is_none(),
        "no error without escalation"
    );
}

#[test]
fn completed_framed_lane_waits_for_the_seal() {
    // A Published final lane whose seal has not drained keeps
    // its seat through the wound-down: the not-ready take
    // holds, and the drained retry completes it.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    driver.semantic = Some(joint_lane(io, true));
    driver.joint_finish = JointFinishDriver::Published;
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "the framed lane never abandons"
    );
    assert!(
        driver.semantic.is_some(),
        "the not-ready take keeps the lane"
    );
    assert!(driver.joint_first_error.is_none(), "no error while waiting");
    assert_eq!(drops.get(), 0, "kept means never dropped");
    // The seal drains; the retry completes it.
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_lane_stopped();
    assert!(
        driver.semantic.is_none(),
        "the drained retry completes the lane"
    );
    assert_eq!(drops.get(), 1, "completion drops the shell");
}

#[test]
fn joint_first_error_keeps_first_across_holds() {
    // Two sequential holds keep the first error, never the
    // latest: the second hold's reason must not overwrite it.
    use crate::inventory_semantics::SemanticRefusal;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::Unavailable);
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the first hold keeps the default reason"
    );
    // A later hold carries a graph refusal; the first error stays.
    driver
        .coordinator
        .seed_collected_graph_refusal_for_test("terminal graph refused before native mutation");
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::Unavailable);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::NotBegun;
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second hold abandons again"
    );
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the first error wins across holds"
    );
}

#[test]
fn joint_published_wound_down_failure_keeps_preset_first_error() {
    // A pre-set first error survives a Published lane whose
    // wound-down fails: the later cause must not overwrite it,
    // and the failure gap still records.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    driver.semantic = Some(joint_lane(io, true));
    driver.joint_finish = JointFinishDriver::Published;
    driver.joint_first_error = Some("the earlier disposition".to_string());
    driver.on_tick();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "a failed wound-down abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("the earlier disposition"),
        "the pre-set first error survives the wound-down failure"
    );
    assert_eq!(
        gaps(&mut driver)
            .iter()
            .filter(|(subject, _)| subject == "joint wound-down failed")
            .count(),
        1,
        "the failure gap still records: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn consume_gated_published_lane_escalates_on_second_signal() {
    // The terminal consume waits for the Published detach, but
    // a second operator signal escalates at once instead of
    // hanging: Abandoned, held, one gap, first error kept.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (io, _gate) = WindDownIo::gated();
    let polls = Rc::clone(&io.polls);
    let mut lane = joint_lane(io, true);
    lane.set_test_joint_frame(false);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    driver.second_signal = Some(&|| true);
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = super::tests::consume_clock(&stop_now);
    let outcome = ClassicOutcome {
        stopped: None,
        error: None,
        zero_pass: None,
        retained: None,
    };
    let start = Instant::now();
    let (_stopped, _error, _zero) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "the second signal returns the consume promptly"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the signal escalates the Published wait"
    );
    assert!(driver.semantic.is_none(), "the escalation holds its lane");
    assert_eq!(polls.get(), 1, "one poll, then the escalation");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("second stop during joint finish"),
        "the escalation keeps its cause"
    );
    assert_eq!(
        gaps(&mut driver)
            .iter()
            .filter(|(subject, _)| subject == "joint finish held for exit")
            .count(),
        1,
        "the escalation discloses its hold: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn consume_published_lane_past_run_deadline_completes_without_gap() {
    // The run deadline (--duration end) is not a stop budget: a
    // Published detach that needs several 10 ms steps still joins
    // past the deadline with no hold, no gap and no first error.
    // Only the second operator signal interrupts the wait, like
    // the legacy owned-detach wait.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (mut io, _gate) = WindDownIo::gated();
    io.release_after_polls = Some(3);
    let polls = Rc::clone(&io.polls);
    let mut lane = joint_lane(io, true);
    lane.set_test_joint_frame(false);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    driver.deadline = Some(Instant::now() - Duration::from_secs(1));
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = super::tests::consume_clock(&stop_now);
    let outcome = ClassicOutcome {
        stopped: None,
        error: None,
        zero_pass: None,
        retained: None,
    };
    let start = Instant::now();
    let (_stopped, _error, _zero) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "the past-deadline wait joins promptly"
    );
    assert_eq!(
        polls.get(),
        3,
        "three steps run past the deadline without a hold"
    );
    assert!(
        driver.semantic.is_none(),
        "the joined lane releases at the consume"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "no hold abandons the joined finish"
    );
    assert!(
        driver.joint_first_error.is_none(),
        "no error on a clean join past the deadline"
    );
    assert!(
        gaps(&mut driver).iter().all(|(subject, _)| {
            subject != "joint finish held for exit" && subject != "joint wound-down failed"
        }),
        "a normal stop past the deadline gains no gap: {:?}",
        gaps(&mut driver)
    );
}
