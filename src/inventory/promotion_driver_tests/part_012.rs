
/// Script a coverage cause on a fresh shell lane for the
/// stop-cell sync pins: the cause stays invisible until an H0
/// entry drives through the I/O, like a production latch
/// landing mid-call.
fn latch_during_pin_lane() -> (
    crate::inventory_semantics::AttestedSemanticLane,
    crate::semantic_capture::CoverageFailureCause,
    String,
) {
    let cause = owner_unit_cause();
    let mut lane = coverage_stop_shell_lane();
    let expected = format!(
        "p11scope: semantic coverage failed: domain={:?} {cause}",
        lane.domain()
    );
    lane.install_test_io(Box::new(LatchDuringIo {
        scripted: Some(cause.clone()),
        exposed: Cell::new(false),
    }));
    (lane, cause, expected)
}

/// Drop the cause carrier (reinstall healthy I/O over the
/// latching one, the way a take drops the live capture), then
/// prove the stop-path owner still names the synced cause
/// exactly once.
fn reinstall_carrier_and_expect_named(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    cause: &crate::semantic_capture::CoverageFailureCause,
    expected: &str,
) {
    assert_eq!(
        lane.coverage_cell(),
        Some(cause.clone()),
        "the H0 close synced the cause into the shell cell"
    );
    lane.install_test_io(Box::new(NoCauseOwner));
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the reinstalled carrier holds no cause"
    );
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    name_latched_coverage_cause(lane, &mut warn);
    assert_eq!(
        take_warned_for_test(),
        vec![expected.to_string()],
        "the owner names the synced cause after the carrier drop"
    );
    assert!(
        lane.coverage_cause_named(),
        "the emission arms the named-gate"
    );
}

#[test]
fn stop_cell_syncs_on_tick() {
    // The tick wrapper syncs the capture's latch into the shell
    // cell at its close: dropping the carrier after the tick
    // still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let bindings: Vec<
        crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    > = Vec::new();
    lane.tick(&bindings).expect("the scripted tick succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_syncs_on_refresh() {
    // The refresh wrapper syncs the capture's latch into the shell
    // cell at its close: dropping the carrier after the refresh
    // still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let pin = std::sync::Arc::new(PidPin::test_proc_only(std::process::id()));
    lane.refresh_candidate(pin, 0)
        .expect("the scripted refresh succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_syncs_on_physical_gaps() {
    // The cut wrapper syncs the capture's latch into the shell
    // cell at its close: dropping the carrier after the cut
    // still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    lane.apply_physical_gaps(Vec::new())
        .expect("the scripted cut succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_syncs_on_validate_ok() {
    // The validate wrapper syncs on its Ok exit too: a latch an
    // earlier H0 set is still the stop's cause when this receipt
    // validates cleanly.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let receipt = scripted_current_receipt(lane.domain());
    let mut report = crate::semantic_capture::TickReport::default();
    lane.validate_current(&receipt, &mut report)
        .expect("the posed validation succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_syncs_on_terminal_quantum() {
    // The terminal-quantum wrapper syncs the capture's latch into
    // the shell cell at its close, covering the drain backend's
    // direct capture tick: dropping the carrier after the quantum
    // still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let mut coordinator = coordinator();
    lane.service_terminal_quantum_committing(&mut coordinator, &[])
        .expect("the scripted quantum services");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

/// One real (empty) collected quantum for the collected-entry
/// pins: built through the production collector over scripted
/// records, like the joint-driver probe scenes. The pins only
/// thread it through the production wrappers; the double
/// answers without inspecting it. Never ingested or disposed,
/// so the dropped setup ledger is fine.
fn collected_quantum_for_test() -> crate::semantics_objects::journal::joint_driver::RawJointQuantum
{
    use crate::attach::SessionDrainProducers;
    use crate::attach::capture::NativeDomainId;
    use crate::events::{EventDrain, EventsDomain, ScriptedRecords};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::JournalLimits;
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawJointQuantum};
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    struct SteadyTestFault;
    impl crate::semantics_objects::journal::FaultEpoch for SteadyTestFault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let events = EventsDomain::test_standin(0xC011);
    let producers = SessionDrainProducers::test_pair(NativeDomainId::mint(), events.clone());
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let mut drain = EventDrain::over_domain(ScriptedRecords::records([], 4), events);
    RawJointQuantum::collect_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        4,
        &SteadyTestFault,
        &producers,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .expect("an empty quantum collects")
}

#[test]
fn stop_cell_syncs_on_tick_collected() {
    // The collected-tick wrapper syncs the capture's latch into
    // the shell cell at its close: dropping the carrier after
    // the tick still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let bindings: Vec<
        crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    > = Vec::new();
    let mut raw = collected_quantum_for_test();
    lane.tick_collected_for_test(&bindings, &mut raw)
        .expect("the scripted collected tick succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_syncs_on_physical_gaps_collected() {
    // The collected-cut wrapper syncs the capture's latch into
    // the shell cell at its close: dropping the carrier after
    // the cut still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let mut raw = collected_quantum_for_test();
    lane.apply_physical_gaps_collected(Vec::new(), &mut raw)
        .expect("the scripted collected cut succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_keeps_first_latch() {
    // First-wins: a later H0 that observes a different cause must
    // not overwrite the cell; the stop names the first latch.
    take_warned_for_test();
    let first = terminal_commit_latch_cause();
    let mut lane = coverage_stop_shell_lane();
    let expected = expected_terminal_commit_latch_line(lane.domain());
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(first.clone());
    lane.install_test_io(Box::new(io));
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    lane.install_test_io(Box::new(LatchDuringIo {
        scripted: Some(owner_unit_cause()),
        exposed: Cell::new(false),
    }));
    let bindings: Vec<
        crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    > = Vec::new();
    lane.tick(&bindings).expect("the scripted tick succeeds");
    assert_eq!(
        lane.coverage_cell(),
        Some(first.clone()),
        "the later H0 leaves the first latch in place"
    );
    reinstall_carrier_and_expect_named(&mut lane, &first, &expected);
}

#[test]
fn retry_names_coverage_latched_by_failing_retry_commit() {
    // Ember F4 failure-arm twin: the retry commit finalizes the
    // staged receipt (latching first, since finalization precedes
    // publication) but its publication fails. The retry owner
    // still names the latch exactly once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.seat_mut().install(wind_down_lane(io));
    let domain = driver.seat().lane().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    install_promotion_for_wind_down(&mut driver);
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.seat().is_taken() && driver.seat().staged(),
        "the failed Finish stays staged behind its kept lane"
    );
    assert!(
        !latched.get(),
        "nothing latched before the retry: the disclosure ran healthy"
    );
    // Drain the failed Finish batch #1 left pending (receiptless, so
    // it validates nothing): the retry must finalize the receipt.
    let (seat, coordinator, _) = driver.step_parts();
let kept = seat.lane_mut().expect("kept lane");
    coordinator
        .commit_batch_with_semantics(false, Some(kept))
        .expect("the drain finalizes the receiptless batch");
    assert!(!latched.get(), "the receiptless drain latches nothing");
    stage_unvalidated_current_receipt(driver.coordinator_mut(), domain);
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    // The one-shot flag was consumed by the first failure: arm it
    // again so the retry's own publication fails past finalization.
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        latched.get(),
        "the failing retry commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the terminal sequence still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the failed retry names its commit latch once: {warned:?}"
    );
}

#[test]
fn final_disclosures_name_both_latched_lanes() {
    // Ember F4 / savant-2 both-latched twin: the once-gate lives
    // on the lane (a per-driver gate would drop the second lane's
    // latch), so a seated and a retiring lane latched in the same
    // run each get their own line from the final dispatcher. Each
    // line names its lane's domain, so the two lines are
    // distinguishable even when both lanes latched the same cause.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut seated_io = WindDownIo::completing();
    seated_io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut seated = wind_down_lane(seated_io);
    assert!(
        matches!(
            latch_lane_through_validate(&mut seated),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the seated twin latches through real validation"
    );
    let seated_line = expected_terminal_commit_latch_line(seated.domain());
    let mut retiring_io = WindDownIo::completing();
    retiring_io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut retiring = wind_down_lane(retiring_io);
    assert!(
        matches!(
            latch_lane_through_validate(&mut retiring),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the retiring twin latches through real validation"
    );
    let retiring_line = expected_terminal_commit_latch_line(retiring.domain());
    assert_ne!(
        seated_line, retiring_line,
        "the two lanes' lines name different domains"
    );
    driver.seat_mut().install(seated);
    driver.selected_mut().retire(RetiringDomain::winding(LaneSeat::new(Some(retiring)), false));
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![seated_line, retiring_line],
        "the dispatcher names each latched lane once, on its own line"
    );
}
