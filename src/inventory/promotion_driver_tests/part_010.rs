
#[test]
fn consume_released_published_lane_completes_without_gap() {
    // Control: a Published detach that joins completes through
    // the terminal consume with no hold and no gap.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (io, gate) = WindDownIo::gated();
    let polls = Rc::clone(&io.polls);
    let mut lane = joint_lane(io, true);
    lane.set_test_joint_frame(false);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    release_gate(&gate);
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = super::tests::consume_clock(&stop_now);
    let outcome = ClassicOutcome {
        stopped: None,
        error: None,
        zero_pass: None,
        retained: None,
    };
    let (_stopped, _error, _zero) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(
        driver.semantic.is_none(),
        "the joined lane releases at the consume"
    );
    assert_eq!(polls.get(), 1, "one poll joins the detach");
    assert!(
        driver.joint_first_error.is_none(),
        "no error on a clean join"
    );
    assert!(
        gaps(&mut driver).iter().all(|(subject, _)| {
            subject != "joint finish held for exit" && subject != "joint wound-down failed"
        }),
        "a quick stop gains no gap: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn repeated_stop_request_escalates_polling_finish() {
    // A second stop request escalates a begun-but-unfinished
    // Joint finish to the typed exit instead of re-running
    // the stop path.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.joint_finish = JointFinishDriver::Polling;
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "the first stop keeps a begun finish"
    );
    assert!(driver.semantic.is_some(), "the first stop keeps the lane");
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second stop escalates the begun finish"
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
fn joint_abandon_commit_failure_is_kept_as_a_gap() {
    // The abandon's best-effort terminal commit fails: the
    // abandon reason stays the first error, and the commit
    // failure is kept as its own gap instead of dropped.
    use crate::inventory_semantics::SemanticRefusal;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::Unavailable);
    driver.semantic = Some(lane);
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the abandon proceeds past the commit failure"
    );
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the abandon reason stays the first error"
    );
    let commits: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint abandon commit failed")
        .collect();
    assert_eq!(
        commits.len(),
        1,
        "the commit failure is kept: {:?}",
        gaps(&mut driver)
    );
    assert!(
        commits[0]
            .1
            .contains("injected terminal publication refusal"),
        "the gap carries the commit error text: {:?}",
        commits[0].1
    );
}

#[test]
fn stop_drains_service_without_installing() {
    use crate::attach::selected_detailed::SelectedPreparationFailure;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    queue_request(driver.display.as_mut().expect("display"));
    let request = driver
        .display
        .as_mut()
        .expect("display")
        .take_promotion_request()
        .expect("mailbox holds it");
    let capacity = driver
        .coordinator
        .reserve_promotion_install()
        .expect("capacity reserves");
    driver
        .lifecycle
        .start(request, capacity, Box::new(StubActivationSource), || {
            PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
        })
        .expect("service starts");
    driver.on_stop_requested();
    // The stop polls once; later hooks drain the service.
    tick_until_idle(&mut driver);
    assert!(driver.lifecycle.is_idle());
    assert!(driver.pending_install.is_none());
    assert!(driver.semantic.is_none(), "teardown never installs");
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Ended(PromotionEnd::RunStopped)
    );
}

#[test]
fn quiet_tick_without_display_is_noop() {
    let mut coordinator = coordinator();
    let mut driver = ClassicDriver {
        coordinator: &mut coordinator,
        inventory_scope: None,
        scope: InventoryRunScope::Pid(std::process::id()),
        seal_scope: Scope::Pid(std::process::id()),
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        identity: None,
        display: None,
        semantic: None,
        scan_seal_pending: false,
        scan_seal_settle: ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        joint_finish: JointFinishDriver::NotBegun,
        stop_requested: false,
        prearm_stop_probe: None,
        prearm_probe_stop: None,
        joint_first_error: None,
        suspended: false,
        joint_commit_pending: false,
        joint_tick_refusal: None,
        joint_commit_retries: 0,
        #[cfg(test)]
        terminal_seq_calls: 0,
        #[cfg(test)]
        reclaim_calls: Vec::new(),
        #[cfg(test)]
        joint_begin_calls: 0,
        #[cfg(test)]
        joint_step_calls: 0,
        #[cfg(test)]
        joint_commit_polls: 0,
        #[cfg(test)]
        take_promotion_work_calls: 0,
        #[cfg(test)]
        drive_pending_install_calls: 0,
        #[cfg(test)]
        service_caller_metadata_calls: 0,
        #[cfg(test)]
        commit_calls: 0,
    };
    driver.on_tick();
    assert!(driver.lifecycle.is_idle());
    assert!(gaps(&mut driver).is_empty(), "quiet tick records nothing");
}

/// Substituted lane I/O whose scripted coverage cause becomes
/// visible only while an H0 entry drives through it — never
/// before, like a production latch landing mid-call. The
/// order-sensitive sync pins use this: a sync moved before
/// driving reads nothing and loses the latch.
struct LatchDuringIo {
    scripted: Option<crate::semantic_capture::CoverageFailureCause>,
    exposed: Cell<bool>,
}

impl LatchDuringIo {
    fn expose(&self) {
        if self.scripted.is_some() {
            self.exposed.set(true);
        }
    }
}

impl crate::inventory_semantics::LaneTestIo for LatchDuringIo {
    fn coverage_failure_cause(&self) -> Option<crate::semantic_capture::CoverageFailureCause> {
        if self.exposed.get() {
            self.scripted.clone()
        } else {
            None
        }
    }

    fn validate_collected_preparation(
        &self,
        _raw: &crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Result<(), crate::inventory_semantics::SemanticRefusal> {
        // The gate only; preparation itself latches nothing.
        Ok(())
    }

    fn validate_current(
        &mut self,
        _receipt: &crate::semantic_capture::CurrentPartitionReceipt,
        _report: &mut crate::semantic_capture::TickReport,
    ) -> Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
        self.expose();
        Ok(())
    }

    fn tick(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.expose();
        Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        ))
    }

    fn tick_collected(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        _raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.expose();
        Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        ))
    }

    fn physical_gaps(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        _gaps: &mut Vec<crate::semantic_capture::PhysicalSemanticGap>,
    ) -> Option<
        Result<
            crate::inventory_semantics::SemanticBatch,
            crate::inventory_semantics::SemanticRefusal,
        >,
    > {
        self.expose();
        Some(Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        )))
    }

    fn physical_gaps_collected(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        _gaps: &mut Vec<crate::semantic_capture::PhysicalSemanticGap>,
        _raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Option<
        Result<
            crate::inventory_semantics::SemanticBatch,
            crate::inventory_semantics::SemanticRefusal,
        >,
    > {
        self.expose();
        Some(Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        )))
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
        self.expose();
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
        None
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

/// Substituted lane I/O without a coverage cause: no override, so
/// the trait default reports none.
struct NoCauseOwner;

impl crate::inventory_semantics::LaneTestIo for NoCauseOwner {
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
        None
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

fn coverage_stop_shell_lane() -> crate::inventory_semantics::AttestedSemanticLane {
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

/// The owner unit twins' posed cause: a fault-cell read failed
/// with EIO, fixed time for exact assertions.
fn owner_unit_cause() -> crate::semantic_capture::CoverageFailureCause {
    use crate::semantic_capture::{
        CoverageFailureCause, CoverageFailureTrigger, HealthReadError, MapCellError,
    };
    CoverageFailureCause {
        trigger: CoverageFailureTrigger::HealthRead {
            error: HealthReadError::FaultCell(MapCellError {
                errno: Some(libc::EIO),
            }),
        },
        at_ns: 4242,
    }
}

#[test]
fn owner_names_latched_cause_once_and_marks_named() {
    // The single owner reads the shell stop cell, emits the line,
    // and arms the lane's named-gate: a second call stays silent.
    // The latch lands through real H0 validation first, so the
    // cell holds it before the owner ever runs.
    take_warned_for_test();
    let mut lane = coverage_stop_shell_lane();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(owner_unit_cause());
    lane.install_test_io(Box::new(io));
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    let domain = lane.domain();
    let latched_line = format!(
        "p11scope: semantic coverage failed: domain={domain:?} {}",
        owner_unit_cause()
    );
    assert_eq!(
        latched_line,
        format!(
            "p11scope: semantic coverage failed: domain={domain:?} health-read read=fault-cell errno=5 at=4242"
        )
    );
    assert!(
        !lane.coverage_cause_named(),
        "a fresh lane owes its cause line"
    );
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    name_latched_coverage_cause(&mut lane, &mut warn);
    assert_eq!(
        take_warned_for_test(),
        vec![latched_line],
        "the owner names the latched trigger on its own line"
    );
    assert!(
        lane.coverage_cause_named(),
        "the emission arms the named-gate"
    );
    name_latched_coverage_cause(&mut lane, &mut warn);
    assert!(
        take_warned_for_test().is_empty(),
        "the armed owner stays silent"
    );
}

#[test]
fn owner_silent_without_latch_and_names_later_latch() {
    // An unlatched owner call emits nothing and arms nothing: a
    // latch that lands after still gets named exactly once.
    take_warned_for_test();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    let mut lane = coverage_stop_shell_lane();
    lane.install_test_io(Box::new(io));
    let expected = expected_terminal_commit_latch_line(lane.domain());
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    name_latched_coverage_cause(&mut lane, &mut warn);
    assert!(
        take_warned_for_test().is_empty(),
        "a healthy owner call stays silent"
    );
    assert!(
        !lane.coverage_cause_named() && !latched.get(),
        "the silent call arms neither gate nor latch"
    );
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the later validation latches through real H0"
    );
    name_latched_coverage_cause(&mut lane, &mut warn);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the later latch is still named once"
    );
    assert!(
        lane.coverage_cause_named(),
        "the emission arms the named-gate"
    );
}

#[test]
fn owner_silent_when_lane_already_named() {
    // A lane whose gate is already armed stays silent even with a
    // filled cell: an earlier stop path named it, so this owner
    // owes nothing. The latch lands through real H0 first, so a
    // gate that stopped checking would emit here.
    take_warned_for_test();
    let mut lane = coverage_stop_shell_lane();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(owner_unit_cause());
    lane.install_test_io(Box::new(io));
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    assert!(
        lane.coverage_cell().is_some(),
        "the cell holds the latch before the gate arms"
    );
    lane.mark_coverage_cause_named();
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    name_latched_coverage_cause(&mut lane, &mut warn);
    assert!(
        take_warned_for_test().is_empty(),
        "an armed lane stays silent through the owner"
    );
    // An owner without the override reports none through the default.
    let mut lane = coverage_stop_shell_lane();
    lane.install_test_io(Box::new(NoCauseOwner));
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the default reports no cause"
    );
}

/// The late-latch twins' posed first cause: a terminal validation
/// that fails its receipt re-read, fixed time for exact assertions.
fn terminal_commit_latch_cause() -> crate::semantic_capture::CoverageFailureCause {
    use crate::semantic_capture::{CoverageFailureCause, CoverageFailureTrigger};
    CoverageFailureCause {
        trigger: CoverageFailureTrigger::ReceiptRead {
            refusal: crate::semantic_capture::CurrentReceiptRefusal::Audit,
        },
        at_ns: 4242,
    }
}

/// One scripted current receipt in the lane's domain, for direct
/// validation or staging.
fn scripted_current_receipt(
    domain: crate::attach::capture::NativeDomainId,
) -> crate::semantic_capture::CurrentPartitionReceipt {
    use crate::attach::image_query::CompleteEpochs;
    use crate::discovery::identity::PinnedObjectId;
    use crate::semantic_capture::{CurrentPartitionReceipt, Endpoint};
    let pid = std::process::id();
    let pins = crate::discovery::identity::test_fixture::real_scan_pin(
        &std::env::current_exe().unwrap(),
        None,
        1,
        "held-test-image",
    );
    let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
    CurrentPartitionReceipt::scripted(
        domain,
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: 9,
            exec_id: 9,
        },
        std::sync::Arc::new(crate::process::PidPin::open(pid).unwrap()),
        Endpoint {
            object: PinnedObjectId(0),
            file_slot: 0,
            offset: 0x1200,
        },
        0,
        watched,
        CompleteEpochs {
            local: 0,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        0,
        std::time::Instant::now() + std::time::Duration::from_secs(60),
        Vec::new(),
    )
}

/// Stage one unvalidated current receipt in the lane's domain: the
/// hold's terminal commits finalize it, so its validation (and the
/// scripted latch) runs past the stop disclosure.
fn stage_unvalidated_current_receipt(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    domain: crate::attach::capture::NativeDomainId,
) {
    use crate::semantic_capture::TickReport;
    let receipt = scripted_current_receipt(domain);
    let batch = crate::inventory_semantics::SemanticBatch::from_tick_report(
        domain,
        TickReport::scripted(Vec::new(), vec![receipt]),
        Vec::new(),
        0,
    )
    .expect("one receipt respects lane bounds");
    coordinator.stage_semantic_batch(batch);
}

/// Latch the lane through its real validation entry: the scripted
/// audit refusal fails H0 validation, which is the production latch
/// path the shell cell records. Returns the refusal for the caller
/// to assert.
fn latch_lane_through_validate(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
) -> Result<crate::inventory_semantics::LaneCoverage, crate::semantic_capture::CurrentReceiptRefusal>
{
    use crate::semantic_capture::TickReport;
    let receipt = scripted_current_receipt(lane.domain());
    let mut report = TickReport::default();
    lane.validate_current(&receipt, &mut report)
}

/// The refused receipt rows the terminal commit recorded.
fn refused_receipt_rows(
    coordinator: &InventoryCoordinator<OsProcessSource>,
) -> Vec<(String, String)> {
    coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "semantic receipt refused")
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect()
}

#[test]
fn hold_names_coverage_latched_by_terminal_commit() {
    // The exit hold discloses from a pre-commit snapshot, then its
    // terminal commits finalize the staged receipt: the validation
    // latches there, and the hold must still name it at stop.
    take_warned_for_test();
    let cause = terminal_commit_latch_cause();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(cause.clone());
    let latched = Rc::clone(&io.audit_latched);
    let mut lane = joint_lane(io, false);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    let mut coordinator = coordinator();
    stage_unvalidated_current_receipt(&mut coordinator, lane.domain());
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    assert!(
        !latched.get(),
        "the latch is still unset at hold entry: {latched:?}"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        latched.get(),
        "the terminal commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    let stop = warned
        .iter()
        .position(|line| line.starts_with("p11scope: semantic calls:"));
    let coverage: Vec<usize> = warned
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains("semantic coverage failed"))
        .map(|(index, _)| index)
        .collect();
    assert!(
        stop.is_some(),
        "the live hold still discloses its stop line: {warned:?}"
    );
    assert_eq!(
        coverage.len(),
        1,
        "the hold names the late latch exactly once: {warned:?}"
    );
    assert_eq!(warned[coverage[0]], expected, "the line names the cause");
    assert!(
        stop < coverage.first().copied(),
        "the coverage line follows the pre-commit stop line: {warned:?}"
    );
    assert_eq!(
        refused_receipt_rows(&coordinator),
        vec![(
            "semantic receipt refused".to_string(),
            format!("audit coverage-cause={cause}"),
        )],
        "the terminal commit's receipt row names the latch"
    );
}

#[test]
fn hold_names_terminal_commit_latch_for_already_disclosed_winding() {
    // The winding twin: a stop path already disclosed (and armed the
    // once-gate) while unlatched, so the later hold stays silent on
    // counts; its terminal commits latch, and the coverage line must
    // still go out exactly once.
    take_warned_for_test();
    let cause = terminal_commit_latch_cause();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(cause.clone());
    let latched = Rc::clone(&io.audit_latched);
    let mut lane = joint_lane(io, false);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    let mut coordinator = coordinator();
    stage_unvalidated_current_receipt(&mut coordinator, lane.domain());
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let mut disclosed = true;
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut disclosed),
    );
    assert!(
        latched.get(),
        "the terminal commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    assert!(
        !warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the already-disclosed hold stays silent on counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the hold still names the late latch once: {warned:?}"
    );
    assert_eq!(
        refused_receipt_rows(&coordinator),
        vec![(
            "semantic receipt refused".to_string(),
            format!("audit coverage-cause={cause}"),
        )],
        "the terminal commit's receipt row names the latch"
    );
}
