
#[test]
fn joint_stop_counts_once_gate_agrees_across_callers() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // The stop path and the exit hold consult the one shared
    // once-gate: both stay silent past a disclosure, both disclose
    // exactly once when it is still owed, and the hold arms the
    // flag it discloses through.
    let scripted_lane = || {
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
        lane.note_shed_calls(7);
        lane
    };
    let mut coordinator = coordinator();
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    // Already disclosed: both callers stay silent.
    let mut probe = scripted_lane();
    let counts = SemanticStopCounts::read(&mut probe, &mut coordinator);
    let mut winding = WindingLane::new(LaneSeat::new(None), true);
    winding.pose_stop_disclosed(true);
    disclose_stop_counts_once(&mut winding, &counts, &mut coordinator, &mut warn);
    let mut held = true;
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "already disclosed",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut held),
    );
    assert!(
        take_warned_for_test().is_empty(),
        "both callers stay silent past a disclosure"
    );
    assert!(held, "a silent hold leaves the armed flag armed");
    // Still owed: both callers disclose exactly once, and the
    // hold arms the flag so the next hold stays silent.
    winding.pose_stop_disclosed(false);
    disclose_stop_counts_once(&mut winding, &counts, &mut coordinator, &mut warn);
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the stop path discloses the owed counts once"
    );
    let mut held = false;
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "owed",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut held),
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the exit hold discloses the owed counts once"
    );
    assert!(held, "the disclosing hold arms the flag");
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "owed",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut held),
    );
    assert!(
        take_warned_for_test().is_empty(),
        "the armed hold stays silent"
    );
}

#[test]
fn escalate_hold_discloses_ring_loss_on_stop_line_and_summary() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A not-latched Joint lane held for exit (settle bound): the
    // hold polls the ring-loss counter before it reads the stop
    // counts, stages the named gap, and serves the post-hold
    // summary past the handoff — even though no abandon commit
    // runs on this path.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.ring_loss = std::collections::VecDeque::from([9]);
    let mut lane = joint_lane(io, false);
    lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
    lane.note_shed_calls(7);
    assert!(
        !lane.joint_finish_disposition_required(),
        "the twin holds a not-latched lane"
    );
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    driver.escalate_joint_finish("joint finish settle bound reached");
    assert!(driver.seat().is_empty(), "the lane is held for exit");
    assert_eq!(
        driver.joint_first_error().get(),
        Some("joint finish settle bound reached"),
        "a not-latched hold keeps the trigger cause"
    );
    let staged: Vec<_> = driver
        .coordinator()
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "native capture events lost")
        .collect();
    assert_eq!(staged.len(), 1, "the hold stages the named gap: {staged:?}");
    assert_eq!(
        take_warned_for_test(),
        vec![crate::inventory_semantics::semantic_stop_line(68, 0, 7, 9, 0, 12, 0, 0, 0, 5)],
        "the stop line carries the hold-polled loss"
    );
    let summary = driver.semantic_summary();
    assert_eq!(
        (summary.unrouted_returns, summary.events_lost),
        (0, 9),
        "the served summary counts the loss past the handoff"
    );
}

#[test]
fn escalate_hold_finishes_an_unlatched_lane_with_a_named_gap() {
    // A requested but not-latched Joint lane held for exit
    // (settle bound): the request disabled the H0 stop, so the
    // hold must still finish the lane instead of leaving
    // live.finished=false behind, and the unmatched remainder
    // gets its own named gap. Live shape:
    // partial/not_requested/null becomes
    // stopped/not_requested/false with the remainder named
    // (this shell twin keeps Disabled while proving the same
    // finished flag through final_drain).
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.mark_collected_finish_requested();
    assert!(
        !lane.joint_finish_disposition_required(),
        "the twin holds a not-latched lane"
    );
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    driver.escalate_joint_finish("joint finish settle bound reached");
    assert!(driver.seat().is_empty(), "the lane is held for exit");
    let summary = driver.semantic_summary();
    assert_eq!(
        summary.status,
        crate::inventory_semantics::SemanticCaptureStatus::Disabled,
        "the shell lane keeps its shape (live lanes report Stopped on the same flag)"
    );
    assert_eq!(
        summary.final_drain,
        Some(false),
        "the held lane finished instead of stalling with null"
    );
    let gaps: Vec<_> = driver
        .coordinator()
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "joint finish abandoned for exit")
        .collect();
    assert_eq!(gaps.len(), 1, "the remainder is named: {gaps:?}");
    assert!(
        gaps[0].reason.contains("remainder unstaged"),
        "the gap names the unmatched remainder: {}",
        gaps[0].reason
    );
}

/// A finish is given up while calls still stand in the event ring, once
/// because it was refused and once because its time ended. They count as
/// collected and as shed, and the report names them.
#[test]
fn a_forced_end_tells_the_calls_nobody_read() {
    for (refused, more) in [(true, false), (false, false), (false, true)] {
        take_warned_for_test();
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut io = WindDownIo::completing();
        io.unread.images = [((41, 1), 5), ((0, 0), 2)].into();
        io.unread.more = more;
        let mut lane = joint_lane(io, false);
        let counts = scripted_nonzero_stop_counts();
        lane.set_scripted_stop_counts_for_test(Some(counts));
        lane.mark_collected_finish_requested();
        if refused {
            lane.note_joint_finish_failure(
                crate::inventory_semantics::SemanticRefusal::ProviderStorage,
            );
        }
        assert_eq!(lane.joint_finish_disposition_required(), refused);
        driver.seat_mut().install(lane);
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        driver.escalate_joint_finish("joint finish settle bound reached");
        assert!(driver.seat().is_empty(), "the lane is held for exit");
        let told = take_warned_for_test();
        let collected = format!("collected {},", counts.collected_calls + 7);
        assert!(
            told.iter()
                .any(|line| line.contains(&collected) && line.contains(" shed 7,")),
            "{refused} {more}: {told:?}"
        );
        let registry = driver.coordinator_mut().registry_mut();
        registry.stage_settled_aggregates();
        registry.publish();
        let mut rows: Vec<_> = registry
            .settled_gaps_for_test()
            .iter()
            .filter(|gap| gap.subject == "calls missing from the key operations")
            .map(|gap| gap.reason.as_str())
            .collect();
        rows.sort_unstable();
        let mut expected = vec!["7 calls of unknown processes: the recording ended before they were read"];
        if more {
            expected.push("at least 7 calls: the recording ended before the last records were read");
        }
        assert_eq!(rows, expected);
    }
}

#[test]
fn disclose_prints_settlement_line_while_diagnostic_enabled() {
    // The diagnostic settlement line rides the stop disclosure
    // only while the toggle enabled recording; the format pins
    // the 1 ms-bucket cumulative shape the throughput campaign
    // scrapes. Default silence is pinned by every exact warned
    // assertion without it.
    take_warned_for_test();
    let mut coordinator = coordinator();
    coordinator.set_diagnostic_settlement_latency(true);
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    let counts = SemanticStopCounts {
        domain: crate::attach::capture::NativeDomainId::mint(),
        refusals: [0; 12],
        overflow_refusals: 0,
        collected: 5,
        joined: 5,
        shed: 0,
        lost: 0,
        bindings: 1,
        refused: 0,
        hook_misses: 0,
        eras: 0,
        instances: 0,
        admitted_reported: 0,
        admitted_attached: 0,
        marks_attempted: 0,
        marks_refused_dup: 0,
        marks_refused_cap: 0,
        admission_binding_miss: 0,
        birth_formed: 0,
        birth_cooled: 0,
        birth_oversized: 0,
        birth_stashed: 0,
        birth_merge_refused: 0,
    };
    disclose_semantic_stop(&counts, &mut coordinator, &mut warn);
    assert_eq!(
        take_warned_for_test(),
        vec![
            crate::inventory_semantics::semantic_stop_line(5, 0, 0, 0, 1, 0, 0, 0, 0, 5),
            "p11scope: settlement latency: samples=0 p50=- p99=- \
                 max=0ms overflow=0 unknown_ts=0 (1ms buckets, entry-based)"
                .to_string(),
        ]
    );
}

#[test]
fn stop_disclosure_drains_audit_voids_whose_completion_never_ran() {
    // The stop disclosure drains audit voids no completion ever
    // drained (an unfinished publication stood in front of them):
    // one counted scope gap per void, staged exactly once. A
    // mutant dropping the stop-time drain call records nothing.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let carried = crate::semantics_objects::journal::JointVoidCounts {
        break_dispose: 0,
        break_ingest: 0,
        void_audit: 1,
        void_resync: 0,
        seal_below_fence: 0,
        audit_fault_changed_chain: 0,
        audit_fault_changed_reread: 0,
        audit_h3_loss: 0,
        audit_discarded: 0,
        audit_malformed: 1,
        audit_counter_unprovable: 0,
        audit_fault_unreadable: 0,
        audit_resource_unavailable: 0,
        audit_fault_absorbed_chain: 0,
        audit_fault_absorbed_reread: 0,
        voids_ended_joint_feed: 0,
    };
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .carry_joint_void_counts(&carried);
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .is_empty(),
        "no completion drained before the stop"
    );
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    let counts = SemanticStopCounts {
        domain: crate::attach::capture::NativeDomainId::mint(),
        refusals: [0; 12],
        overflow_refusals: 0,
        collected: 0,
        joined: 0,
        shed: 0,
        lost: 0,
        bindings: 0,
        refused: 0,
        hook_misses: 0,
        eras: 0,
        instances: 0,
        admitted_reported: 0,
        admitted_attached: 0,
        marks_attempted: 0,
        marks_refused_dup: 0,
        marks_refused_cap: 0,
        admission_binding_miss: 0,
        birth_formed: 0,
        birth_cooled: 0,
        birth_oversized: 0,
        birth_stashed: 0,
        birth_merge_refused: 0,
    };
    disclose_semantic_stop(&counts, &mut coordinator, &mut warn);
    assert_eq!(
        coordinator.registry().staged_scope_gaps_for_test(),
        [(
            "Joint key operations unavailable; retained S1".to_string(),
            "joint_void_malformed_history_loss".to_string(),
        )],
        "the stop disclosure records the undrained void"
    );
    let _ = take_warned_for_test();
}

#[test]
fn hold_rediscloses_settlement_after_terminal_commit_applies_calls() {
    // The exit hold discloses the stop counts (with the
    // diagnostic settlement line) BEFORE the terminal abandon
    // commit; that commit can apply staged calls, whose
    // ENTRY-to-application samples land after the printed line.
    // The hold must re-emit the cumulative settlement summary
    // when the commit moved it, so the last settlement line
    // always carries the final applied count. The pre-staged
    // Joined call below commits during the hold's abandon
    // commit through the production stage/finalize/commit path
    // (the same path the live finish batch takes).
    use crate::attach::{BackendSelection, Scope};
    use crate::discovery::caller_registry::instance_input::admit_registration_from_coverage;
    use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
    use crate::discovery::engine::inventory_coordinator::semantics::{
        AttestedSubset, SemanticCallerBinding,
    };
    use crate::discovery::identity::PinnedObjectId;
    use crate::discovery::instances::{InstanceId, Route};
    use crate::inventory_semantics::{
        AttestedSemanticLane, LaneCoverage, SemanticBatch, SemanticRefusal,
    };
    use crate::semantic_capture::{Endpoint, RoutedCall, TickOutcome, TickReport};
    use p11scope_ebpf_common::instance::STAMP_VALID;
    use p11scope_ebpf_common::{Event, InstanceStamp, capture};
    use p11scope_manifest::identity::{inspect_file, mapping_file_key};
    use scopekit_heldfile::open_object;
    use p11scope_manifest::manifest::{
        Acquisition, FunctionRecord, Manifest, ObjectRecord, ProvenanceObject, Resolution, SCHEMA,
        SurfaceRecord, SurfaceSource, Version, WalkOutcome,
    };
    take_warned_for_test();
    let mut coordinator = coordinator();
    coordinator.set_diagnostic_settlement_latency(true);
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .expect("caller admits");
    // A pinned provider object: the call admission below proves
    // the provider module through the subset pins, so the lane
    // starts on a scripted subset carrying one real pin (the
    // manifest needs no function table: only pinning runs).
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/true", &provider).unwrap();
    let file = open_object(&provider).unwrap();
    let inspected = inspect_file(&file).unwrap();
    let mapping = mapping_file_key(&file).unwrap();
    let path = provider.to_str().unwrap().to_string();
    // The canonical 68-function table, all unresolved: pinning
    // only checks object identity, but validation requires the
    // full ordered table.
    let functions = match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION {
            major: 2,
            minor: 40,
        },
    }) {
        pkcs11_module::TableSet::Walk(spans) => spans
            .iter()
            .flat_map(|span| span.fields())
            .map(|field| FunctionRecord {
                name: field.name.into(),
                resolution: Resolution::NullPointer,
            })
            .collect(),
        _ => panic!("2.40 is a full standard table"),
    };
    let manifest = Manifest {
        schema: SCHEMA.into(),
        module_path: path.clone(),
        objects: vec![ObjectRecord {
            id: 0,
            path: path.clone(),
            identity: inspected.identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path,
            device_major: mapping.device_major,
            device_minor: mapping.device_minor,
            inode: mapping.inode,
            identity: inspected.identity,
        }],
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version {
                major: 2,
                minor: 40,
            }),
            walk: WalkOutcome::Full,
            functions,
        }],
        vendor_interfaces: Vec::new(),
        alias_groups: Vec::new(),
        selection_evidence: Default::default(),
        getters: Vec::new(),
    };
    let pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest).unwrap();
    assert!(pinning.stale.is_empty());
    let pin = pinning.pins.pinned().next().expect("one pin");
    assert_eq!(pin.id, PinnedObjectId(0), "the pin names object 0");
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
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
    let subset = AttestedSubset::scripted(
        crate::plan::AttachPlan::from_slots(vec![slot]),
        pinning.pins.clone(),
        std::collections::BTreeMap::from([(
            PinnedObjectId(0),
            std::collections::BTreeSet::from([0]),
        )]),
    );
    let mut lane = AttestedSemanticLane::start(subset, &Scope::Pid(pid), BackendSelection::Auto)
        .expect("pinned shell lane starts");
    lane.set_test_joint_frame(true);
    lane.set_test_joint_machine(true);
    assert!(lane.has_joint_frame(), "the seam marks a Joint lane");
    let detailed = lane.domain();
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/stub-provider.so".into(),
            key: module.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("f2-twin".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        60,
    );
    coordinator.commit_batch(false).unwrap();
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 1,
    };
    coordinator
        .semantic_bindings_mut()
        .insert_for_test(SemanticCallerBinding::scripted(
            caller,
            module.clone(),
            detailed,
            image,
            Arc::new(PidPin::test_proc_only(pid)),
        ))
        .unwrap();
    let endpoint = Endpoint {
        object: PinnedObjectId(0),
        file_slot: 0,
        offset: 0x1200,
    };
    // A tests-only reference id: admission only requires the
    // coverage to list it (production ids come from the router).
    let r0 = InstanceId::from_raw(1);
    let coverage = LaneCoverage::scripted(detailed, image, endpoint, vec![r0]);
    let input = {
        let binding = coordinator.semantic_bindings().get(caller).unwrap();
        admit_registration_from_coverage(&coverage, binding, lane.subset(), r0, 100, None)
            .expect("scripted coverage registers")
    };
    coordinator.registry_mut().note_instance(input);
    coordinator.commit_batch(false).unwrap();
    let stamp = InstanceStamp {
        epoch: 1,
        file_slot_plus1: 1,
        flags: STAMP_VALID,
        ..InstanceStamp::default()
    };
    let routed = RoutedCall::scripted(
        detailed,
        crate::events::DecodedEventRecord {
            joint_resource: None,
            base: crate::semantic_capture::event_record_with_routing(
                Event {
                    slot: 0,
                    session: 7,
                    mechanism: 0x000d,
                    capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
                    rv: 0,
                    ts_ns: 110,
                    image,
                    ..Default::default()
                },
                stamp,
                0x2200,
            ),
            object: None,
        },
        Route::Joined(r0),
        Some(endpoint),
        Some(1),
    );
    let batch = SemanticBatch::from_tick_report(
        detailed,
        TickReport::scripted(vec![TickOutcome::Call(routed)], Vec::new()),
        Vec::new(),
        130,
    )
    .unwrap();
    coordinator.stage_semantic_batch(batch);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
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
    // Non-vacuity: the terminal commit applied the staged call
    // through the probe (api_returns and the sample share the
    // post-refusal population).
    let final_summary = coordinator
        .settlement_latency_summary()
        .expect("diagnostic still enabled");
    assert_eq!(
        final_summary.samples, 1,
        "the staged call applied during the hold"
    );
    let warned = take_warned_for_test();
    let settlement: Vec<&str> = warned
        .iter()
        .filter(|line| line.contains("settlement latency"))
        .map(String::as_str)
        .collect();
    assert!(
        !settlement.is_empty(),
        "the hold discloses a settlement line: {warned:?}"
    );
    let expected = format!("samples={} ", final_summary.samples);
    assert!(
        settlement
            .last()
            .is_some_and(|line| line.contains(&expected)),
        "the last settlement line carries the post-commit {expected:?}: {settlement:?}"
    );
}

#[test]
fn clean_hold_prints_exactly_one_settlement_line() {
    // The negative twin of the re-disclosure above: a held lane
    // whose terminal commit applies nothing prints the diagnostic
    // settlement line once, beside its one stop line.
    take_warned_for_test();
    let io = WindDownIo::completing();
    let mut lane = joint_lane(io, false);
    lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    let mut coordinator = coordinator();
    coordinator.set_diagnostic_settlement_latency(true);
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
    let summary = coordinator
        .settlement_latency_summary()
        .expect("diagnostic enabled");
    assert_eq!(summary.samples, 0, "nothing applied during the hold");
    let warned = take_warned_for_test();
    let settlement = warned
        .iter()
        .filter(|line| line.contains("settlement latency"))
        .count();
    let stop = warned
        .iter()
        .filter(|line| line.starts_with("p11scope: semantic calls:"))
        .count();
    assert_eq!(settlement, 1, "one settlement line: {warned:?}");
    assert_eq!(stop, 1, "one stop line: {warned:?}");
}

#[test]
fn latched_abandon_hold_discloses_ring_loss_on_its_stop_line() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A latched Joint lane held for exit: the abandon commit
    // runs and publishes, but the hold polls the ring-loss
    // counter before it reads the stop counts, so the stop line
    // carries the loss instead of missing it.
    let mut io = WindDownIo::completing();
    io.ring_loss = std::collections::VecDeque::from([9]);
    let mut lane = joint_lane(io, false);
    lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
    lane.note_shed_calls(7);
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    let mut coordinator = coordinator();
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let (error, summary) = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        error, "joint finish disposition required",
        "a latched hold keeps the disposition reason"
    );
    assert_eq!(
        (summary.unrouted_returns, summary.events_lost),
        (0, 9),
        "the hold returns the post-commit counts"
    );
    let gaps: Vec<_> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "native capture events lost")
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "the abandon commit publishes the loss gap: {gaps:?}"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![crate::inventory_semantics::semantic_stop_line(68, 0, 7, 9, 0, 12, 0, 0, 0, 5)],
        "the stop line carries the hold-polled loss"
    );
}

#[test]
fn held_tripped_finish_names_wedge_on_stderr() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A lane whose finish tripped the no-progress bound names the
    // wedge on stderr when the exit hold takes it: the wedged
    // publication stands in front of the commit, so the staged gap
    // cannot commit, and the hold's warning is the user-visible
    // name. The untripped control discloses only its stop line.
    let scripted_lane = || {
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
        lane.note_shed_calls(7);
        lane
    };
    let mut coordinator = coordinator();
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    // Clear the posed trip even if an assertion panics: the
    // override is thread-local and must not leak into the next
    // test on this thread.
    struct ClearPosedTrip;
    impl Drop for ClearPosedTrip {
        fn drop(&mut self) {
            crate::inventory_semantics::AttestedSemanticLane::pose_no_progress_trip_for_test(None);
        }
    }
    let _clear = ClearPosedTrip;
    // Substituted lanes carry no live machine to trip, so the
    // trip is posed (like the lane's `scripted_*` seams stage
    // machine behavior); the hold still reads it through the
    // production accessor.
    crate::inventory_semantics::AttestedSemanticLane::pose_no_progress_trip_for_test(Some((
        612,
        std::time::Duration::from_secs(6),
    )));
    let staged = scripted_lane()
        .joint_finish_no_progress_trip()
        .expect("the posed trip is observable");
    assert_eq!(staged.polls, 612, "the posed poll count is observable");
    assert_eq!(
        staged.stalled,
        std::time::Duration::from_secs(6),
        "the posed stall duration is observable"
    );
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "tripped",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        take_warned_for_test(),
        vec![
            "joint finish made no progress for 6s across 612 polls; \
                 the lane is held for exit"
                .to_string(),
            expected_stop_line(),
        ],
        "the hold names the wedge before the stop line"
    );
    crate::inventory_semantics::AttestedSemanticLane::pose_no_progress_trip_for_test(None);
    assert_eq!(
        scripted_lane().joint_finish_no_progress_trip(),
        None,
        "clearing the pose records no trip"
    );
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "untripped",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the untripped hold discloses only its stop line"
    );
}

/// The exit hold notes the watchdog trip on the coordinator (so
/// staged calls left unsealed count once as
/// `watchdog_no_progress`) on each trip arm: the finish wedge,
/// the running-audit trip, both, and never without a trip.
/// Deleting either hold call site fails its arm here.
#[test]
fn hold_joint_lane_for_exit_notes_the_watchdog_on_each_trip_arm() {
    use crate::inventory_semantics::AttestedSemanticLane;
    struct ClearPosedTrips;
    impl Drop for ClearPosedTrips {
        fn drop(&mut self) {
            AttestedSemanticLane::pose_no_progress_trip_for_test(None);
            AttestedSemanticLane::pose_audit_no_progress_trip_for_test(None);
        }
    }
    let _clear = ClearPosedTrips;
    let trip = Some((9, std::time::Duration::from_secs(4)));
    for (finish, audit, want) in [
        (false, false, 0),
        (true, false, 1),
        (false, true, 1),
        (true, true, 2),
    ] {
        AttestedSemanticLane::pose_no_progress_trip_for_test(finish.then_some(trip).flatten());
        AttestedSemanticLane::pose_audit_no_progress_trip_for_test(audit.then_some(trip).flatten());
        let mut coordinator = coordinator();
        let mut display = None;
        let mut warn = WarnSink {
            display: &mut display,
        };
        let _ = ClassicDriver::hold_joint_lane_for_exit(
            joint_lane(WindDownIo::completing(), false),
            &mut coordinator,
            "watchdog arm",
            "joint finish abandoned for exit",
            &mut warn,
            None,
        );
        assert_eq!(
            coordinator.joint_watchdog_notes_for_test(),
            want,
            "finish trip {finish}, audit trip {audit}: watchdog notes"
        );
        let _ = take_warned_for_test();
    }
}

/// The exit hold types its error: `overload` on each trip arm (the
/// finish wedge, the running-audit trip, both) and never without a
/// trip; the first kept error records that cause on the coordinator
/// and a later hold changes neither.
#[test]
fn hold_joint_lane_for_exit_types_overload_on_each_trip_arm() {
    use crate::inventory_semantics::AttestedSemanticLane;
    struct ClearPosedTrips;
    impl Drop for ClearPosedTrips {
        fn drop(&mut self) {
            AttestedSemanticLane::pose_no_progress_trip_for_test(None);
            AttestedSemanticLane::pose_audit_no_progress_trip_for_test(None);
        }
    }
    let _clear = ClearPosedTrips;
    let trip = Some((9, std::time::Duration::from_secs(4)));
    let hold = |finish: bool, audit: bool, coordinator: &mut InventoryCoordinator<_>| {
        AttestedSemanticLane::pose_no_progress_trip_for_test(finish.then_some(trip).flatten());
        AttestedSemanticLane::pose_audit_no_progress_trip_for_test(audit.then_some(trip).flatten());
        let mut display = None;
        let mut warn = WarnSink {
            display: &mut display,
        };
        let (held, _) = ClassicDriver::hold_joint_lane_for_exit(
            joint_lane(WindDownIo::completing(), false),
            coordinator,
            "watchdog arm",
            "joint finish abandoned for exit",
            &mut warn,
            None,
        );
        let _ = take_warned_for_test();
        held
    };
    for (finish, audit, want) in [
        (false, false, false),
        (true, false, true),
        (false, true, true),
        (true, true, true),
    ] {
        let mut coordinator = coordinator();
        let held = hold(finish, audit, &mut coordinator);
        assert_eq!(
            held.overload, want,
            "finish trip {finish}, audit trip {audit}: typed overload"
        );
        let mut first = FirstJointError::default();
        first.keep(&mut coordinator, held.clone());
        assert_eq!(first.get(), Some(held.error.as_str()));
        assert_eq!(coordinator.joint_first_overload(), want);
        let later = hold(!finish, !audit, &mut coordinator);
        first.keep(&mut coordinator, later);
        assert_eq!(
            (first.get(), coordinator.joint_first_overload()),
            (Some(held.error.as_str()), want),
            "a later hold keeps the first error and its cause"
        );
    }
}

/// The time of a finish ends in the same poll in which something inside it was
/// refused. That is a fault of ours and not a busy machine, so the run fails
/// although its report has calls. Without the refusal it does not.
#[test]
fn a_finish_refused_as_its_time_ends_fails_the_run() {
    use crate::inventory_semantics::{AttestedSemanticLane, SemanticRefusal};
    for refused in [true, false] {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
        if refused {
            lane.note_joint_finish_failure(SemanticRefusal::Unavailable);
            AttestedSemanticLane::pose_joint_disposition_reason_for_test(Some(
                SemanticRefusal::Unavailable,
            ));
        }
        driver.stop_mut().request();
        driver.seat_mut().install(lane);
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        driver.escalate_joint_finish(SETTLE_BOUND_REACHED);
        AttestedSemanticLane::pose_joint_disposition_reason_for_test(None);
        let failed = driver.fold_retained_joint_error(None);
        assert_eq!(
            failed.map(|error| error.to_string()).as_deref(),
            refused.then_some(SemanticRefusal::Unavailable.code()),
            "refused: {refused}"
        );
    }
    let _ = take_warned_for_test();
}

/// The last commits of a hold can still shed calls. The closing line then has
/// all its numbers from after them, and never a smaller one than before.
#[test]
fn the_closing_line_follows_the_last_commits() {
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    let mut scripted = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(scripted));
    lane.note_shed_calls(7);
    let mut counts = SemanticStopCounts::read(&mut lane, &mut coordinator);
    let before = (counts.collected, counts.joined, counts.shed, counts.lost);
    scripted.collected_calls += 4;
    scripted.joined_calls += 1;
    lane.set_scripted_stop_counts_for_test(Some(scripted));
    lane.note_shed_calls(3);
    lane.note_events_ring_loss(2);
    counts.follow_last_commits(&lane);
    let after = (before.0 + 4, before.1 + 1, before.2 + 3, before.3 + 2);
    let shown =
        |counts: &SemanticStopCounts| (counts.collected, counts.joined, counts.shed, counts.lost);
    assert_eq!(shown(&counts), after);
    lane.set_scripted_stop_counts_for_test(None);
    counts.follow_last_commits(&lane);
    assert_eq!(shown(&counts), after);
}
