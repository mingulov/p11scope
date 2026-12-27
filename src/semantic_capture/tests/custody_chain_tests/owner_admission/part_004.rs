
#[test]
fn owner_admission_bound_scope_after_a_refusal_separates_loss_episodes() {
    let mut scene = AdmissionScene::new(Selection::Cgroup);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let pid = scene.child.id();
    let membership = scene.dir.path().join("cgroup.procs");
    for _ in 0..3 {
        scene.pass();
    }
    scene.assert_admitted();
    let original = scene
        .coordinator
        .semantic_bindings()
        .get(scene.caller())
        .unwrap()
        .pin();
    // Already-bound providers are re-proved on later passes. Count the
    // receipts caused by this loss episode, independently of setup refreshes.
    let accepted_before_loss = scene.h0.0.borrow().accepted;
    assert!(accepted_before_loss > 0);
    let collected = scene.collect();
    std::fs::write(&membership, "").unwrap();
    scene.apply(collected);
    assert_eq!(scene.h0.0.borrow().accepted, accepted_before_loss + 1);
    let accepted_after_loss = scene.h0.0.borrow().accepted;
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 1);
    assert!(
        !scene
            .coordinator
            .semantic_bindings()
            .get(scene.caller())
            .unwrap()
            .scope_current()
    );
    for _ in 0..2 {
        scene.pass();
    }
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 1);
    assert_eq!(scene.h0.0.borrow().accepted, accepted_after_loss);

    std::fs::write(&membership, format!("{pid}\n")).unwrap();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(|owned| {
        // A mapping change refuses this receipt without ending H0; a later
        // actual refresh reads the new epoch.
        owned.io.held.script.local += 1;
    }));
    for _ in 0..3 {
        scene.pass();
        if scene.h0.0.borrow().accepted > accepted_after_loss {
            break;
        }
    }
    assert_eq!(scene.h0.0.borrow().accepted, accepted_after_loss + 1);
    let accepted_after_refusal = scene.h0.0.borrow().accepted;
    assert_eq!(
        scene.h0.0.borrow().last_validation_refusal,
        Some(CurrentReceiptRefusal::Epoch)
    );
    assert_eq!(scene.coordinator.semantic_bindings().len(), 1);
    assert!(
        !scene
            .coordinator
            .semantic_bindings()
            .get(scene.caller())
            .unwrap()
            .scope_current(),
        "a fresh scope proof alone cannot restore positive provider permission"
    );
    assert!(
        scene
            .coordinator
            .registry()
            .instances()
            .all(|instance| instance.state
                != crate::discovery::caller_registry::instance_input::InstanceLifecycle::Observed)
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "semantic admission refused"
                && gap.reason == "provider_instance_unproven:admission_validation"
        }),
        "owner refusal is reached only after the exact scope/custody guard passed"
    );
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 1);
    assert!(Arc::ptr_eq(
        &original,
        scene.h0.0.borrow().last_effective.as_ref().unwrap()
    ));

    let unread = Rc::new(RefCell::new(None));
    let delayed = unread.clone();
    let leave = membership.clone();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        assert_eq!(owned.io.held.script.last_health.fault, 1);
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
        owned.io.held.enqueue(pid, 0, "C_Sign", 0, 0);
        *delayed.borrow_mut() = Some(std::mem::take(&mut owned.io.held.script.records));
        std::fs::write(leave, "").unwrap();
    }));
    scene.pass();
    assert_eq!(scene.h0.0.borrow().accepted, accepted_after_refusal + 1);
    assert_eq!(scene.coordinator.semantic_bindings().len(), 1);
    assert_eq!(unread.borrow().as_ref().unwrap().len(), 2);
    let after_second_loss = scene.h0.0.borrow().capture.continuity_cuts();
    for _ in 0..2 {
        scene.pass();
    }
    assert_eq!(
        scene.h0.0.borrow().capture.continuity_cuts(),
        after_second_loss,
        "repeated absence must not invent another loss episode"
    );

    std::fs::write(&membership, format!("{pid}\n")).unwrap();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        owned.io.held.script.records = unread.borrow_mut().take().unwrap();
    }));
    for _ in 0..3 {
        scene.pass();
    }
    assert!(
        scene
            .coordinator
            .semantic_bindings()
            .get(scene.caller())
            .unwrap()
            .scope_current()
    );
    assert_eq!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|row| row.semantics.as_ref())
            .map(|reducer| reducer.completed())
            .sum::<u64>(),
        0,
        "the second genuine scope loss must fence unchanged unread fault-1 calls"
    );
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 2);

    assert_eq!(scene.refresh_direct().0, vec![image(7)]);
    {
        let mut owned = scene.h0.0.borrow_mut();
        assert_eq!(owned.io.held.script.last_health.fault, 2);
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
        owned.io.held.enqueue(pid, 0, "C_Sign", 0, 0);
    }
    scene.pass();
    assert_eq!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|row| row.semantics.as_ref())
            .map(|reducer| reducer.completed())
            .sum::<u64>(),
        1,
        "a fresh real fault-2 receipt recovers useful work"
    );
    assert!(Arc::ptr_eq(
        &original,
        &scene
            .coordinator
            .semantic_bindings()
            .get(scene.caller())
            .unwrap()
            .pin()
    ));
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 2);
}

#[test]
fn owner_terminal_real_worker_control_waits_for_the_original_close() {
    let file = Arc::new(tempfile::tempfile().unwrap());
    let (mut terminal, mut control) = TerminalCloseFixture::new(file);
    terminal.begin();
    control
        .entered
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    let progress = terminal.worker.as_ref().unwrap().progress();
    assert_eq!(
        (progress.attempted, progress.released, progress.remaining),
        (1, 0, 0)
    );
    terminal.settle(&mut control);
}

#[test]
fn owner_terminal_driver_begins_detailed_closes_before_native_retirement() {
    let mut scene = AdmissionScene::new(Selection::Pid);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let pid = scene.child.id();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    }));
    for _ in 0..3 {
        scene.pass();
    }
    scene.assert_admitted();
    assert!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .any(|row| {
                row.semantics
                    .as_ref()
                    .is_some_and(|semantics| semantics.has_live_operations())
            })
    );
    let original = scene
        .h0
        .0
        .borrow()
        .io
        .retained_attachment(0)
        .unwrap()
        .retirement_lease();
    let (terminal, mut control) = TerminalCloseFixture::new(original);
    scene.h0.0.borrow_mut().terminal = Some(terminal);
    assert_eq!(scene.refresh_direct().0, vec![image(7)]);
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .held
        .enqueue(pid, 0, "C_Sign", 0, 0);
    scene.lane = Some(crate::inventory::classic_semantic_stop_for_test(
        &mut scene.coordinator,
        scene.lane.take().unwrap(),
    ));
    assert!(scene.h0.0.borrow().capture.stop.stopped);
    assert_eq!(scene.coordinator.registry().instances().count(), 1);
    assert_eq!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|row| row.semantics.as_ref())
            .map(|reducer| reducer.completed())
            .sum::<u64>(),
        1,
        "the real terminal drain publishes the queued last return before H0 Finish"
    );
    assert!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|row| row.reasons.contains(&InstanceReason::CaptureStopped))
    );
    assert!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|row| {
                row.semantics
                    .as_ref()
                    .is_none_or(|semantics| !semantics.has_live_operations())
            })
    );
    assert!(scene.lane.as_ref().unwrap().staged_semantic_age().is_none());

    // This hook returns before the real caller starts NativeLane::stop. The
    // Detailed kernel close must already be running, with its owner retained.
    let entered_before_native = control
        .entered
        .recv_timeout(Duration::from_millis(500))
        .is_ok();
    let mut owned = scene.h0.0.borrow_mut();
    let terminal = owned.terminal.as_mut().unwrap();
    let begins_before_native = terminal.begins;
    if !entered_before_native {
        // Release/join even on a regression; the assertion never strands a
        // real gated worker merely because production failed to start it.
        terminal.begin();
        control
            .entered
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        terminal.settle(&mut control);
    }
    drop(owned);
    if entered_before_native {
        control.release.take().unwrap().send(()).unwrap();
        scene
            .lane
            .take()
            .unwrap()
            .finish_owned_terminal_cleanup(&|| false, &mut Vec::new())
            .unwrap();
        assert!(
            scene
                .h0
                .0
                .borrow()
                .terminal
                .as_ref()
                .unwrap()
                .worker
                .is_none()
        );
    }
    assert!(
        entered_before_native,
        "Detailed close must begin after real H0 Finish publication, before Inventory retirement"
    );
    assert_eq!(
        begins_before_native, 1,
        "the post-retirement safety hook must not resubmit"
    );
}

#[test]
fn owner_terminal_failed_publication_does_not_start_or_claim_early_retirement() {
    let mut scene = AdmissionScene::new(Selection::Pid);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let pid = scene.child.id();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    }));
    for _ in 0..3 {
        scene.pass();
    }
    scene.assert_admitted();
    let original = scene
        .h0
        .0
        .borrow()
        .io
        .retained_attachment(0)
        .unwrap()
        .retirement_lease();
    let (terminal, mut control) = TerminalCloseFixture::new(original);
    scene.h0.0.borrow_mut().terminal = Some(terminal);
    scene.lane = Some(
        crate::inventory::classic_semantic_stop_refusing_publication_for_test(
            &mut scene.coordinator,
            scene.lane.take().unwrap(),
        ),
    );
    assert!(
        scene.h0.0.borrow().capture.stop.stopped,
        "real H0 stopped before the injected publication refusal"
    );
    assert!(scene.lane.as_ref().unwrap().staged_semantic_age().is_some());
    assert!(!scene.h0.0.borrow().terminal_published);
    assert_eq!(scene.h0.0.borrow().terminal.as_ref().unwrap().begins, 0);
    assert!(control.entered.try_recv().is_err());
    assert!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|row| !row.reasons.contains(&InstanceReason::CaptureStopped))
    );
    // The command still owns this complete envelope after a refused Finish.
    // Explicit negative cleanup after outputs may start and settle it, without
    // retroactively publishing the missing Finish or granting any semantics.
    control.release.take().unwrap().send(()).unwrap();
    scene
        .lane
        .take()
        .unwrap()
        .finish_owned_terminal_cleanup(&|| false, &mut Vec::new())
        .unwrap();
    assert!(
        scene
            .h0
            .0
            .borrow()
            .terminal
            .as_ref()
            .unwrap()
            .worker
            .is_none()
    );
    assert!(!scene.h0.0.borrow().terminal_published);
}

/// The first drain of the product's event ring with these calls of the
/// scene's program in it, and the binding step after it.
fn drain_calls(scene: &mut AdmissionScene, called: &[ImageIdentity]) {
    use crate::attach::SessionDrainProducers;
    use crate::events::{EventDrain, ScriptedRecords, record_bytes};
    use crate::semantics_objects::journal::joint_driver::{
        RawJointQuantum, decoded_record_for_test,
    };
    struct NoFault;
    impl crate::semantics_objects::journal::FaultEpoch for NoFault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let events = crate::events::EventsDomain::test_standin(0xC9);
    let slot = scene.h0.0.borrow().io.held.slot(0, "C_SignInit");
    let records = called.iter().map(|image| {
        let (cookie, exec) = (image.task_cookie, image.exec_id);
        record_bytes(&decoded_record_for_test(scene.child.id(), cookie, exec, slot, now_ns()).base)
    });
    let mut drain =
        EventDrain::over_domain(ScriptedRecords::records(records, 4), events.clone());
    let lane = scene.lane.as_mut().unwrap();
    let producers = SessionDrainProducers::test_pair(lane.domain(), events);
    let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
    let mut raw = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        4,
        None,
        &NoFault,
        &producers,
        |bytes| pool.reserve(bytes),
        scene.coordinator.joint_capture_mut().adapter_mut(),
    )
    .unwrap();
    crate::inventory_semantics::bind_semantic_callers_inner(
        &mut scene.coordinator,
        lane,
        Some((&mut raw, &producers)),
    );
}

fn refusals(scene: &mut AdmissionScene) -> Vec<String> {
    scene.coordinator.registry_mut().publish();
    (scene.coordinator.registry().gaps().iter())
        .filter(|gap| gap.subject == "semantic admission refused")
        .map(|gap| gap.reason.clone())
        .collect()
}

#[test]
#[ignore = "privileged: a call of a cgroup program binds it, the maps proof needs map_files"]
fn privileged_owner_admission_cgroup_binds_at_the_first_recorded_call() {
    let called = |calls: &[ImageIdentity]| {
        let mut scene = AdmissionScene::new(Selection::Cgroup);
        scene.prepare_without_cookie();
        scene.observe_entry();
        let before = refusals(&mut scene);
        drain_calls(&mut scene, calls);
        (scene, before)
    };
    let (mut scene, before) = called(&[]);
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
    assert_eq!(refusals(&mut scene), before, "nobody called, nobody is refused");

    let (mut scene, _) = called(&[image(8)]);
    let bound = scene.coordinator.semantic_bindings().len();
    assert_eq!(bound, 0, "the call of another image proves nothing");
    scene.pass();
    let binding = scene.coordinator.semantic_bindings().get(scene.caller());
    assert!(binding.unwrap().scope_current());
    let cuts = scene.h0.0.borrow().capture.continuity_cuts();
    assert_eq!(cuts, 0, "and it is no loss either");

    let (mut scene, _) = called(&[image(7)]);
    let binding = scene.coordinator.semantic_bindings().get(scene.caller());
    assert!(binding.unwrap().scope_current());
    std::fs::write(scene.dir.path().join("cgroup.procs"), "").unwrap();
    scene.pass();
    let binding = scene.coordinator.semantic_bindings().get(scene.caller());
    assert!(!binding.unwrap().scope_current(), "it left the cgroup");
}

#[test]
#[ignore = "privileged: a call from before a cgroup program left, the maps proof needs map_files"]
fn privileged_owner_admission_cgroup_call_from_before_a_known_leave_binds_nobody() {
    let mut scene = AdmissionScene::new(Selection::Cgroup);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let members = scene.dir.path().join("cgroup.procs");
    let listed = std::fs::read(&members).unwrap();
    // It leaves while a pass looks at it, before anything bound it.
    let collected = scene.collect();
    std::fs::write(&members, "").unwrap();
    scene.apply(collected);
    drain_calls(&mut scene, &[image(7)]);
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
    // Passes that see it in the cgroup again do.
    std::fs::write(&members, listed).unwrap();
    for _ in 0..3 {
        scene.pass();
    }
    let binding = scene.coordinator.semantic_bindings().get(scene.caller());
    assert!(binding.unwrap().scope_current());
}

/// Six passes that each scan one of the scene's program and `other`: its key
/// history has to stay whole.
fn six_passes_with(scene: &mut AdmissionScene, other: &OwnedStoppedChild) {
    let members = format!("{}\n{}\n", scene.child.id(), other.id());
    std::fs::write(scene.dir.path().join("cgroup.procs"), members).unwrap();
    scene.scan_limit = Some(1);
    let mut waited = 0;
    for _ in 0..6 {
        let collected = scene.collect();
        let CollectedPass::Cgroup(Ok(collection)) = &collected else {
            panic!("a genuine owned Cgroup collection is required");
        };
        waited += usize::from(!collection.taken().contains(&scene.child.id()));
        scene.apply(collected);
        let binding = scene.coordinator.semantic_bindings().get(scene.caller());
        assert!(binding.unwrap().scope_current(), "after {waited} waits");
    }
    assert!(waited >= 2, "it had to wait for the other: {waited}");
    assert_eq!(
        scene.h0.0.borrow().capture.continuity_cuts(),
        0,
        "waiting loses nothing"
    );
}

fn copy_of_the_provider(scene: &AdmissionScene) -> std::path::PathBuf {
    let library = scene.dir.path().join("other-provider.so");
    let mut bytes = std::fs::read(scene.dir.path().join("scoped-provider.so")).unwrap();
    bytes.push(0);
    std::fs::write(&library, bytes).unwrap();
    library
}

#[test]
fn owner_admission_cgroup_member_that_waits_for_its_turn_keeps_its_scope() {
    use crate::discovery::engine::inventory_coordinator::tests::spawn_cgroup_provider_child;

    let mut scene = AdmissionScene::new(Selection::Cgroup);
    scene.prepare_without_cookie();
    scene.observe_entry();
    scene.pass();
    scene.assert_admitted();
    let library = copy_of_the_provider(&scene);
    let other = spawn_cgroup_provider_child(scene.dir.path(), &library, "ready-other");
    six_passes_with(&mut scene, &other);
}

/// The scan of the other program shows one of the two libraries of the
/// scene's program, and says nothing about the second.
#[test]
#[ignore = "privileged: a cgroup member attributed by exact maps identity, needs map_files"]
fn privileged_owner_admission_cgroup_member_matched_by_its_maps_keeps_its_history() {
    use crate::discovery::caller_registry::MappingState;
    use crate::discovery::engine::inventory_coordinator::tests::{
        spawn_cgroup_provider_child, spawn_cgroup_providers_child,
    };

    let mut scene = AdmissionScene::new(Selection::Cgroup);
    let dir = scene.dir.path().to_path_buf();
    let shared = dir.join("scoped-provider.so");
    let libraries = [shared.clone(), copy_of_the_provider(&scene)];
    scene.child =
        spawn_cgroup_providers_child(&dir, &[&libraries[0], &libraries[1]], "ready-both");
    std::fs::write(dir.join("cgroup.procs"), format!("{}\n", scene.child.id())).unwrap();
    scene.coordinator = InventoryCoordinator::new(
        scene.scope.clone(),
        HookRegistry::builtin(),
        libraries.to_vec(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    scene.prepare_without_cookie();
    scene.observe_entry();
    scene.pass();
    let other = spawn_cgroup_provider_child(&dir, &shared, "ready-other");
    six_passes_with(&mut scene, &other);
    let edges: Vec<_> = (scene.coordinator.registry().edges_of(scene.caller()))
        .map(|edge| edge.mapping)
        .collect();
    assert_eq!(edges, [MappingState::Mapped; 2]);
}

/// 141 processes, 128 in a pass.
#[test]
fn owner_admission_cgroup_member_outside_of_the_part_keeps_its_history_until_it_leaves() {
    use crate::discovery::engine::inventory_coordinator::tests::Sleepers;

    let mut scene = AdmissionScene::new(Selection::Cgroup);
    scene.prepare_without_cookie();
    scene.observe_entry();
    scene.pass();
    scene.assert_admitted();
    let sleepers = Sleepers::new(140);
    let members = scene.dir.path().join("cgroup.procs");
    let listed = format!("{}{}\n", sleepers.listed(), scene.child.id());
    std::fs::write(&members, listed).unwrap();
    let pass = |scene: &mut AdmissionScene| {
        scene.coordinator.hold_no_library_for_test();
        let collected = scene.collect();
        let CollectedPass::Cgroup(Ok(collection)) = &collected else {
            panic!("a genuine owned Cgroup collection is required");
        };
        let inside = (collection.member_pids()).any(|pid| pid == scene.child.id());
        scene.apply(collected);
        let binding = scene.coordinator.semantic_bindings().get(scene.caller());
        (inside, binding.unwrap().scope_current())
    };
    for turn in 0..6 {
        assert_eq!(pass(&mut scene), (turn % 2 == 1, true), "pass {turn}");
    }
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 0);
    // It leaves between two rounds. The next pass does not have its part, and
    // reads the list from the start: one changed under a walk fails the pass.
    std::fs::write(&members, sleepers.listed()).unwrap();
    assert_eq!(pass(&mut scene), (false, false));
}

/// Another program of the same pass ends or is moved, in a small cgroup and
/// in one of 142 processes.
#[test]
fn owner_admission_cgroup_member_keeps_its_scope_when_another_goes_away_during_a_pass() {
    use crate::discovery::engine::inventory_coordinator::tests::Sleepers;

    for more in [0, 140] {
        for ends in [true, false] {
            let mut scene = AdmissionScene::new(Selection::Cgroup);
            scene.prepare_without_cookie();
            scene.observe_entry();
            scene.pass();
            scene.assert_admitted();
            let list = scene.dir.path().join("cgroup.procs");
            let (other, sleepers) = (Sleepers::new(1), Sleepers::new(more));
            // It is one of the last part, so that the list does not change
            // under a walk: a real one has no time of change.
            let stay = format!("{}\n{}", scene.child.id(), sleepers.listed());
            std::fs::write(&list, format!("{stay}{}", other.listed())).unwrap();
            for _ in 0..3 {
                scene.pass();
            }
            let collected = scene.collect();
            let CollectedPass::Cgroup(Ok(collection)) = &collected else {
                panic!("a cgroup collection is required");
            };
            let gone = other.listed();
            assert!((collection.member_pids()).any(|pid| gone == format!("{pid}\n")));
            if ends {
                drop(other);
            }
            std::fs::write(&list, &stay).unwrap();
            scene.apply(collected);
            for _ in 0..3 {
                let binding = scene.coordinator.semantic_bindings().get(scene.caller());
                assert!(binding.unwrap().scope_current(), "{more} more, ends {ends}");
                scene.pass();
            }
            assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 0);
        }
    }
}
