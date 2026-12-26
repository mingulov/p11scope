
/// Final Idle work uses a real new Raw on the SAME cursor, accounts for both
/// rings/FIFO/Engine backlog, and refuses a genuine post-Q producer movement.
#[test]
fn joint_machine_collected_finish_idle_uses_same_cursor_q() {
    let child = OwnedStoppedChild::new();
    let exited_pid = child.id();
    drop(child); // Reap this separate owned subject; the active semantic owner remains live.
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.enable_finish_fixture(vec![
        finish_discovery_bytes(exited_pid, 100),
        finish_discovery_bytes(exited_pid, 101),
        finish_discovery_bytes(exited_pid, 102),
    ]);
    // The first ORIGINAL record reaches the Engine's real ingestion path in
    // an exhausted live frame. That path retains it in pending_discovery_records
    // without dispatch. A vanished queue alone is not a processing oracle.
    let mut engine_input = None;
    {
        let finish = fixture.finish.as_mut().unwrap();
        let drain = finish.observer.discovery_drain_mut();
        let bound = crate::events::discovery_drain_positions(drain).producer;
        crate::events::poll_discovery_to_position(drain, bound, Some(1), |item| {
            let crate::events::DiscoveryItem::Record(record) = item else {
                panic!("the owned child's original DISCOVERY input decodes");
            };
            assert!(engine_input.replace(record).is_none());
            std::ops::ControlFlow::Continue(())
        })
        .unwrap();
    }
    let record = engine_input.unwrap();
    assert_eq!(record.hook_ts_ns, 100);
    assert_eq!(record.pid_tgid >> 32, u64::from(exited_pid));
    assert_eq!(
        record.kind,
        p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_finish_exit_subject_for_test(exited_pid, 100),
        (true, false, false),
        "System scope admits generations, but this separate subject has no matched Engine view or covering admission"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_defer_finish_discovery_for_test(record)
        .unwrap();
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_collected_finish_discovery_head_for_test(),
        Some((
            exited_pid,
            100,
            p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT
        )),
        "actual exhausted-frame ingestion retains this original at the Engine head"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_collected_finish_discovery_backlog(0)
            .0,
        1
    );
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_unmatched_finish_exit_for_test(exited_pid, 100)
    );
    // Move one actual decoded item into the existing Session FIFO before Q.
    // Its credit and bytes remain held; the ring retains the third item.
    {
        let FinishMachineFixture {
            observer, staged, ..
        } = fixture.finish.as_mut().unwrap();
        let drain = observer.discovery_drain_mut();
        let bound = crate::events::discovery_drain_positions(drain).producer;
        crate::events::poll_discovery_to_position(drain, bound, Some(1), |item| {
            let mut original = Some(item);
            let staged_outcome = staged.stage(1, crate::attach::DiscoveryStage::CAPACITY, || {
                original.take()
            });
            assert_eq!(staged_outcome.staged, 1);
            std::ops::ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!(staged.len(), 1);
        assert_eq!(observer.discovery_remaining(), 1);
    }
    let cursor = fixture.scene.drain.consumption_cut().unwrap();
    let h3 = fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_h3_audit_state();
    fixture.begin_finish().unwrap();
    let zero = FinishCustody::observe(&fixture);
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_collected_finish_discovery_backlog(1)
            .0
            > 0
    );
    assert!(matches!(
        fixture.poll_finish(0).unwrap(),
        crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending
    ));
    zero.assert_unchanged(&fixture);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_collected_finish_discovery_head_for_test(),
        Some((
            exited_pid,
            100,
            p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT
        ))
    );
    assert!(!fixture.scene.real.lane.is_finished());
    assert!(
        fixture
            .scene
            .real
            .lane
            .begin_owned_terminal_cleanup()
            .is_err()
    );
    let mut reached_final_original = false;
    for _ in 0..512 {
        let progress = fixture.poll_finish(1).unwrap();
        let finish = fixture.finish.as_ref().unwrap();
        let pending = fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_collected_finish_discovery_backlog(finish.staged.len());
        if pending.0 > 0 || pending.1 {
            assert!(matches!(
                progress,
                crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending
            ));
            assert!(!fixture.scene.real.h0.0.borrow().capture.stop.stopped);
            assert_eq!(finish.stops, 0);
            assert!(!fixture.scene.real.lane.is_finished());
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .published_revision(),
                zero.revision
            );
            assert!(
                fixture
                    .scene
                    .real
                    .lane
                    .begin_owned_terminal_cleanup()
                    .is_err()
            );
        }
        if fixture.machine.finish_stop_ready_for_test() {
            reached_final_original = true;
            break;
        }
    }
    assert!(
        reached_final_original,
        "the retained actual Engine/FIFO/ring work progresses within the original bound"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_unmatched_finish_exit_for_test(exited_pid, 100),
        "the exact original LEADER_EXIT must reach actual lifecycle dispatch; discarding it is not progress"
    );
    let raw = fixture
        .machine
        .retained_raw_for_test()
        .expect("Idle creates the actual final Raw");
    let final_id = raw.h0_identity();
    let q = fixture.machine.retained_finish_q_for_test().unwrap();
    assert!(q.events_at_bound(&fixture.scene.drain.consumption_cut().unwrap()));
    assert!(cursor.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
    assert_eq!(fixture.finish.as_ref().unwrap().staged.len(), 0);
    assert_eq!(
        fixture
            .finish
            .as_ref()
            .unwrap()
            .observer
            .discovery_remaining(),
        0
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_collected_finish_discovery_backlog(0),
        (0, false)
    );
    assert!(!fixture.scene.real.h0.0.borrow().capture.stop.stopped);
    fixture.finish_published();
    let at_stop = fixture.finish.as_ref().unwrap().at_stop.as_ref().unwrap();
    assert!(
        at_stop.raw == final_id,
        "Stop output belongs to the same final Raw"
    );
    assert_eq!(fixture.finish.as_ref().unwrap().stops, 1);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        (h3.0 + 1, false)
    );

    let mut moved = MachineScene::new(1);
    moved.enable_finish_fixture(Vec::new());
    moved.begin_finish().unwrap();
    for _ in 0..128 {
        if moved.machine.retained_finish_q_for_test().is_some() {
            break;
        }
        moved.poll_finish(1).unwrap();
    }
    assert!(moved.machine.retained_finish_q_for_test().is_some());
    let boundary = moved.scene.drain.consumption_cut().unwrap();
    let (begin, _) = moved
        .scene
        .encoded(std::process::id(), 0, "C_CreateObject", 1);
    moved.scene.drain.source_mut().push_record(begin.to_vec());
    let mut refused = false;
    for _ in 0..128 {
        if moved.poll_finish(1).is_err() {
            refused = true;
            break;
        }
    }
    assert!(
        refused,
        "the original Q never silently advances to a later producer bound"
    );
    assert_eq!(moved.scene.drain.source_mut().remaining(), 1);
    assert!(
        moved
            .scene
            .drain
            .consumption_cut()
            .unwrap()
            .same_boundary(&boundary)
    );
    assert_eq!(moved.finish.as_ref().unwrap().stops, 0);
    assert!(!moved.scene.real.lane.is_finished());
    assert!(
        moved
            .scene
            .real
            .lane
            .begin_owned_terminal_cleanup()
            .is_err()
    );
}

/// A Stop report or Copy BatchReceipt is insufficient: a held final frame or
/// publication error must withhold every cleanup entrypoint until disposal.
#[test]
fn joint_machine_collected_finish_pending_publication_blocks_detach() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.enable_finish_fixture(Vec::new());
    fixture.begin_finish().unwrap();
    fixture.reach_finish_stop_ready();
    fixture.machine.reference_refuse_finish_q_merge_once();
    let before = FinishCustody::observe(&fixture);
    let mut refused = false;
    for _ in 0..128 {
        if let Err(reason) = fixture.poll_finish(1) {
            assert_eq!(reason, SemanticRefusal::ProviderStorage);
            refused = true;
            break;
        }
        assert!(!fixture.scene.real.lane.is_finished());
    }
    assert!(refused);
    assert_eq!(fixture.finish.as_ref().unwrap().stops, 1);
    assert!(fixture.scene.real.h0.0.borrow().capture.stop.stopped);
    assert!(fixture.machine.retained_finish_report_for_test().is_some());
    assert!(!fixture.scene.real.lane.is_finished());
    assert!(
        fixture
            .scene
            .real
            .lane
            .begin_owned_terminal_cleanup()
            .is_err()
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        before.h3
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        before.revision
    );
    let retained_stop = FinishCustody::observe(&fixture);
    assert!(
        fixture.scene.real.lane.finish_semantic_stop().is_none(),
        "the legacy shortcut cannot mark a collected Finish published"
    );
    retained_stop.assert_unchanged(&fixture);
    // Refuse at the actual publication receiver, after the original final
    // report has been retained. It supplies neither a seal nor completion.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_refuse_joint_finish_publication_once();
    let mut publication_refused = false;
    for _ in 0..512 {
        if fixture.poll_finish(1).is_err() {
            publication_refused = true;
            break;
        }
        assert!(!fixture.scene.real.lane.is_finished());
        assert!(
            fixture
                .scene
                .real
                .lane
                .begin_owned_terminal_cleanup()
                .is_err()
        );
    }
    assert!(publication_refused);
    assert!(fixture.scene.real.scene.coordinator.publication_pending());
    assert!(
        fixture
            .machine
            .retained_finish_disposition_for_test()
            .is_some(),
        "the actual disposed original stays owned before any Copy receipt"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        before.revision
    );
    assert_eq!(fixture.finish.as_ref().unwrap().stops, 1);
    assert!(!fixture.scene.real.lane.is_finished());
    assert!(
        fixture
            .scene
            .real
            .lane
            .begin_owned_terminal_cleanup()
            .is_err()
    );
    // The consuming helper must reject this SAME unpublished owner too. No
    // detach/join is simulated, and an errored publication is not replayed.
    let machine = fixture.machine;
    assert!(
        fixture
            .scene
            .real
            .lane
            .finish_owned_terminal_cleanup(&|| false, &mut Vec::new(),)
            .is_err()
    );
    assert!(machine.retained_finish_disposition_for_test().is_some());
}

#[test]
fn joint_machine_current_provider_uses_frozen_physical_mapping_only() {
    for mapping in ["healthy", "later", "foreign", "unscanned", "retired"] {
        let mut fixture = MachineScene::absence_scene(3);
        fixture.wait_absence(1);
        fixture.make_provider_present(1, 2);
        if mapping != "later" {
            fixture.stage_appearance_mapping(if mapping == "foreign" { 2 } else { 1 });
        }
        if mapping == "healthy" {
            // Two notes of the SAME exact key do not introduce ambiguity.
            fixture.stage_appearance_mapping(1);
        }
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        let caller = coordinator.adapter().live_id(std::process::id()).unwrap();
        if mapping == "unscanned" {
            coordinator.registry_mut().note_member_unscanned(caller);
        } else if mapping == "retired" {
            coordinator.registry_mut().retire_caller(
                caller,
                "original physical retirement".into(),
                71,
            );
        }
        fixture
            .scene
            .push(std::process::id(), 1, "C_CreateObject", 2);
        fixture.reach_phase("PreparingAdmissions");
        let identity = fixture
            .machine
            .retained_raw_for_test()
            .unwrap()
            .h0_identity();
        if mapping == "later" {
            fixture.stage_appearance_mapping(1);
            // A repeated preparation cannot widen the original prefix to
            // admit a note queued AFTER its physical context was frozen.
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry_mut()
                .freeze_joint_physical_prefix(fixture.machine.retained_raw_for_test().unwrap())
                .unwrap();
        }
        fixture.reach_phase("BindingKeys");
        let coordinator = &fixture.scene.real.scene.coordinator;
        let prepared = coordinator.prepared_semantic_batch().unwrap();
        let current = prepared
            .current_receipts()
            .iter()
            .find(|receipt| receipt.endpoint().file_slot == 1)
            .unwrap();
        assert!(current.birth_quantum() == Some(identity), "{mapping}");
        let binding = coordinator
            .semantic_bindings()
            .find_by_image(current.domain(), current.image())
            .unwrap();
        assert!(Arc::ptr_eq(&binding.pin(), current.original_pin()));
        let module = coordinator.registry().joint_current_provider_module(
            current,
            binding,
            fixture.scene.real.lane.subset(),
        );
        assert_eq!(
            module,
            (mapping == "healthy").then_some(&fixture.scene.real.modules[1].0),
            "{mapping}: only the exact frozen physical context may label this Current"
        );
        assert_eq!(
            binding.provider_for_endpoint(current.endpoint()).is_some(),
            mapping == "healthy",
            "{mapping}: a mapping label must still traverse the actual owner validator and promotion"
        );
        assert!(fixture.pending_absence(1).is_some());
        assert!(fixture.ready_birth(1).is_none());
        assert!(
            fixture
                .native
                .birth_outcomes
                .iter()
                .all(|(file, _)| *file != 1),
            "{mapping}: provider preparation does not consume the original New"
        );
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test()
                .0,
            0
        );
        if mapping == "healthy" {
            fixture.published_labeled("absence-frozen-mapping", None);
            assert!(fixture.pending_absence(1).is_none());
            assert!(fixture.ready_birth(1).is_some());
            assert_eq!(fixture.reduced_for(1), 1);
        }
    }
}

#[test]
fn joint_machine_current_provider_validation_and_storage_preserve_original() {
    for refusal in ["healthy", "epoch", "storage"] {
        let mut fixture = MachineScene::absence_scene(2);
        fixture.wait_absence(1);
        fixture.appear(1, 2);
        fixture
            .scene
            .push(std::process::id(), 1, "C_CreateObject", 2);
        fixture.reach_phase("BindingKeys");
        let coordinator = &fixture.scene.real.scene.coordinator;
        let current = coordinator
            .prepared_semantic_batch()
            .unwrap()
            .current_receipts()
            .iter()
            .find(|receipt| receipt.endpoint().file_slot == 1)
            .unwrap();
        let original = (
            current.birth_quantum().unwrap(),
            Arc::as_ptr(current.original_pin()),
            current.watched().retirement_lease(),
            current.instances().to_vec(),
        );
        let binding = coordinator
            .semantic_bindings()
            .find_by_image(current.domain(), current.image())
            .unwrap();
        let module = coordinator
            .registry()
            .joint_current_provider_module(current, binding, fixture.scene.real.lane.subset())
            .unwrap();
        let reserve = coordinator.registry().semantic_storage_reserver();
        let before = coordinator.registry().semantic_resource_snapshot();
        let roles = coordinator.joint_capture().ledger().roles_for_test();
        let claims = coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test();
        let h3 = coordinator.reference_h3_audit_state();
        if refusal == "epoch" {
            let mut held = fixture.scene.real.h0.0.borrow_mut();
            let (base, epoch, global) = held.io.scan_input(1);
            held.io.scan_inputs.insert(1, (base, epoch + 1, global));
        }
        let hold = (refusal == "storage").then(|| {
            reserve
                .reserve(before.limit_bytes - before.charged_bytes)
                .unwrap()
        });
        let reservation_calls = Cell::new(0);
        let validations = fixture.scene.real.h0.0.borrow().validations;
        let mut report = TickReport::default();
        let result = fixture.scene.real.lane.validate_current_for_provider(
            current,
            Some(module),
            &mut report,
            |bytes| {
                reservation_calls.set(reservation_calls.get() + 1);
                reserve.reserve(bytes)
            },
        );
        assert_eq!(
            fixture.scene.real.h0.0.borrow().validations,
            validations + 1
        );
        match refusal {
            "healthy" => {
                let (_, provider) = result.unwrap();
                let provider = provider.unwrap();
                assert!(
                    coordinator
                        .registry()
                        .semantic_resource_snapshot()
                        .charged_bytes
                        > before.charged_bytes
                );
                drop(provider);
                assert_eq!(reservation_calls.get(), 1);
            }
            "epoch" => {
                assert!(matches!(result, Err(CurrentReceiptRefusal::Epoch)));
                assert_eq!(reservation_calls.get(), 0);
            }
            "storage" => {
                assert!(matches!(
                    result,
                    Ok((_, Err(SemanticRefusal::ProviderStorage)))
                ));
                assert_eq!(reservation_calls.get(), 1);
            }
            _ => unreachable!(),
        }
        drop(hold);
        assert_eq!(
            coordinator
                .registry()
                .semantic_resource_snapshot()
                .charged_bytes,
            before.charged_bytes,
            "{refusal}: rejected and temporary provider copies refund their exact leases"
        );
        assert!(current.birth_quantum() == Some(original.0));
        assert_eq!(Arc::as_ptr(current.original_pin()), original.1);
        assert!(Arc::ptr_eq(
            &current.watched().retirement_lease(),
            &original.2
        ));
        assert_eq!(current.instances(), original.3);
        assert!(fixture.pending_absence(1).is_some());
        assert!(fixture.ready_birth(1).is_none());
        assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            claims
        );
        assert_eq!(coordinator.reference_h3_audit_state(), h3);
        assert!(
            fixture
                .native
                .birth_outcomes
                .iter()
                .all(|(file, _)| *file != 1)
        );
    }
}

/// Two libraries are tracked and the file of one gets other bytes. The
/// admission of a caller of the other one goes on; one of its own is refused.
#[test]
fn a_changed_library_refuses_only_the_admissions_of_its_own_callers() {
    for (changed, admitted) in [(0, true), (1, false)] {
        let mut fixture = MachineScene::absence_scene(2);
        fixture.wait_absence(1);
        fixture.appear(1, 2);
        fixture
            .scene
            .push(std::process::id(), 1, "C_CreateObject", 2);
        fixture.reach_phase("BindingKeys");
        let coordinator = &fixture.scene.real.scene.coordinator;
        let current = coordinator
            .prepared_semantic_batch()
            .unwrap()
            .current_receipts()
            .iter()
            .find(|receipt| receipt.endpoint().file_slot == 1)
            .unwrap();
        let binding = coordinator
            .semantic_bindings()
            .find_by_image(current.domain(), current.image())
            .unwrap();
        let lane = &mut fixture.scene.real.lane;
        let module = coordinator
            .registry()
            .joint_current_provider_module(current, binding, lane.subset())
            .unwrap();
        let own = current.endpoint().object;
        let pins = lane.subset().pins();
        let path = pins
            .pinned()
            .find(|pin| (pin.id == own) == (changed == 1))
            .expect("two libraries")
            .path
            .to_string();
        std::fs::write(&path, b"other bytes").unwrap();
        let reserve = coordinator.registry().semantic_storage_reserver();
        let result = lane.validate_current_for_provider(
            current,
            Some(module),
            &mut TickReport::default(),
            |bytes| reserve.reserve(bytes),
        );
        assert_eq!(
            result.is_ok_and(|(_, provider)| provider.is_ok()),
            admitted,
            "file {changed} changed"
        );
    }
}

#[test]
fn joint_machine_absence_before_appearance_publishes_first_joint() {
    use crate::semantics_objects::journal::BirthKind;
    let mut fixture = MachineScene::absence_scene(2);
    let pending_before = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture.wait_absence(1);
    let negative = fixture.pending_absence(1).unwrap();
    assert_eq!(
        negative.proof.image(),
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0
        }
    );
    assert_eq!(negative.proof.epochs().local, 1);
    let original = (
        negative.capture,
        Arc::as_ptr(&negative.pin),
        negative.proof.fence(),
    );
    let reads = fixture
        .native
        .absence_reads
        .iter()
        .filter(|(_, _, file)| *file == 1)
        .count();
    for _ in 0..3 {
        fixture.service(1).unwrap();
        let negative = fixture.pending_absence(1).unwrap();
        assert_eq!(
            (
                negative.capture,
                Arc::as_ptr(&negative.pin),
                negative.proof.fence()
            ),
            original
        );
    }
    assert_eq!(
        fixture
            .native
            .absence_reads
            .iter()
            .filter(|(_, _, file)| *file == 1)
            .count(),
        reads
    );
    fixture.appear(1, 2);
    fixture
        .scene
        .push(std::process::id(), 1, "C_CreateObject", 2);
    fixture.scene.push(std::process::id(), 1, "C_SignInit", 3);
    fixture.published_labeled("absence-appearance-create-init", None);
    assert!(
        fixture.pending_absence(1).is_none(),
        "pending B after appearance receipt: snapshot={:?} remaining_wire={} preparations={} births={:?} claims={} roles={:?} h3={:?}",
        fixture.machine.diagnostic_snapshot_for_test(),
        fixture.scene.drain.source_mut().remaining(),
        fixture.native.preparations.len(),
        fixture.native.birth_outcomes,
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test()
            .0,
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test(),
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
    );
    let witness = fixture.ready_birth(1).unwrap();
    assert_eq!(witness.receipt().birth(), BirthKind::AbsenceAppearance);
    assert!(witness.receipt().birth_cut() >= 1);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        2
    );
    assert_eq!(fixture.reduced_for(1), 2);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        pending_before + 1
    );
    fixture.scene.push(std::process::id(), 1, "C_SignFinal", 4);
    fixture.published_labeled("absence-fresh-final", None);
    assert_eq!(fixture.reduced_for(1), 3);
    assert!(fixture.native.reads.get().0 > 0 && fixture.native.reads.get().1 > 0);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test()
            .0,
        0
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test()[..4],
        [0, 0, 0, 0]
    );
}
