
/// A merge can update a linked slot in place without reattaching it (a
/// getter-only manifest's startup getter slot that a later scan of the
/// dlopened object also claims gains that module). The attached probe is
/// the same target, so the ended original's proof still retires it with no
/// new physical gap.
#[test]
fn automatic_exec_named_pid_exit_after_an_in_place_slot_update_has_no_physical_gap() {
    let (mut fixture, mut engine, mut session) = continuity_route();
    let extra = plan::ModuleId(engine.publish.plan.modules.len() as u32 + 7);
    {
        let slot = &mut engine.publish.plan.slots[0];
        slot.module_ids.push(extra);
        slot.names.push("C_GetFunctionList".into());
        slot.names.sort();
        slot.names.dedup();
    }
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(engine.expected_target_exit());
    assert_eq!(engine.publish.plan.active_slot_count(), 0);
    assert!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities()
            .is_empty()
    );
    assert_eq!(
        session.physical_gap_summary().episodes,
        0,
        "an in-place metadata update must not cost the ended proof"
    );
    assert_physical_gap_public_categories(&engine, &[]);
}

/// Negative twins: a plan slot that no longer names the attached probe (a
/// different cookie descriptor, object, offset or decoding semantics)
/// cannot mint the ended original's proof, while one that changed only
/// in-place metadata (owners, names, alias and authority marks) can.
#[test]
fn automatic_exec_named_pid_end_receipt_follows_the_attached_target_only() {
    let (mut fixture, engine, session) = continuity_route();
    let slots = engine.publish.plan.slots.clone();
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let owner = &engine.view_table.views[0];
    assert!(
        session
            .prepare_ended_pid_retirement(owner, &slots)
            .is_some()
    );
    for change in ["descriptor", "object", "offset", "semantics", "metadata"] {
        let mut changed = slots.clone();
        let slot = &mut changed[0];
        match change {
            "descriptor" => slot.descriptor_index += 1,
            "object" => slot.object = PinnedObjectId(slot.object.0 + 1000),
            "offset" => slot.file_offset += 8,
            "semantics" => slot.semantics.operations ^= 1,
            _ => {
                slot.module_ids.push(plan::ModuleId(999));
                slot.names.push("C_GetFunctionList".into());
                slot.aliased = !slot.aliased;
                slot.semantic_authorized = !slot.semantic_authorized;
            }
        }
        let proof = session.prepare_ended_pid_retirement(owner, &changed);
        assert_eq!(proof.is_some(), change == "metadata", "{change}");
        if let Some(proof) = proof {
            assert_eq!(
                proof.group_closure(&slots),
                Some(slots.clone()),
                "the proof names the slots as attached"
            );
        }
    }
}

#[test]
fn automatic_exec_named_pid_original_pin_exit_does_not_create_physical_gap() {
    assert_proven_named_exit_has_no_new_physical_gap(false);
}

#[test]
fn automatic_exec_named_pid_matched_exit_does_not_create_physical_gap() {
    assert_proven_named_exit_has_no_new_physical_gap(true);
}

#[test]
fn automatic_exec_named_pid_proven_exit_preserves_earlier_physical_gap_history() {
    for history in ["recovered", "open", "unknown", "unknown recovered"] {
        let (mut fixture, mut engine, mut session) = continuity_route();
        let slots = engine.publish.plan.slots.clone();
        {
            let mut continuity = session.pid_continuity.as_mut().unwrap().borrow_mut();
            if history.starts_with("unknown") {
                continuity.detach_clocks.push_back(None);
            }
            continuity.detach(if history.ends_with("recovered") {
                &slots
            } else {
                &slots[..1]
            });
        }
        engine.sync_physical_gap(&session);
        if history.ends_with("recovered") {
            session
                .pid_continuity
                .as_mut()
                .unwrap()
                .borrow_mut()
                .attach(&slots, &engine.publish.pinned)
                .unwrap();
            engine.sync_physical_gap(&session);
        }
        let previous = session.physical_gap_summary();
        assert_eq!(previous.episodes, 1);
        assert_eq!(previous.open, !history.ends_with("recovered"));
        assert_eq!(previous.unknown, history.starts_with("unknown"));

        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        assert!(engine.expected_target_exit());
        assert!(engine.retire.ended_pid_retirement.is_none());
        assert_eq!(engine.publish.plan.active_slot_count(), 0);
        assert_eq!(engine.publish.plan.slots.len(), slots.len());
        assert_eq!(session.physical_gap_summary(), previous, "{history}");
        if history == "recovered" {
            assert_physical_gap_public_categories(
                &engine,
                &[
                    "static probe coverage gap incomplete",
                    "static probes detached and exact pairs reattached",
                ],
            );
        } else {
            assert_physical_gap_public_categories(
                &engine,
                &["static probe coverage gap incomplete"],
            );
        }
    }
}

#[test]
fn automatic_exec_named_pid_end_receipt_refuses_foreign_stale_or_stopped_detach() {
    for refusal in [
        "foreign owner",
        "foreign domain",
        "changed registrations",
        "stop",
        "partial pair",
    ] {
        let (mut fixture, mut engine, mut session) = continuity_route();
        let slots = engine.publish.plan.slots.clone();
        let foreign_owner = ProcessView::open(engine.view_table.views[0].id(), fixture.child.id()).unwrap();
        let mut foreign_session = if refusal == "foreign domain" {
            let mut other = crate::attach::PidSessionFixture::new(&engine.view_table.views[0]);
            other.attach(&slots, &engine.publish.pinned).unwrap();
            Some(other)
        } else {
            None
        };
        assert!(
            session
                .prepare_ended_pid_retirement(&engine.view_table.views[0], &slots)
                .is_none(),
            "a current original group cannot mint terminal retirement authority"
        );
        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        let proof = session
            .prepare_ended_pid_retirement(&engine.view_table.views[0], &slots)
            .unwrap();
        let owner = engine.view_table.views.remove(0);
        let mut expected_episodes = 1;
        match refusal {
            "foreign domain" => {
                session.pid_continuity =
                    Some(std::cell::RefCell::new(foreign_session.take().unwrap()))
            }
            "changed registrations" | "partial pair" => {
                let mut continuity = session.pid_continuity.as_mut().unwrap().borrow_mut();
                continuity.detach(&slots);
                if refusal == "partial pair" {
                    continuity
                        .native_failures
                        .insert((slots[0].index, "p11_return"));
                }
                continuity.attach(&slots, &engine.publish.pinned).unwrap();
                if refusal == "changed registrations" {
                    assert!(!continuity.gap_summary().open);
                    expected_episodes = 2;
                } else {
                    assert!(continuity.gap_summary().open);
                }
            }
            "stop" => {
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .stop_word = p11scope_ebpf_common::STOP_GATE_STOP
            }
            _ => {}
        }
        let supplied_owner = if refusal == "foreign owner" {
            &foreign_owner
        } else {
            &owner
        };
        session
            .detach_ended_pid_slots(&slots, supplied_owner, &proof)
            .unwrap();
        let gap = session.physical_gap_summary();
        assert_eq!(gap.episodes, expected_episodes, "{refusal}");
        assert!(
            gap.open,
            "{refusal}: invalid proof retains ordinary gap accounting"
        );
        assert!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities()
                .is_empty()
        );
        engine.sync_physical_gap(&session);
        record_object_skips(
            &mut engine.publish.plan,
            &engine.publish.counters.object_skips,
            &mut engine
                .publish.capture_facts
                .visible_history_mut()
                .scan_gap_tombstones,
        );
        assert_physical_gap_public_categories(&engine, &["static probe coverage gap incomplete"]);
    }
}

#[test]
fn automatic_exec_named_pid_end_receipt_rechecks_original_pin_current_reused_or_error() {
    for state in [
        crate::process::Life::Runs,
        crate::process::Life::Ended(crate::process::EndProof::for_test(1, true)),
        crate::process::Life::Unknown("original pidfd poll failed".to_string()),
    ] {
        let (mut fixture, engine, mut session) = continuity_route();
        let slots = engine.publish.plan.slots.clone();
        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        let owner = &engine.view_table.views[0];
        let proof = session.prepare_ended_pid_retirement(owner, &slots).unwrap();
        session
            .pid_continuity
            .as_mut()
            .unwrap()
            .borrow_mut()
            .ended_original_life = Some(state.clone());
        session
            .detach_ended_pid_slots(&slots, owner, &proof)
            .unwrap();
        assert_eq!(session.physical_gap_summary().episodes, 1, "{state:?}");
        assert!(session.physical_gap_summary().open, "{state:?}");
    }
}

#[test]
fn automatic_exec_named_pid_end_receipt_narrows_to_a_retired_subset() {
    // A plan can keep some of an ended view's linked slots (a manifest
    // getter hook outlives the view whose published table it attached).
    // The proof minted for every linked slot does not cover the retired
    // subset; a proof minted for exactly that subset retires it with no
    // physical gap, the same as a whole-plan exit.
    for narrowed in [false, true] {
        let (mut fixture, engine, mut session) = continuity_route();
        let slots = engine.publish.plan.slots.clone();
        assert!(
            slots.len() >= 2,
            "the route needs a kept and a retired slot"
        );
        let retired = &slots[1..];
        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        let owner = &engine.view_table.views[0];
        let whole = session.prepare_ended_pid_retirement(owner, &slots).unwrap();
        assert!(whole.covers_exactly(&slots));
        assert!(!whole.covers_exactly(retired));
        let proof = if narrowed {
            let subset = session
                .prepare_ended_pid_retirement(owner, retired)
                .unwrap();
            assert!(subset.covers_exactly(retired));
            subset
        } else {
            whole
        };
        session
            .detach_ended_pid_slots(retired, owner, &proof)
            .unwrap();
        let gap = session.physical_gap_summary();
        assert_eq!(gap.episodes, u64::from(!narrowed), "narrowed={narrowed}");
        assert_eq!(gap.open, !narrowed, "narrowed={narrowed}");
    }
}

#[test]
fn automatic_exec_named_pid_end_receipt_refuses_replacement_endpoint_selection() {
    let (mut fixture, mut engine, mut session) = continuity_route();
    let mut replacement = engine.publish.plan.slots.clone();
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let proof = session
        .prepare_ended_pid_retirement(&engine.view_table.views[0], &replacement)
        .unwrap();
    // A replacement target cannot borrow the retired original endpoint's proof,
    // even when it keeps that slot's cookie and the caller's original custody.
    replacement[0].file_offset += 8;
    session
        .detach_ended_pid_slots(&replacement, &engine.view_table.views[0], &proof)
        .unwrap();
    assert_eq!(session.physical_gap_summary().episodes, 1);
    assert!(session.physical_gap_summary().open);
    engine.sync_physical_gap(&session);
    record_object_skips(
        &mut engine.publish.plan,
        &engine.publish.counters.object_skips,
        &mut engine
            .publish.capture_facts
            .visible_history_mut()
            .scan_gap_tombstones,
    );
    assert_physical_gap_public_categories(&engine, &["static probe coverage gap incomplete"]);
}

#[test]
fn automatic_exec_named_pid_spurious_report_then_proven_exit_ends_gracefully() {
    // E17 midfinal correction: a loss report for a live generation is
    // declined (nothing sticks), so a genuine exit afterwards ends the
    // capture gracefully instead of failing on the earlier false report.
    let (mut fixture, mut engine, mut session) = continuity_route();
    let view = engine.view_table.views[0].id();
    let mut pending = PendingViewRetirements::new();
    engine.queue_retirement(view, RetirementCause::GenerationLost, &mut pending);
    assert!(
        pending.is_empty(),
        "the spurious report queues nothing: {pending:?}"
    );
    assert!(
        !engine.retire.retirement_intents.contains_key(&view),
        "the spurious report records no intent: {:?}",
        engine.retire.retirement_intents
    );
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("a proven exit after a declined report ends gracefully");
    assert!(engine.expected_target_exit());
    assert!(
        !engine
            .retire.retirement_intents
            .values()
            .any(|cause| *cause == RetirementCause::GenerationLost),
        "no loss is invented: {:?}",
        engine.retire.retirement_intents
    );
}

fn cold_leader_exit_bound_route() -> (TabledSeedProvider, Engine, ScriptedSession, DiscoveryRecord)
{
    let (mut fixture, mut engine, mut session) = continuity_route();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let mut leader: DiscoveryRecord = unsafe { std::mem::zeroed() };
    leader.kind = DISCOVERY_KIND_LEADER_EXIT;
    leader.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    leader.hook_ts_ns = crate::attach::monotonic_ns().unwrap();
    assert!(valid_discovery_record(&leader));
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .observe(leader);
    fixture.reexec(false);
    let mut exec = exec_record_for(pid);
    exec.pid_tgid |= u64::from(pid);
    exec.case_id = p11scope_ebpf_common::DISCOVERY_EXEC_TASK_REPLACED;
    assert!(valid_discovery_record(&exec));
    assert!(leader.hook_ts_ns < exec.hook_ts_ns);
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .observe(exec);

    // These genuine decoded records transfer through the ordinary retained
    // FIFO. The backlog route retires the old loader but deliberately yields
    // inventory to the next full opportunity, as in the installed capture.
    session.dequeues.extend(
        [leader, exec]
            .into_iter()
            .map(|record| Ok(Some(crate::events::DiscoveryItem::Record(record)))),
    );
    session
        .stage_discovery(2, engine.discovery_held_len())
        .unwrap();
    let outcome = engine.service_backlog_quantum(&mut session).unwrap();
    assert!(outcome.progressed);
    assert!(engine.leader_exit.pending_leader_exit_views.contains(&view));
    assert_eq!(engine.view_table.views[0].original_exited(), Ok(false));
    assert!(engine.view_table.views[0].still_the_same());
    let request = &engine.refresh_queue[&pid];
    assert_eq!(request.owner, Some(view));
    assert!(request.serial > 0);
    assert!(request.exec_binding.is_some());
    assert_eq!(engine.view_table.exec_rearm_views[&view], Some(request.serial));
    assert_eq!(
        exec.case_id,
        p11scope_ebpf_common::DISCOVERY_EXEC_TASK_REPLACED
    );
    (fixture, engine, session, exec)
}

#[test]
fn automatic_exec_cold_leader_exit_bound_exec_requests_one_immediate_next_frame() {
    let (_fixture, mut engine, mut session, _exec) = cold_leader_exit_bound_route();
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let original_admission = engine.view_table.views[0].view_admission();
    let request = engine.refresh_queue[&pid].clone();
    let entries_before = engine.publish.plan.entries_seen;
    let early_unknown_before = engine.newcomer.newcomer_ages.dropped_unknown;
    let native_before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .native_attach_calls;
    assert!(!engine.take_immediate_exec_recovery_frame());

    let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(!outcome.required_complete, "the loss remains explicit");
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert!(engine.view_table.views[0].still_the_same());
    assert!(
        engine.view_table.views[0]
            .view_admission()
            .same_allocation(&original_admission)
    );
    assert_eq!(engine.publish.plan.entries_seen, entries_before);
    assert_eq!(engine.newcomer.newcomer_ages.dropped_unknown, early_unknown_before);
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .native_attach_calls,
        native_before,
        "settlement cannot reopen the closed attachment opportunity"
    );
    assert!(engine.loader_registry.ids_for_view(view).is_empty());
    assert_eq!(engine.refresh_queue[&pid], request);
    assert!(session.physical_gap_summary().open);
    assert_physical_gap_public_categories(&engine, &["static probe coverage gap incomplete"]);
    assert!(
        engine.take_immediate_exec_recovery_frame(),
        "the exact newer bound EXEC schedules the next eligible frame immediately"
    );
    assert!(
        !engine.take_immediate_exec_recovery_frame(),
        "one shot only"
    );

    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .native_attach_calls
            > native_before
    );
    assert!(!session.physical_gap_summary().open);
    assert!(!engine.take_immediate_exec_recovery_frame());
}

#[test]
fn automatic_exec_cold_leader_exit_immediate_frame_keeps_refusals_closed() {
    for refusal in ["absent", "unbound", "older", "equal", "foreign", "closed"] {
        let (_fixture, mut engine, mut session, exec) = cold_leader_exit_bound_route();
        let pid = engine.view_table.views[0].pid();
        let view = engine.view_table.views[0].id();
        match refusal {
            "absent" => {
                engine.refresh_queue.remove_for_test(&pid);
            }
            "unbound" => engine.refresh_queue.get_mut(&pid).unwrap().exec_binding = None,
            "older" => {
                engine.queue_leader_exit_assessment(view, Some(exec.hook_ts_ns + 1));
            }
            "equal" => {
                engine.queue_leader_exit_assessment(view, Some(exec.hook_ts_ns));
            }
            "foreign" => {
                engine.refresh_queue.get_mut(&pid).unwrap().owner = Some(ProcessViewId::for_test(view.get() + 1));
            }
            _ => {}
        }
        let before = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .native_attach_calls;
        let mut collect = Engine::collect_discovery_records;
        let outcome = engine
            .apply_discovery_batch_with(
                &mut session,
                Vec::new(),
                0,
                refusal != "closed",
                false,
                &mut collect,
                None,
            )
            .unwrap();
        assert!(!outcome.required_complete, "{refusal}");
        assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1, "{refusal}");
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .native_attach_calls,
            before,
            "{refusal} cannot open a new attachment opportunity"
        );
        assert!(
            engine.loader_registry.ids_for_view(view).is_empty(),
            "{refusal}"
        );
        if refusal != "closed" {
            assert!(!engine.take_immediate_exec_recovery_frame(), "{refusal}");
        }
    }
}

#[test]
fn automatic_exec_cold_leader_exit_later_bound_exec_recovers() {
    let (_fixture, mut engine, mut session, _exec) = cold_leader_exit_bound_route();
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let request = engine.refresh_queue[&pid].clone();
    let registrations = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .identities();
    let native_before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .native_attach_calls;
    let maps_before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .target_map_prepares;
    let detaches_before = session
        .detached_slot_indices
        .iter()
        .filter(|s| !s.is_empty())
        .count();
    assert!(engine.loader_registry.ids_for_view(view).is_empty());
    let retired_loaders = session.detached.clone();
    assert!(!retired_loaders.is_empty());

    let settled = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(
        !settled.required_complete,
        "the loss opportunity stays incomplete"
    );
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert!(engine.view_table.views[0].still_the_same());
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .native_attach_calls,
        native_before
    );
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .target_map_prepares,
        maps_before
    );
    let pending_after_loss = engine.refresh_queue.get(&pid).cloned();
    assert_eq!(
        pending_after_loss,
        Some(request),
        "the exact owed request survives without renewal"
    );
    assert!(
        session.physical_gap_summary().open,
        "conservative retirement leaves the physical gap open"
    );

    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    let detaches_after = session
        .detached_slot_indices
        .iter()
        .filter(|s| !s.is_empty())
        .count();
    assert!(
        detaches_after > detaches_before,
        "later bound EXEC must physically rearm after older leader EXIT settlement: before={detaches_before}, after={detaches_after}, request_after_loss={pending_after_loss:?}"
    );
    assert!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .native_attach_calls
            > native_before
    );
    assert_ne!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities(),
        registrations
    );
    assert!(
        !session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities()
            .is_empty()
    );
    assert_eq!(engine.loader_registry.ids_for_view(view).len(), 1);
    assert!(!retired_loaders.contains(&engine.loader_registry.ids_for_view(view)[0]));
    assert!(
        !session.physical_gap_summary().open,
        "actual complete new pairs close the physical gap"
    );
    assert!(!engine.refresh_queue.contains_key(&pid));
    assert!(!engine.view_table.exec_rearm_views.contains_key(&view));
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    assert!(engine.leader_exit.pending_leader_exit_order.is_empty());
}

fn assert_physical_gap_public_categories(engine: &Engine, expected: &[&str]) {
    for document in crate::run::physical_gap_public_evidence_for_test(engine) {
        let categories: Vec<_> = document["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|skip| {
                matches!(
                    skip["reason"].as_str(),
                    Some("static probe coverage gap incomplete")
                        | Some("static probes detached and exact pairs reattached")
                )
            })
            .map(|skip| {
                assert_eq!(skip["name"], "discovery subject");
                skip["reason"].as_str().unwrap()
            })
            .collect();
        assert_eq!(
            categories, expected,
            "real gap history must survive public projection"
        );
        assert_eq!(document["loader_discovery"]["hits"], 0);
        assert_eq!(document["unprotected_live_windows"], 0);
        assert_eq!(
            document["attach_gap_ms"],
            serde_json::json!(engine.capture_facts().attach_gap_ms())
        );
        if !expected.is_empty() {
            assert_eq!(document["completeness"], "PARTIAL");
            assert_eq!(document["verdict_detail"], "concrete_gap");
            assert_eq!(document["gap_classes"]["observation"]["status"], "lossy");
            assert!(
                document["gap_classes"]["observation"]["causes"]
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!("skipped"))
            );
        }
    }
}

#[test]
fn automatic_exec_physical_gap_public_recovery_retains_both_categories() {
    let (_fixture, mut engine, mut session, _exec) = cold_leader_exit_bound_route();
    assert_physical_gap_public_categories(&engine, &[]);
    assert!(
        !apply_ordinary_batch(&mut engine, &mut session, Vec::new())
            .unwrap()
            .required_complete
    );
    assert!(session.physical_gap_summary().open);
    assert_physical_gap_public_categories(&engine, &["static probe coverage gap incomplete"]);

    assert!(
        apply_ordinary_batch(&mut engine, &mut session, Vec::new())
            .unwrap()
            .required_complete
    );
    let gap = session.physical_gap_summary();
    assert!(gap.episodes > 0 && !gap.open && !gap.unknown);
    assert!(
        !session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities()
            .is_empty()
    );
    assert_physical_gap_public_categories(
        &engine,
        &[
            "static probe coverage gap incomplete",
            "static probes detached and exact pairs reattached",
        ],
    );

    let record = observed_candidate_exec(&engine, &mut session);
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    assert_eq!(session.physical_gap_summary(), gap);
    assert_physical_gap_public_categories(
        &engine,
        &[
            "static probe coverage gap incomplete",
            "static probes detached and exact pairs reattached",
        ],
    );
}

#[test]
fn automatic_exec_physical_gap_public_untouched_pairs_have_no_category() {
    for case in ["preserved", "empty", "preflight", "detach preparation"] {
        let (_fixture, mut engine, mut session) = continuity_route();
        let before = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        let records = if case == "empty" {
            Vec::new()
        } else if case == "preserved" {
            vec![observed_candidate_exec(&engine, &mut session)]
        } else {
            let record = continuity_exec_class(&engine, &mut session, 2);
            if case == "preflight" {
                session.refuse_preflights([true; 16]);
            } else {
                session.fail_slot_detaches_before_mutation([true]);
            }
            vec![record]
        };
        apply_ordinary_batch(&mut engine, &mut session, records).unwrap();
        assert_eq!(session.physical_gap_summary().episodes, 0, "{case}");
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities(),
            before,
            "{case}"
        );
        assert_physical_gap_public_categories(&engine, &[]);
    }
}

#[test]
fn automatic_exec_physical_gap_public_partial_pairs_stay_incomplete() {
    let (_fixture, mut engine, mut session) = continuity_route();
    let native_before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .native_attach_calls;
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .native_failures
        .insert((u32::MAX, "p11_entry"));
    let record = continuity_exec_class(&engine, &mut session, 2);
    assert!(
        !apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    assert!(session.physical_gap_summary().open);
    {
        let state = session.pid_continuity.as_ref().unwrap().borrow();
        assert!(state.native_attach_calls > native_before);
        assert!(
            state.identities().is_empty(),
            "no replacement entry/return pair completed"
        );
    }
    assert_physical_gap_public_categories(&engine, &["static probe coverage gap incomplete"]);
}

#[test]
fn automatic_exec_physical_gap_public_unknown_clocks_never_claim_recovered_history() {
    for missing_detach in [true, false] {
        let (_fixture, mut engine, mut session) = continuity_route();
        {
            let mut state = session.pid_continuity.as_mut().unwrap().borrow_mut();
            if missing_detach {
                state.detach_clocks.push_back(None);
            } else {
                state.completion_clocks = std::collections::VecDeque::from([None; 16]);
            }
        }
        let record = continuity_exec_class(&engine, &mut session, 2);
        apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
        assert!(session.physical_gap_summary().unknown);
        assert_physical_gap_public_categories(&engine, &["static probe coverage gap incomplete"]);

        session
            .pid_continuity
            .as_mut()
            .unwrap()
            .borrow_mut()
            .completion_clocks
            .clear();
        let record = observed_candidate_exec(&engine, &mut session);
        apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
        assert!(
            session.physical_gap_summary().unknown,
            "a later healthy opportunity cannot erase unknown history"
        );
        assert_physical_gap_public_categories(&engine, &["static probe coverage gap incomplete"]);
    }
}
