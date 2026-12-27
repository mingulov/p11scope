
#[test]
fn automatic_exec_completed_rearm_rejects_foreign_owner_and_renewal() {
    assert_completed_rearm_rejects_foreign_owner_and_renewal(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
}

#[test]
fn automatic_exec_completed_rearm_task_replaced_rejects_foreign_owner_and_renewal() {
    assert_completed_rearm_rejects_foreign_owner_and_renewal(DISCOVERY_EXEC_TASK_REPLACED);
}

fn assert_completed_rearm_rejects_foreign_owner_and_renewal(recovered_class: u8) {
    let (_fixture, mut engine, mut session, record) = completed_rearm_route(recovered_class);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let request = engine.refresh_queue[&pid].clone();
    let candidate = carried_completed_rearm(&mut engine, &mut session);
    let fresh_view = ProcessView::open(view, pid).unwrap();
    assert!(
        session
            .prepare_completed_rearm(
                request.exec_binding.as_ref().unwrap(),
                &fresh_view,
                request.serial,
                &engine.publish.plan.slots,
                &[],
                &engine.publish.pinned,
            )
            .is_none()
    );
    assert!(
        session
            .prepare_completed_rearm(
                request.exec_binding.as_ref().unwrap(),
                &engine.view_table.views[0],
                request.serial + 1,
                &engine.publish.plan.slots,
                &[],
                &engine.publish.pinned,
            )
            .is_none()
    );
    let mut wrong = crate::attach::PidSessionFixture::new(&engine.view_table.views[0]);
    wrong.observe(record);
    wrong.attach(&engine.publish.plan.slots, &engine.publish.pinned).unwrap();
    wrong.fresh_empty_started_ns();
    assert!(
        wrong
            .bind(&engine.view_table.views[0], request.serial, &record)
            .is_some()
    );
    assert!(
        wrong
            .prepare_completed_rearm(
                request.exec_binding.as_ref().unwrap(),
                &engine.view_table.views[0],
                request.serial,
                &engine.publish.plan.slots,
                &[],
                &engine.publish.pinned,
            )
            .is_none(),
        "matching numeric domain, key and pairs cannot borrow a Session allocation"
    );
    assert!(engine.request_refresh_consumed(pid, Some(u64::MAX)));
    let renewed = engine.refresh_queue[&pid].clone();
    let before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .identities();
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();
    assert!(outcome.refused());
    assert_eq!(engine.refresh_queue[&pid], renewed);
    assert_eq!(engine.view_table.exec_rearm_views[&view], Some(renewed.serial));
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities(),
        before
    );
}

#[test]
fn automatic_exec_completed_rearm_new_exec_cannot_borrow_previous_recovery() {
    assert_completed_rearm_new_exec_cannot_borrow_previous_recovery(
        DISCOVERY_EXEC_SAME_TASK_CANDIDATE,
    );
}

#[test]
fn automatic_exec_completed_rearm_task_replaced_new_exec_cannot_borrow_previous_recovery() {
    assert_completed_rearm_new_exec_cannot_borrow_previous_recovery(DISCOVERY_EXEC_TASK_REPLACED);
}

fn assert_completed_rearm_new_exec_cannot_borrow_previous_recovery(recovered_class: u8) {
    for class in [
        p11scope_ebpf_common::DISCOVERY_EXEC_SAME_TASK_CANDIDATE,
        p11scope_ebpf_common::DISCOVERY_EXEC_TASK_REPLACED,
    ] {
        let (_fixture, mut engine, mut session, _record) = completed_rearm_route(recovered_class);
        let candidate = carried_completed_rearm(&mut engine, &mut session);
        // Encode this class before the production decoder/observer and binding.
        let newer = continuity_exec_class(&engine, &mut session, class);
        engine.dispatch_lifecycle_record(&mut session, &newer, &mut PendingViewRetirements::new());
        let pid = engine.view_table.views[0].pid();
        let request = engine.refresh_queue[&pid].clone();
        let before = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        assert!(
            engine
                .apply_candidate(&mut session, candidate, &mut true, false, &[])
                .unwrap()
                .refused()
        );
        assert_eq!(engine.refresh_queue[&pid], request);
        assert_eq!(
            engine.view_table.exec_rearm_views[&engine.view_table.views[0].id()],
            Some(request.serial)
        );
        // Diagnostic message only (ruling WU1B-1): the condition is unchanged.
        // A future failure prints the batch outcome and the surrounding
        // route state so the next occurrence self-diagnoses.
        let batch = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        assert!(
            batch.required_complete,
            "completed-rearm borrow batch incomplete: batch={batch:?} class={class} \
             recovered_class={recovered_class} pid={pid} request={request:?} before={before:?} \
             views={} view_live={} refresh_after={:?}",
            engine.view_table.views.len(),
            engine
                .view_table.views
                .first()
                .is_some_and(|view| view.still_the_same()),
            engine.refresh_queue.get(&pid),
        );
        let current = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        if class == p11scope_ebpf_common::DISCOVERY_EXEC_SAME_TASK_CANDIDATE {
            assert_eq!(
                current, before,
                "strict pre-EXEC proof remains valid for this newer same-task EXEC"
            );
        } else {
            assert_ne!(
                current, before,
                "task replacement needs physical recovery for its new bound EXEC"
            );
        }
    }
}

#[test]
fn automatic_exec_completed_rearm_requires_accepted_publication_for_acknowledgement() {
    let failed_publication: Result<()> = Err(anyhow!("scripted publication failure"));
    assert_eq!(
        candidate_publication_disposition(false, &failed_publication),
        ApplyDisposition::ConservativeRetirement
    );
    for disposition in [
        ApplyDisposition::Refused,
        candidate_publication_disposition(false, &failed_publication),
        candidate_publication_disposition(false, &Ok(())),
    ] {
        let (_fixture, mut engine, mut session, _record) =
            completed_rearm_route(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
        let candidate = carried_completed_rearm(&mut engine, &mut session);
        let view = engine.view_table.views[0].id();
        let pid = engine.view_table.views[0].pid();
        let request = engine.refresh_queue[&pid].clone();
        let completed = BTreeSet::from([(view, request.serial)]);
        let before = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        // The shared production settlement helper sees ConservativeRetirement
        // for a publication failure as well as destructive cleanup. A real
        // completed receipt does not authorize that positive acknowledgement.
        let outcome = ApplyOutcome {
            disposition,
            ..Default::default()
        };
        engine.settle_applied_exec_rearms([(view, request.serial)], &completed, &outcome);
        assert_eq!(
            !engine.view_table.exec_rearm_views.contains_key(&view),
            disposition == ApplyDisposition::Accepted
        );
        assert_eq!(engine.refresh_queue[&pid], request);
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities(),
            before
        );
        drop(candidate);
    }
    let (_fixture, mut engine, _session, _record) =
        completed_rearm_route(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
    let view = engine.view_table.views[0].id();
    let serial = engine.refresh_queue[&engine.view_table.views[0].pid()].serial;
    engine.settle_applied_exec_rearms(
        [(view, serial)],
        &BTreeSet::new(),
        &ApplyOutcome {
            disposition: ApplyDisposition::ConservativeRetirement,
            ..Default::default()
        },
    );
    assert!(
        !engine.view_table.exec_rearm_views.contains_key(&view),
        "existing destructive conservative settlement remains intact"
    );
}

#[test]
fn automatic_exec_completed_rearm_requires_every_requested_unique_pair() {
    assert_completed_rearm_requires_every_requested_unique_pair(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
}

#[test]
fn automatic_exec_completed_rearm_task_replaced_requires_every_requested_unique_pair() {
    assert_completed_rearm_requires_every_requested_unique_pair(DISCOVERY_EXEC_TASK_REPLACED);
}

fn assert_completed_rearm_requires_every_requested_unique_pair(recovered_class: u8) {
    let (_fixture, engine, mut session, _record) = completed_rearm_route(recovered_class);
    let request = &engine.refresh_queue[&engine.view_table.views[0].pid()];
    for slots in [
        Vec::new(),
        vec![engine.publish.plan.slots[0].clone(), engine.publish.plan.slots[0].clone()],
    ] {
        assert!(
            session
                .prepare_completed_rearm(
                    request.exec_binding.as_ref().unwrap(),
                    &engine.view_table.views[0],
                    request.serial,
                    &slots,
                    &[],
                    &engine.publish.pinned,
                )
                .is_none()
        );
    }
    assert!(engine.publish.plan.slots.len() > 1);
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .forget_retained_target(engine.publish.plan.slots.last().unwrap().index);
    assert!(
        session
            .prepare_completed_rearm(
                request.exec_binding.as_ref().unwrap(),
                &engine.view_table.views[0],
                request.serial,
                &engine.publish.plan.slots,
                &[],
                &engine.publish.pinned,
            )
            .is_none(),
        "the valid prefix cannot mint a successful subset receipt"
    );
}

#[test]
fn automatic_exec_completed_rearm_excludes_ordinary_targets_and_multi_siblings() {
    for grouped in [false, true] {
        let (_fixture, engine, mut session, _record) =
            completed_rearm_route(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
        let request = &engine.refresh_queue[&engine.view_table.views[0].pid()];
        let selected = engine.publish.plan.slots.last().unwrap().clone();
        let spared = &engine.publish.plan.slots[..engine.publish.plan.slots.len() - 1];
        if grouped {
            let mut state = session.pid_continuity.as_ref().unwrap().borrow_mut();
            state.group_all();
            state.fresh_empty_started_ns();
        }
        assert!(
            session
                .prepare_completed_rearm(
                    request.exec_binding.as_ref().unwrap(),
                    &engine.view_table.views[0],
                    request.serial,
                    &engine.publish.plan.slots,
                    std::slice::from_ref(&selected),
                    &engine.publish.pinned,
                )
                .is_none()
        );
        let proof = session.prepare_completed_rearm(
            request.exec_binding.as_ref().unwrap(),
            &engine.view_table.views[0],
            request.serial,
            spared,
            std::slice::from_ref(&selected),
            &engine.publish.pinned,
        );
        assert_eq!(
            proof.is_none(),
            grouped,
            "a connected sibling must not be spared during rebuild"
        );
    }
}

#[test]
fn automatic_exec_completed_rearm_clock_boundaries_and_unavailability_refuse() {
    assert_completed_rearm_clock_boundaries_and_unavailability_refuse(
        DISCOVERY_EXEC_SAME_TASK_CANDIDATE,
    );
}

#[test]
fn automatic_exec_completed_rearm_task_replaced_clock_boundaries_and_unavailability_refuse() {
    assert_completed_rearm_clock_boundaries_and_unavailability_refuse(DISCOVERY_EXEC_TASK_REPLACED);
}

fn assert_completed_rearm_clock_boundaries_and_unavailability_refuse(recovered_class: u8) {
    for case in 0..7 {
        let (_fixture, mut engine, mut session, record) = completed_rearm_route(recovered_class);
        let request = engine.refresh_queue[&engine.view_table.views[0].pid()].clone();
        let mut recovery = engine
            .live_candidate(
                engine.publish.pinned.clone(),
                engine
                    .publish.modules
                    .iter()
                    .map(|module| module.scanned.clone())
                    .collect(),
                Vec::new(),
            )
            .unwrap();
        recovery.delta.replace = recovery.plan.slots.clone();
        {
            let mut state = session.pid_continuity.as_ref().unwrap().borrow_mut();
            match case {
                0 => state.native_clocks.push_back(Some(record.hook_ts_ns)),
                1 => state.native_clocks.push_back(Some(0)),
                2 => state.native_clocks.push_back(None),
                3 => state.completion_clocks.push_back(Some(record.hook_ts_ns)),
                4 => state.completion_clocks.push_back(None),
                _ => (),
            }
        }
        assert!(
            engine
                .apply_candidate(&mut session, recovery, &mut true, false, &[])
                .unwrap()
                .accepted()
        );
        {
            let mut state = session.pid_continuity.as_ref().unwrap().borrow_mut();
            if case == 5 {
                let latest = state
                    .current_pair_times(&engine.publish.plan.slots, &engine.publish.pinned)
                    .into_iter()
                    .map(|(_, _, end)| end)
                    .max()
                    .unwrap();
                state.scripted_read_clocks([Some(latest), Some(latest)]);
                assert_eq!(state.fresh_empty_started_ns(), latest);
            } else {
                state.fresh_empty_started_ns();
            }
            if case == 6 {
                state.clock_offsets = None;
            }
        }
        assert!(
            session
                .prepare_completed_rearm(
                    request.exec_binding.as_ref().unwrap(),
                    &engine.view_table.views[0],
                    request.serial,
                    &engine.publish.plan.slots,
                    &[],
                    &engine.publish.pinned,
                )
                .is_none(),
            "case {case}"
        );
    }
}

#[test]
fn automatic_exec_completed_rearm_mixed_pre_and_post_exec_pairs_refuse() {
    assert_completed_rearm_mixed_pre_and_post_exec_pairs_refuse(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
}

#[test]
fn automatic_exec_completed_rearm_task_replaced_mixed_pre_and_post_exec_pairs_refuse() {
    assert_completed_rearm_mixed_pre_and_post_exec_pairs_refuse(DISCOVERY_EXEC_TASK_REPLACED);
}

fn assert_completed_rearm_mixed_pre_and_post_exec_pairs_refuse(recovered_class: u8) {
    let (_fixture, mut engine, mut session, record) = completed_rearm_route(recovered_class);
    let mut recovery = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine
                .publish.modules
                .iter()
                .map(|module| module.scanned.clone())
                .collect(),
            Vec::new(),
        )
        .unwrap();
    recovery.delta.replace = recovery.plan.slots[..1].to_vec();
    // This side's actual scripted-native timestamp is before the bound EXEC;
    // the other fully registered targets retain their post-EXEC stamps.
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .native_clocks
        .push_back(Some(record.hook_ts_ns - 1));
    assert!(
        engine
            .apply_candidate(&mut session, recovery, &mut true, false, &[])
            .unwrap()
            .accepted()
    );
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .fresh_empty_started_ns();
    let serial = engine.refresh_queue[&engine.view_table.views[0].pid()].serial;
    let candidate = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine
                .publish.modules
                .iter()
                .map(|module| module.scanned.clone())
                .collect(),
            Vec::new(),
        )
        .unwrap();
    let prepared = engine
        .prepare_exec_rearm(&mut session, engine.view_table.views[0].id(), serial, &candidate)
        .unwrap();
    assert!(prepared.preservation.is_none());
    assert!(prepared.completed.is_none());
}

#[test]
fn automatic_exec_completed_rearm_unclassified_recovery_stays_conservative() {
    let (_fixture, mut engine, mut session, _record) =
        completed_rearm_route(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
    let mut record = exec_record_for(engine.view_table.views[0].pid());
    record.pid_tgid |= u64::from(engine.view_table.views[0].pid());
    record.case_id = p11scope_ebpf_common::DISCOVERY_EXEC_UNKNOWN;
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .observe(record);
    engine.dispatch_lifecycle_record(&mut session, &record, &mut PendingViewRetirements::new());
    let mut recovery = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine
                .publish.modules
                .iter()
                .map(|module| module.scanned.clone())
                .collect(),
            Vec::new(),
        )
        .unwrap();
    recovery.delta.replace = recovery.plan.slots.clone();
    assert!(
        engine
            .apply_candidate(&mut session, recovery, &mut true, false, &[])
            .unwrap()
            .accepted()
    );
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .fresh_empty_started_ns();
    let request = &engine.refresh_queue[&engine.view_table.views[0].pid()];
    assert!(
        session
            .prepare_completed_rearm(
                request.exec_binding.as_ref().unwrap(),
                &engine.view_table.views[0],
                request.serial,
                &engine.publish.plan.slots,
                &[],
                &engine.publish.pinned
            )
            .is_none()
    );
    let before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .identities();
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, Vec::new())
            .unwrap()
            .required_complete
    );
    assert_ne!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities(),
        before
    );
}

#[test]
fn automatic_exec_completed_rearm_partial_native_success_cannot_mint_subset() {
    assert_completed_rearm_partial_native_success_cannot_mint_subset(
        DISCOVERY_EXEC_SAME_TASK_CANDIDATE,
    );
}

#[test]
fn automatic_exec_completed_rearm_task_replaced_partial_native_success_cannot_mint_subset() {
    assert_completed_rearm_partial_native_success_cannot_mint_subset(DISCOVERY_EXEC_TASK_REPLACED);
}

fn assert_completed_rearm_partial_native_success_cannot_mint_subset(recovered_class: u8) {
    let (_fixture, mut engine, mut session, _record) = completed_rearm_route(recovered_class);
    let failed = engine.publish.plan.slots.last().unwrap().index;
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .native_failures
        .insert((failed, "p11_entry"));
    let mut recovery = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine
                .publish.modules
                .iter()
                .map(|module| module.scanned.clone())
                .collect(),
            Vec::new(),
        )
        .unwrap();
    recovery.delta.replace = recovery.plan.slots.clone();
    let outcome = engine
        .apply_candidate(&mut session, recovery, &mut true, false, &[])
        .unwrap();
    assert!(outcome.accepted());
    assert!(!outcome.static_failures.is_empty());
    assert!(!engine.publish.plan.is_active(failed));
    let state = session.pid_continuity.as_ref().unwrap().borrow();
    assert!(
        !state
            .identities()
            .iter()
            .any(|(slot, _, _)| *slot == failed)
    );
    assert!(
        state.gap_summary().open,
        "failed recovery retains its physical gap"
    );
    drop(state);
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .fresh_empty_started_ns();
    let request = &engine.refresh_queue[&engine.view_table.views[0].pid()];
    assert!(
        session
            .prepare_completed_rearm(
                request.exec_binding.as_ref().unwrap(),
                &engine.view_table.views[0],
                request.serial,
                &engine.publish.plan.slots,
                &[],
                &engine.publish.pinned
            )
            .is_none()
    );
    assert_eq!(
        engine.view_table.exec_rearm_views[&engine.view_table.views[0].id()],
        Some(request.serial)
    );
}

#[test]
fn automatic_exec_completed_rearm_held_identity_changes_refuse_prepare_and_apply() {
    assert_completed_rearm_held_identity_changes_refuse_prepare_and_apply(
        DISCOVERY_EXEC_SAME_TASK_CANDIDATE,
    );
}

#[test]
fn automatic_exec_completed_rearm_task_replaced_held_identity_changes_refuse_prepare_and_apply() {
    assert_completed_rearm_held_identity_changes_refuse_prepare_and_apply(
        DISCOVERY_EXEC_TASK_REPLACED,
    );
}

fn assert_completed_rearm_held_identity_changes_refuse_prepare_and_apply(recovered_class: u8) {
    let (fixture, mut engine, mut session, _record) = completed_rearm_route(recovered_class);
    let candidate = carried_completed_rearm(&mut engine, &mut session);
    let request = &engine.refresh_queue[&engine.view_table.views[0].pid()];
    for field in 0..2 {
        let mut slots = engine.publish.plan.slots.clone();
        if field == 0 {
            slots[0].file_offset += 1;
        } else {
            slots[0].descriptor_index += 1;
        }
        assert!(
            session
                .prepare_completed_rearm(
                    request.exec_binding.as_ref().unwrap(),
                    &engine.view_table.views[0],
                    request.serial,
                    &slots,
                    &[],
                    &engine.publish.pinned
                )
                .is_none()
        );
    }
    // Other bytes of the same length: a file that was only touched is read
    // again and then accepted.
    let path = fixture.dir.path().join("tabled-provider.so");
    let mut bytes = std::fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    {
        use std::os::unix::fs::FileExt as _;
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at(&bytes, 0).unwrap();
    }
    assert!(engine.view_table.views[0].still_the_same());
    assert!(
        session
            .prepare_completed_rearm(
                request.exec_binding.as_ref().unwrap(),
                &engine.view_table.views[0],
                request.serial,
                &engine.publish.plan.slots,
                &[],
                &engine.publish.pinned
            )
            .is_none()
    );
    assert!(!session.validate_completed_rearm(
        &candidate.exec_completions[0].receipt,
        request.exec_binding.as_ref().unwrap(),
        &engine.view_table.views[0],
        request.serial,
        &engine.publish.pinned
    ));
}

#[test]
fn automatic_exec_completed_rearm_changed_provider_keeps_ordinary_delta_authority() {
    let (mut fixture, mut engine, mut session, _record) =
        completed_rearm_route(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
    let replacement = fixture.replace_mapped_provider();
    engine.inputs.module_hints.push(replacement);
    let before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .identities();
    let calls = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .native_attach_calls;
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, Vec::new())
            .unwrap()
            .required_complete
    );
    let state = session.pid_continuity.as_ref().unwrap().borrow();
    assert!(state.native_attach_calls > calls);
    assert!(before.iter().all(|(slot, _, _)| {
        !state
            .identities()
            .iter()
            .any(|(current, _, _)| slot == current)
    }));
    assert_eq!(state.identities().len(), engine.publish.plan.active_slot_count());
}

#[test]
fn automatic_exec_completed_rearm_health_read_follows_held_registry_validation() {
    let (_fixture, mut engine, mut session, _record) =
        completed_rearm_route(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
    let candidate = carried_completed_rearm(&mut engine, &mut session);
    let request = &engine.refresh_queue[&engine.view_table.views[0].pid()];
    let reads = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .health_reads;
    assert!(session.validate_completed_rearm(
        &candidate.exec_completions[0].receipt,
        request.exec_binding.as_ref().unwrap(),
        &engine.view_table.views[0],
        request.serial,
        &engine.publish.pinned
    ));
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .health_reads,
        reads + 1
    );
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .forget_retained_target(engine.publish.plan.slots[0].index);
    assert!(!session.validate_completed_rearm(
        &candidate.exec_completions[0].receipt,
        request.exec_binding.as_ref().unwrap(),
        &engine.view_table.views[0],
        request.serial,
        &engine.publish.pinned
    ));
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .health_reads,
        reads + 1,
        "held-registry refusal must precede the direct health/cursor callback"
    );
}

#[test]
fn automatic_exec_completed_rearm_final_clock_producer_advance_refuses_before_mutation() {
    assert_completed_rearm_final_clock_producer_advance_refuses_before_mutation(
        DISCOVERY_EXEC_SAME_TASK_CANDIDATE,
    );
}

#[test]
fn automatic_exec_completed_rearm_task_replaced_final_clock_producer_advance_refuses_before_mutation()
 {
    assert_completed_rearm_final_clock_producer_advance_refuses_before_mutation(
        DISCOVERY_EXEC_TASK_REPLACED,
    );
}

fn assert_completed_rearm_final_clock_producer_advance_refuses_before_mutation(
    recovered_class: u8,
) {
    let (_fixture, mut engine, mut session, _record) = completed_rearm_route(recovered_class);
    let candidate = carried_completed_rearm(&mut engine, &mut session);
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let request = engine.refresh_queue[&pid].clone();
    let (identities, calls, frontier) = {
        let mut pairs = session.pid_continuity.as_ref().unwrap().borrow_mut();
        let frontier = pairs.completed_frontier();
        assert_eq!(frontier.0, frontier.1, "production preparation saw empty");
        pairs.advance_producer_during_completed_clock();
        (pairs.identities(), pairs.native_attach_calls, frontier)
    };
    let detach_calls = session
        .detached_slot_indices
        .iter()
        .filter(|slots| !slots.is_empty())
        .count();
    let gap = session.physical_gap_summary();
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();
    let pairs = session.pid_continuity.as_ref().unwrap().borrow();
    let moved = (frontier.0 + 8, frontier.1);
    assert_eq!(pairs.completed_clock_frontiers, [moved]);
    assert_eq!(pairs.completed_frontier(), moved);
    assert_eq!(pairs.completed_health_frontiers.len(), 1);
    assert_eq!(pairs.native_attach_calls, calls);
    assert_eq!(pairs.identities(), identities);
    assert_eq!(
        session
            .detached_slot_indices
            .iter()
            .filter(|slots| !slots.is_empty())
            .count(),
        detach_calls
    );
    assert_eq!(session.physical_gap_summary(), gap);
    assert!(
        outcome.refused(),
        "producer movement during final metadata must refuse the stale completed receipt: final metadata {:?}, health/cursor snapshot {:?}",
        pairs.completed_clock_frontiers,
        pairs.completed_health_frontiers,
    );
    assert_eq!(pairs.completed_health_frontiers, [moved]);
    assert_eq!(engine.refresh_queue[&pid], request);
    assert_eq!(engine.view_table.exec_rearm_views[&view], Some(request.serial));
}

#[test]
fn automatic_exec_completed_rearm_final_clock_unknown_or_incomparable_refuses() {
    let same = Some("time:[7]");
    for (active, children, offsets) in [
        (None, same, Some("monotonic 0 0")),
        (same, None, Some("monotonic 0 0")),
        (same, Some("time:[8]"), Some("monotonic 0 0")),
        (same, same, None),
        (same, same, Some("monotonic 1 0")),
        (same, same, Some("monotonic 0 1")),
        (same, same, Some("monotonic 0 0\nmonotonic 0 0")),
        (same, same, Some("monotonic 0")),
        (same, same, Some("monotonic unknown 0")),
    ] {
        let (_fixture, mut engine, mut session, _record) =
            completed_rearm_route(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
        let candidate = carried_completed_rearm(&mut engine, &mut session);
        let pid = engine.view_table.views[0].pid();
        let view = engine.view_table.views[0].id();
        let request = engine.refresh_queue[&pid].clone();
        let (identities, calls) = {
            let mut pairs = session.pid_continuity.as_ref().unwrap().borrow_mut();
            pairs.script_completed_clock_origins(active, children, offsets);
            (pairs.identities(), pairs.native_attach_calls)
        };
        let detach_calls = session
            .detached_slot_indices
            .iter()
            .filter(|slots| !slots.is_empty())
            .count();
        let outcome = engine
            .apply_candidate(&mut session, candidate, &mut true, false, &[])
            .unwrap();
        assert!(outcome.refused(), "{active:?}/{children:?}/{offsets:?}");
        assert_eq!(engine.refresh_queue[&pid], request);
        assert_eq!(engine.view_table.exec_rearm_views[&view], Some(request.serial));
        let pairs = session.pid_continuity.as_ref().unwrap().borrow();
        assert_eq!(pairs.completed_clock_frontiers.len(), 1);
        assert_eq!(pairs.native_attach_calls, calls);
        assert_eq!(pairs.identities(), identities);
        assert_eq!(
            session
                .detached_slot_indices
                .iter()
                .filter(|slots| !slots.is_empty())
                .count(),
            detach_calls
        );
    }
}
