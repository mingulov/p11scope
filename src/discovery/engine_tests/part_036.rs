
/// H6 slice 1: an EXEC whose rescan re-accepts the same static targets must
/// still run those PID-bound links through detach/replace and rearm
/// loader/exports — never retain them as silently dead. Real held provider
/// files plus the original live processes throughout; only the EXEC hint and
/// the scripted link failures are synthetic. The cgroup twin proves all
/// unchanged global links stay installed, and the failure twins prove no
/// active-without-link publication and no duplicate counts.
#[test]
fn automatic_exec_unchanged_plan_rearms_pid_targets() {
    // --- PID scene: the unchanged plan rearms through detach/replace. ---
    let (_fixture, mut engine, mut session) = exec_rearm_pid_route();
    let pid = engine.view_table.views[0].pid();
    let view_id = engine.view_table.views[0].id();
    let old_context = engine.loader_registry.ids_for_view(view_id)[0];
    let accepted: Vec<(u32, PinnedObjectId, u64)> = engine
        .publish.plan
        .slots
        .iter()
        .map(|slot| (slot.index, slot.object, slot.file_offset))
        .collect();
    let active_before = engine.publish.plan.active_slot_count();
    let modules_before = engine.publish.capture_facts.history.modules.clone();
    let decoded_before = engine.publish.capture_facts.history.decoded.clone();
    let dynamic_before = session.dynamic_attach_calls.len();
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .all(|slot| engine.publish.plan.is_active(slot.index)),
        "precondition: every accepted slot starts active"
    );

    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![exec_record_for(pid)])
        .expect("the exec refresh batch applies");
    assert!(outcome.required_complete);

    let rearmed: Vec<(u32, PinnedObjectId, u64)> = engine
        .publish.plan
        .slots
        .iter()
        .map(|slot| (slot.index, slot.object, slot.file_offset))
        .collect();
    assert_eq!(
        rearmed, accepted,
        "the unchanged plan keeps its object/offset/slot identities"
    );
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .all(|slot| engine.publish.plan.is_active(slot.index)),
        "every rearmed slot is re-linked, never active-without-link"
    );
    assert_eq!(engine.publish.plan.active_slot_count(), active_before);
    let detached: BTreeSet<u32> = session
        .detached_slot_indices
        .iter()
        .flatten()
        .copied()
        .collect();
    let replaced: BTreeSet<u32> = session
        .replaced_slot_indices
        .iter()
        .flatten()
        .copied()
        .collect();
    for (index, _, _) in &accepted {
        assert!(
            detached.contains(index),
            "slot {index} detaches; detach calls: {:?}",
            session.detached_slot_indices
        );
        assert!(
            replaced.contains(index),
            "slot {index} replaces; replace calls: {:?}",
            session.replaced_slot_indices
        );
    }
    let contexts = engine.loader_registry.ids_for_view(view_id);
    assert_eq!(contexts.len(), 1);
    assert_ne!(contexts[0], old_context, "the loader context rearms");
    assert!(
        session.dynamic_attach_calls.len() > dynamic_before,
        "exports rearm through the refreshed context"
    );
    assert_eq!(
        engine.publish.capture_facts.history.modules, modules_before,
        "old totals persist once: nothing zeroed"
    );
    assert_eq!(
        engine.publish.capture_facts.history.decoded, decoded_before,
        "no duplicate decoded facts from the rearm"
    );
    assert!(
        engine
            .view_table.views
            .iter()
            .any(|view| view.id() == view_id && view.still_the_same()),
        "original process custody is retained, never reopened by PID"
    );

    // --- Cgroup twin: both callers' unchanged global links stay installed. ---
    let (_twin, mut engine, mut session, _scope_dir) = exec_rearm_cgroup_twin_route();
    let pid0 = engine.view_table.views[0].pid();
    let sibling_context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];
    let slot_view = |engine: &Engine, object: PinnedObjectId| {
        engine
            .publish.modules
            .iter()
            .find(|module| module.object == object)
            .unwrap_or_else(|| panic!("slot object {object:?} names no retained module"))
            .scanned
            .view
    };
    let first_slots: BTreeSet<u32> = engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| slot_view(&engine, slot.object) == ProcessViewId::for_test(0))
        .map(|slot| slot.index)
        .collect();
    let sibling_slots: BTreeSet<u32> = engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| slot_view(&engine, slot.object) == ProcessViewId::for_test(1))
        .map(|slot| slot.index)
        .collect();
    assert!(
        !first_slots.is_empty() && !sibling_slots.is_empty(),
        "both views must own disjoint static slots"
    );
    assert!(
        first_slots.is_disjoint(&sibling_slots),
        "distinct provider files must not share slots"
    );
    let twin_modules = engine.publish.capture_facts.history.modules.clone();

    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![exec_record_for(pid0)])
        .expect("the twin exec batch applies");
    assert!(outcome.required_complete);
    let detached: BTreeSet<u32> = session
        .detached_slot_indices
        .iter()
        .flatten()
        .copied()
        .collect();
    let replaced: BTreeSet<u32> = session
        .replaced_slot_indices
        .iter()
        .flatten()
        .copied()
        .collect();
    assert_eq!(
        detached,
        BTreeSet::new(),
        "neither caller's unchanged global links detach"
    );
    assert_eq!(
        replaced,
        BTreeSet::new(),
        "neither caller's unchanged global links replace"
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(ProcessViewId::for_test(1)),
        [sibling_context],
        "the sibling caller stays live on its original context"
    );
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .all(|slot| engine.publish.plan.is_active(slot.index)),
        "every slot stays linked after the scoped rearm"
    );
    assert_eq!(
        engine.publish.capture_facts.history.modules, twin_modules,
        "twin totals persist once"
    );

    // --- Single failure: a failed detach deactivates, never publishes. ---
    let (_failed, mut engine, mut session) = exec_rearm_pid_route();
    let pid = engine.view_table.views[0].pid();
    let accepted: Vec<u32> = engine.publish.plan.slots.iter().map(|slot| slot.index).collect();
    let modules_before = engine.publish.capture_facts.history.modules.clone();
    session.fail_slot_detaches([true]);
    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![exec_record_for(pid)])
        .expect("the failed-detach batch still applies");
    for index in &accepted {
        assert!(
            !engine.publish.plan.is_active(*index),
            "slot {index}: a failed detach must deactivate, never publish active-without-link"
        );
    }
    assert_eq!(
        engine.publish.capture_facts.history.modules, modules_before,
        "no duplicate counts from the failed rearm"
    );
    assert!(
        !outcome.required_complete,
        "the failed rearm stays honestly incomplete"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery detach" || skip.subject == "live discovery transaction"
        }),
        "the detach failure stays visible: {:?}",
        engine.publish.counters.object_skips
    );

    // --- Multi failure: a partial group rebuild deactivates only losers. ---
    let (_multi, mut engine, mut session) = exec_rearm_pid_route();
    let pid = engine.view_table.views[0].pid();
    let accepted: Vec<u32> = engine.publish.plan.slots.iter().map(|slot| slot.index).collect();
    let modules_before = engine.publish.capture_facts.history.modules.clone();
    let failed_slot = accepted[0];
    let survivors: Vec<(u32, Option<u64>)> = accepted[1..]
        .iter()
        .map(|index| (*index, Some(7)))
        .collect();
    session.report_slot_rebuilds([DetachOutcome {
        pending: None,
        recompleted: survivors,
        rebuild_failures: vec![(failed_slot, "scripted multi survivor lost".into())],
        rebuilt_groups: 1,
    }]);
    apply_ordinary_batch(&mut engine, &mut session, vec![exec_record_for(pid)])
        .expect("the multi-rebuild batch still applies");
    assert!(
        !engine.publish.plan.is_active(failed_slot),
        "the lost rebuild survivor deactivates, never active-without-link"
    );
    for index in &accepted[1..] {
        assert!(
            engine.publish.plan.is_active(*index),
            "recompleted survivor slot {index} stays linked"
        );
    }
    assert_eq!(
        engine.publish.capture_facts.history.modules, modules_before,
        "no duplicate counts from the partial rebuild"
    );
    assert_eq!(
        engine.losses.multi_rebuild_gaps, 1,
        "the rebuilt group counts exactly one published gap window"
    );
}

/// H6 slice 1: a cold nonleader successor holds no identity receipt when its
/// first calls arrive — physical rearm runs before the first real successor
/// call can be served, the early unknown stays visible, and only actual
/// successor evidence admits nonempty current calls. Everything flows through
/// the ordinary batch path: no manual Session rebind, no map insertion, no
/// fake receipt, no constructor bypass.
#[test]
fn automatic_exec_cold_nonleader_bootstraps_before_image_receipt() {
    let (_fixture, mut engine, mut session) = exec_rearm_pid_route();
    let pid = engine.view_table.views[0].pid();
    let view_id = engine.view_table.views[0].id();
    let old_context = engine.loader_registry.ids_for_view(view_id)[0];
    let accepted: Vec<(u32, PinnedObjectId, u64)> = engine
        .publish.plan
        .slots
        .iter()
        .map(|slot| (slot.index, slot.object, slot.file_offset))
        .collect();

    // Cold: no successor evidence of any kind exists yet.
    assert_eq!(
        engine.loader.loader_records_accepted, 0,
        "no loader receipt before the successor acts"
    );
    assert!(
        engine.publish.capture_facts.history.selections.is_empty(),
        "no current calls before the successor acts"
    );
    assert!(
        engine.selection.selection_claims.is_empty(),
        "no continuity claim before the successor acts"
    );

    // The EXEC plus an early successor call that no receipt could serve: its
    // binding is unknown because the successor was never admitted.
    let mut early = successful_selection_record(pid, u64::MAX, 0);
    early.hook_ts_ns = crate::attach::monotonic_ns().unwrap();
    let outcome =
        apply_ordinary_batch(&mut engine, &mut session, vec![exec_record_for(pid), early])
            .expect("the exec plus early-call batch applies");
    assert!(
        !outcome.required_complete,
        "the refused early call keeps the batch honestly incomplete"
    );

    // Physical rearm ran inside that batch, before any successor call served.
    let contexts = engine.loader_registry.ids_for_view(view_id);
    assert_eq!(contexts.len(), 1);
    let rearmed = contexts[0];
    assert_ne!(rearmed, old_context, "the loader rearms for the successor");
    let detached: BTreeSet<u32> = session
        .detached_slot_indices
        .iter()
        .flatten()
        .copied()
        .collect();
    let replaced: BTreeSet<u32> = session
        .replaced_slot_indices
        .iter()
        .flatten()
        .copied()
        .collect();
    for (index, _, _) in &accepted {
        assert!(
            detached.contains(index),
            "slot {index} detaches before the first served successor call"
        );
        assert!(
            replaced.contains(index),
            "slot {index} replaces before the first served successor call"
        );
    }

    // Early unknown stays visible: rejected, counted, never retro-named.
    assert!(
        engine.publish.capture_facts.history.selections.is_empty(),
        "the early call attributes to nothing"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live interface selection"
                && skip.reason == "a selection record named an unknown capture-local binding"
        }),
        "the early unknown stays visible: {:?}",
        engine.publish.counters.object_skips
    );

    // Actual successor evidence through the rearmed endpoints: a live call
    // against the freshly admitted successor binding is served.
    let successor = engine
        .selection.selection_bindings
        .values()
        .find(|binding| binding.context == rearmed && binding.attached && !binding.retired)
        .copied()
        .expect("the rearm admits a successor binding from real evidence");
    let mut call = successful_selection_record(pid, successor.id, 0);
    call.hook_ts_ns = crate::attach::monotonic_ns().unwrap();
    apply_ordinary_batch(&mut engine, &mut session, vec![call])
        .expect("the successor call batch applies");
    assert!(
        !engine.publish.capture_facts.history.selections.is_empty(),
        "the actual receipt supports nonempty current calls"
    );
    assert!(
        engine.selection.selection_bindings[&successor.id].observed,
        "the successor call is observed on its own binding"
    );
    assert!(
        engine
            .view_table.views
            .iter()
            .any(|view| view.id() == view_id && view.still_the_same()),
        "original custody bootstraps the successor; no rebind by scalar PID"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live interface selection"
                && skip.reason == "a selection record named an unknown capture-local binding"
        }),
        "recovery never erases the early unknown"
    );
}

/// H6 slice 1 abort twin: a forcing tick that aborts after lowering — here the
/// post-retirement target preflight refuses — retains both the refresh request
/// and the exec marker, so the retry still runs the unchanged PID-bound links
/// through detach/replace instead of completing with dead links attached.
#[test]
fn automatic_exec_aborted_tick_retry_still_rearms_pid_targets() {
    let (_fixture, mut engine, mut session) = exec_rearm_pid_route();
    let pid = engine.view_table.views[0].pid();
    let view_id = engine.view_table.views[0].id();
    let old_context = engine.loader_registry.ids_for_view(view_id)[0];
    let accepted: Vec<(u32, PinnedObjectId, u64)> = engine
        .publish.plan
        .slots
        .iter()
        .map(|slot| (slot.index, slot.object, slot.file_offset))
        .collect();
    let active_before = engine.publish.plan.active_slot_count();
    let modules_before = engine.publish.capture_facts.history.modules.clone();
    let preflights_before = session.preflight_targets.borrow().len();

    // The first admission preflight passes; the post-retirement one — after
    // lowering — refuses, aborting the forcing tick without mutating links.
    session.refuse_preflights([false, true]);
    let aborted = apply_ordinary_batch(&mut engine, &mut session, vec![exec_record_for(pid)])
        .expect("the aborted exec batch still applies");
    assert_eq!(
        session.preflight_targets.borrow().len(),
        preflights_before + 2,
        "the aborted tick returned at its second (post-retirement) preflight"
    );
    assert!(
        session
            .detached_slot_indices
            .iter()
            .all(|call| call.is_empty()),
        "the aborted tick detaches nothing: {:?}",
        session.detached_slot_indices
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the aborted tick retains the refresh request for retry"
    );
    assert!(
        engine.view_table.exec_rearm_views.contains_key(&view_id),
        "the aborted tick retains the exec marker for the retry"
    );
    assert!(
        aborted.required_complete,
        "the aborted tick reports its batch outcome; the retained request plus the published gap below drive the honest retry"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live inventory transaction"
                && skip.reason
                    == "post-retirement candidate preflight failed; conservative retirements were committed and additions were blocked"
        }),
        "the post-retirement refusal stays visible: {:?}",
        engine.publish.counters.object_skips
    );

    // The retry — no fresh EXEC — still forces the unchanged links through
    // detach/replace and completes with everything re-linked.
    let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("the retry batch applies");
    assert!(outcome.required_complete);
    let rearmed: Vec<(u32, PinnedObjectId, u64)> = engine
        .publish.plan
        .slots
        .iter()
        .map(|slot| (slot.index, slot.object, slot.file_offset))
        .collect();
    assert_eq!(
        rearmed, accepted,
        "the retry keeps its object/offset/slot identities"
    );
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .all(|slot| engine.publish.plan.is_active(slot.index)),
        "every retried slot is re-linked, never active-without-link"
    );
    assert_eq!(engine.publish.plan.active_slot_count(), active_before);
    let detached: BTreeSet<u32> = session
        .detached_slot_indices
        .iter()
        .flatten()
        .copied()
        .collect();
    let replaced: BTreeSet<u32> = session
        .replaced_slot_indices
        .iter()
        .flatten()
        .copied()
        .collect();
    for (index, _, _) in &accepted {
        assert!(
            detached.contains(index),
            "retry slot {index} detaches; detach calls: {:?}",
            session.detached_slot_indices
        );
        assert!(
            replaced.contains(index),
            "retry slot {index} replaces; replace calls: {:?}",
            session.replaced_slot_indices
        );
    }
    let contexts = engine.loader_registry.ids_for_view(view_id);
    assert_eq!(contexts.len(), 1);
    assert_ne!(contexts[0], old_context, "the loader rearms on the retry");
    assert_eq!(
        engine.publish.capture_facts.history.modules, modules_before,
        "retry totals persist once: nothing zeroed, nothing duplicated"
    );
    assert!(
        engine
            .view_table.views
            .iter()
            .any(|view| view.id() == view_id && view.still_the_same()),
        "original process custody is retained, never reopened by PID"
    );
    assert!(
        !engine.view_table.exec_rearm_views.contains_key(&view_id),
        "the completed rearm clears the marker"
    );
}

#[test]
fn selection_bindings_reuse_existing_physical_attachments() {
    let (_fixture, mut engine, mut session) = initial_export_route();
    engine.publish.modules[0]
        .scanned
        .exports
        .push("C_GetInterface".into());
    session.dynamic_attach_reports_added = true;
    let mut additions_allowed = true;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);

    engine.attach_initial_exports(
        &mut session,
        &mut additions_allowed,
        &mut pending,
        &mut closure,
    );
    assert_eq!(session.dynamic_attach_calls.len(), 3);
    assert_eq!(
        session
            .dynamic_attach_calls
            .iter()
            .filter(|export| export.abi != HookAbi::Interface)
            .map(|export| export.cookie)
            .collect::<BTreeSet<_>>()
            .len(),
        2
    );
    assert_eq!(engine.selection.selection_bindings.len(), 1);
    assert!(engine.selection.selection_bindings[&1].attached);
    let context_case_id = (engine.selection.selection_bindings[&1].context.get() - 1) as u8;
    assert_eq!(
        session
            .dynamic_attach_calls
            .iter()
            .find(|export| export.abi == HookAbi::FunctionList)
            .unwrap()
            .cookie,
        export_attach_cookie(
            engine.selection.selection_bindings[&1].object.0,
            context_case_id,
            engine.inputs.hooks.id("C_GetFunctionList").unwrap(),
        )
        .unwrap()
    );
    assert_eq!(
        session
            .dynamic_attach_calls
            .iter()
            .find(|export| export.abi == HookAbi::InterfaceList)
            .unwrap()
            .cookie,
        export_attach_cookie(
            engine.selection.selection_bindings[&1].object.0,
            context_case_id,
            engine.inputs.hooks.id("C_GetInterfaceList").unwrap(),
        )
        .unwrap()
    );
    assert_eq!(
        session
            .dynamic_attach_calls
            .iter()
            .find(|export| export.abi == HookAbi::Interface)
            .unwrap()
            .cookie,
        engine.selection.selection_bindings[&1].id
    );
    assert!(additions_allowed && pending.is_empty() && closure.required_complete());

    engine.attach_initial_exports(
        &mut session,
        &mut additions_allowed,
        &mut pending,
        &mut closure,
    );
    assert_eq!(session.dynamic_attach_calls.len(), 3);
    assert_eq!(engine.selection.selection_bindings.len(), 1);
}

#[test]
fn two_view_selection_claims_retire_independently() {
    let (mut fixture, mut engine, mut session, first_binding) = attached_selection_route();
    let provider_path = PathBuf::from(&engine.publish.modules[0].scanned.path);
    let peer_pid = fixture.spawn_peer();
    let second_view = ProcessView::open(ProcessViewId::for_test(1), peer_pid).unwrap();
    let second_view_id = second_view.id();
    let (cgroup_engine, _scope_dir) = engine_over_cgroup_naming(&[engine.view_table.views[0].pid(), peer_pid]);
    engine.inputs.scope = cgroup_engine.inputs.scope;
    let provider = engine
        .publish.pinned
        .owned_timing_key(first_binding.object)
        .unwrap();
    let first_table = selection_only_table(
        &engine,
        first_binding,
        0x20,
        &[("C_Initialize", 0x100)],
        Vec::new(),
    );
    let result = SelectionRequest {
        name: SelectionNameClass::ExactStandard,
        version: SelectionVersionClass::V3_0,
        flags: 0,
    };
    let (claims, tables, pending) = engine
        .propose_selection_claim(&first_binding, provider, &first_table, &result)
        .unwrap();
    let raw_modules: Vec<ScannedModule> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    // Empty claimless set, preserved exactly: authorize every ridden view.
    let fresh: BTreeSet<ProcessViewId> = raw_modules.iter().map(|module| module.view).collect();
    let candidate = engine
        .live_candidate_with_selection(
            engine.publish.pinned.clone(),
            raw_modules,
            claims,
            tables,
            pending,
            &fresh,
            &BTreeSet::new(),
        )
        .unwrap();
    engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();

    let mut mapped = None;
    for _ in 0..200 {
        let maps = parse_maps(&std::fs::read(format!("/proc/{peer_pid}/maps")).unwrap()).unwrap();
        let map_index = MapIndex::new(&maps).expect("the peer maps snapshot is valid");
        mapped = maps.iter().find_map(|mapping| {
            matches!(
                map_index.resolve(mapping.start),
                Resolved::File {
                    path: MappedPath::Usable(ref path),
                    ..
                } if path == &provider_path
            )
            .then(|| mapping.clone())
        });
        if mapped.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let mut second_module = mapped_object(
        &second_view,
        &mapped.expect("the peer seed provider is mapped"),
        &provider_path,
    );
    second_module.exports = vec![
        "C_GetFunctionList".into(),
        "C_GetInterfaceList".into(),
        "C_GetInterface".into(),
    ];
    let mut candidate_pinned = engine.publish.pinned.clone();
    assert!(
        candidate_pinned
            .absorb(pin_test_module(&second_view, &second_module))
            .is_empty()
    );
    engine.view_table.ids.set_next(2);
    let raw_modules = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .chain([second_module.clone()])
        .collect();
    let candidate = engine
        .live_candidate(candidate_pinned, raw_modules, Vec::new())
        .unwrap();
    assert!(
        engine
            .apply_candidate(&mut session, candidate, &mut true, false, &[&second_view],)
            .unwrap()
            .accepted()
    );
    engine.view_table.views.push(second_view);
    engine
        .arm_loader_or_partial(
            1,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let (retire, complete, skipped, _) =
        engine.attach_refreshed_exports(second_view_id, &mut session, &mut true);
    assert!(!retire && complete && !skipped);
    let second_binding = *engine
        .selection.selection_bindings
        .values()
        .find(|binding| binding.view == second_view_id)
        .unwrap();
    let second_table = selection_only_table(
        &engine,
        second_binding,
        0x20,
        &[("C_Initialize", 0x100)],
        Vec::new(),
    );
    let (claims, tables, pending) = engine
        .propose_selection_claim(
            &second_binding,
            engine
                .publish.pinned
                .owned_timing_key(second_binding.object)
                .unwrap(),
            &second_table,
            &result,
        )
        .unwrap();
    let raw_modules: Vec<ScannedModule> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    // Empty claimless set, preserved exactly: authorize every ridden view.
    let fresh: BTreeSet<ProcessViewId> = raw_modules.iter().map(|module| module.view).collect();
    let candidate = engine
        .live_candidate_with_selection(
            engine.publish.pinned.clone(),
            raw_modules,
            claims,
            tables,
            pending,
            &fresh,
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(
        engine
            .apply_candidate(&mut session, candidate, &mut true, false, &[])
            .unwrap()
            .accepted()
    );

    let selection_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == 0x100)
        .map(|slot| slot.index)
        .unwrap();
    assert_eq!(engine.selection.selection_claims.len(), 2);
    assert_eq!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| slot.file_offset == 0x100 && engine.publish.plan.is_active(slot.index))
            .count(),
        1
    );
    let raw_modules = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), raw_modules, Vec::new())
        .unwrap();
    let mut first_retirement = ScriptedSession::losing_generation_at_attach(engine.view_table.views[0].pid());
    let first_outcome = engine
        .apply_candidate(&mut first_retirement, candidate, &mut true, false, &[])
        .unwrap();

    assert!(!first_outcome.accepted());
    assert!(
        engine.selection.selection_bindings[&first_binding.id].retired,
        "retiring the first view must retire its binding ID"
    );
    assert!(!engine.selection.selection_bindings[&second_binding.id].retired);
    assert_eq!(engine.selection.selection_claims.len(), 1);
    assert_eq!(
        engine.selection.selection_claims.keys().next().unwrap().binding_id,
        second_binding.id
    );
    assert!(engine.publish.plan.is_active(selection_slot));
    assert_eq!(first_retirement.detached_slots.iter().sum::<usize>(), 0);

    let mut delayed: DiscoveryRecord = unsafe { std::mem::zeroed() };
    delayed.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    delayed.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    delayed.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    delayed.interface_index = DISCOVERY_VERSION_V3_0;
    delayed.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    delayed.selection_version_class = DISCOVERY_VERSION_V3_0;
    delayed.binding_id = first_binding.id;
    assert_eq!(
        engine.process_selection_record(&QueuedDiscoveryRecord {
            record: delayed,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }),
        DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed)
    );

    let mut usable: DiscoveryRecord = unsafe { std::mem::zeroed() };
    usable.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    usable.pid_tgid = u64::from(engine.view_table.views[1].pid()) << 32;
    usable.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    usable.interface_index = DISCOVERY_VERSION_V3_0;
    usable.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    usable.selection_version_class = DISCOVERY_VERSION_V3_0;
    usable.return_rv = 1;
    usable.binding_id = second_binding.id;
    assert_eq!(
        engine.process_selection_record(&QueuedDiscoveryRecord {
            record: usable,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }),
        DiscoveryRecordOutcome::applied(false, true)
    );

    let raw_modules = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), raw_modules, Vec::new())
        .unwrap();
    let mut second_retirement = ScriptedSession::losing_generation_at_attach(peer_pid);
    let second_outcome = engine
        .apply_candidate(&mut second_retirement, candidate, &mut true, false, &[])
        .unwrap();
    assert!(!second_outcome.accepted());
    assert_eq!(second_retirement.detached_slots.iter().sum::<usize>(), 1);
    assert!(!engine.publish.plan.is_active(selection_slot));
    assert!(engine.selection.selection_bindings[&second_binding.id].retired);
    assert!(engine.selection.selection_claims.is_empty());
    assert!(engine.selection.selection_tables.is_empty());
}

#[test]
fn aggregate_policy_creates_no_selection_bindings() {
    let (_fixture, mut engine, mut session) = initial_export_route();
    engine.publish.modules[0].scanned.exports = vec!["C_GetInterface".into()];
    session.capture_policy = Some(CapturePolicy::AggregateOnly);
    session.dynamic_attach_reports_added = true;
    let mut additions_allowed = true;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);

    engine.attach_initial_exports(
        &mut session,
        &mut additions_allowed,
        &mut pending,
        &mut closure,
    );

    assert!(session.dynamic_attach_calls.is_empty());
    assert!(engine.selection.selection_bindings.is_empty());
    assert_eq!(engine.selection.next_selection_binding_id, Some(1));
    assert!(closure.required_complete());
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject.contains("selection") || skip.reason.contains("selection")
        })
    );
}
