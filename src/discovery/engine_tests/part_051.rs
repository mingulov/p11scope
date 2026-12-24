
/// Two disjoint attach groups: retiring part of group A closes over A
/// only. A's kept mate is deactivated with it and, being pre-arm
/// declared, keeps its real attach stamp for assembly; group B stays
/// linked and active, and no physical gap opens.
#[test]
fn an_ended_pid_retirement_closes_over_the_disturbed_group_only() {
    let (mut fixture, mut engine, mut session) = continuity_route();
    let slots = engine.publish.plan.slots.clone();
    assert!(
        slots.len() >= 3,
        "the route needs two groups and a kept mate"
    );
    let mate = slots[0].clone();
    let retired = vec![slots[1].clone()];
    let group_a = vec![mate.index, slots[1].index];
    let group_b: Vec<u32> = slots[2..].iter().map(|slot| slot.index).collect();
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .group_by(&[group_a.clone(), group_b.clone()]);
    let mate_key = plan::AttachKey::of(&mate);
    let b_key = plan::AttachKey::of(&slots[2]);
    engine.prearm_watch.prearm.install_watch_for_test(
        mate.object,
        crate::prearm_module::PrearmWatch::new(BTreeSet::from([mate_key, b_key])),
    );
    session.scripted_stamps.insert(mate.index, 4242);
    session.scripted_stamps.insert(slots[2].index, 4343);
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let owner = engine.view_table.views.remove(0);
    assert!(
        session
            .prepare_ended_pid_retirement(&owner, &retired)
            .is_none(),
        "premise: a grouped subset has no narrowed proof"
    );
    let proof = session
        .prepare_ended_pid_retirement(&owner, &slots)
        .unwrap();
    let closure: Vec<u32> = proof
        .group_closure(&retired)
        .expect("the retired slot is in the proof")
        .iter()
        .map(|slot| slot.index)
        .collect();
    assert_eq!(closure, group_a, "the closure is group A only");
    let ended = PendingEndedPidRetirement { owner, proof };
    let mut plan = engine.publish.plan.clone();
    plan.deactivate(slots[1].index);
    let candidate = LiveCandidate {
        pinned: std::mem::replace(&mut engine.publish.pinned, PinnedObjects::empty()),
        modules: Vec::new(),
        plan,
        delta: plan::AttachDelta {
            new: Vec::new(),
            replace: Vec::new(),
            retire: retired,
        },
        views: BTreeSet::new(),
        corroboration: Vec::new(),
        manifest_fallbacks: Vec::new(),
        selection_claims: BTreeMap::new(),
        selection_tables: BTreeMap::new(),
        selection_admission: None,
        manifest_selection_admissions: Vec::new(),
        manifest_inventory_slots: BTreeMap::new(),
        loader_plan_proof: None,
        exec_preservations: Vec::new(),
        exec_completions: Vec::new(),
        asked_getters: BTreeSet::new(),
        built_by_full_rebuild: false,
        left_out: false,
        modules_unchanged: false,
    };
    let outcome = engine
        .apply_candidate_with_ended(
            &mut session,
            candidate,
            &mut true,
            true,
            &[],
            Some(&ended),
            None,
        )
        .unwrap();
    assert!(!outcome.detach_failed);
    assert!(
        !engine.publish.plan.is_active(mate.index),
        "A's kept mate is deactivated"
    );
    for index in &group_b {
        assert!(
            engine.publish.plan.is_active(*index),
            "group B slot {index} stays active"
        );
        assert!(
            session.has_slot_link(*index),
            "group B slot {index} stays linked"
        );
    }
    assert!(!session.has_slot_link(mate.index), "group A detached whole");
    assert_eq!(
        engine.prearm_watch.prearm.ended_pid_stamp(mate_key),
        Some(4242),
        "the deactivated declared mate keeps its attach stamp"
    );
    assert_eq!(
        engine.prearm_watch.prearm.ended_pid_stamp(b_key),
        None,
        "a slot still active keeps reading its current stamp"
    );
    assert_eq!(session.physical_gap_summary().episodes, 0);
}

/// Twin: an ended original whose candidate retires nothing (a pre-arm
/// watch keeps every grouped slot) detaches nothing and keeps every slot
/// active, so the watch's declared keys keep their attach stamps for
/// evidence assembly.
#[test]
fn an_ended_pid_retirement_retiring_nothing_keeps_every_grouped_slot() {
    let (mut fixture, mut engine, mut session) = continuity_route();
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .group_all();
    let slots = engine.publish.plan.slots.clone();
    assert!(slots.len() >= 2, "the route needs grouped slots");
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let owner = engine.view_table.views.remove(0);
    let proof = session
        .prepare_ended_pid_retirement(&owner, &slots)
        .unwrap();
    assert!(
        proof.group_closure(&[]).is_none(),
        "an empty selection closes over nothing"
    );
    let ended = PendingEndedPidRetirement { owner, proof };
    let candidate = LiveCandidate {
        pinned: std::mem::replace(&mut engine.publish.pinned, PinnedObjects::empty()),
        modules: Vec::new(),
        plan: engine.publish.plan.clone(),
        delta: plan::AttachDelta {
            new: Vec::new(),
            replace: Vec::new(),
            retire: Vec::new(),
        },
        views: BTreeSet::new(),
        corroboration: Vec::new(),
        manifest_fallbacks: Vec::new(),
        selection_claims: BTreeMap::new(),
        selection_tables: BTreeMap::new(),
        selection_admission: None,
        manifest_selection_admissions: Vec::new(),
        manifest_inventory_slots: BTreeMap::new(),
        loader_plan_proof: None,
        exec_preservations: Vec::new(),
        exec_completions: Vec::new(),
        asked_getters: BTreeSet::new(),
        built_by_full_rebuild: false,
        left_out: false,
        modules_unchanged: false,
    };
    let outcome = engine
        .apply_candidate_with_ended(
            &mut session,
            candidate,
            &mut true,
            true,
            &[],
            Some(&ended),
            None,
        )
        .unwrap();
    assert!(!outcome.detach_failed);
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        slots.len(),
        "no kept slot is deactivated when nothing retires"
    );
    assert!(
        !session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities()
            .is_empty(),
        "the group stays linked"
    );
    assert_eq!(session.physical_gap_summary().episodes, 0);
}

/// NoneNoContext: zero contexts with an ordinary queued refresh (no typed
/// deferred mark) files. Queue presence alone never retries.
#[test]
fn manifest_getter_attach_with_unmarked_queued_refresh_files_the_gap() {
    let sleeps = e06_spawn_sleeps(1);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let (path, offset) = executable_file_mapping(pid);
    let (manifest, pins) = manifest_and_pins_for(&path);
    let mut manifest = with_getters(manifest, &[("C_GetFunctionList", 0, offset + 0x10)]);
    manifest.surfaces.clear();
    assert!(crate::manifest_input::is_getter_only(&manifest));
    let _ = engine.publish.pinned.absorb(pins);
    engine.inputs.manifests = vec![manifest];
    engine.inputs.manifest_ordinals = vec![0];
    engine.getter.getter_loader_views.insert(view);
    assert!(!engine.loader_arming_gated(view));
    assert!(engine.loader_registry.ids_for_view(view).is_empty());
    assert!(
        engine.request_refresh(pid, crate::attach::monotonic_ns()),
        "an ordinary rescan request queues"
    );
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_some_and(|request| request.deferred_rearm.is_none()),
        "ordinary requests carry no deferred mark"
    );
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let outcome = engine.attach_manifest_getters(view, &mut session, &mut additions_allowed);
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// Fail-closed twin: two attached contexts are ambiguous even beside a
/// marked queued refresh — the count wins, the gap still files. (There is
/// no ambiguity escape through the getter path: for getter-only views it
/// is the only site that can file.)
#[test]
fn manifest_getter_attach_with_two_attached_contexts_still_files_the_gap() {
    use scopekit_elf::SymbolFact;

    let sleeps = e06_spawn_sleeps(1);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let (path, offset) = executable_file_mapping(pid);
    let (manifest, pins) = manifest_and_pins_for(&path);
    let mut manifest = with_getters(manifest, &[("C_GetFunctionList", 0, offset + 0x10)]);
    manifest.surfaces.clear();
    assert!(crate::manifest_input::is_getter_only(&manifest));
    let _ = engine.publish.pinned.absorb(pins);
    engine.inputs.manifests = vec![manifest];
    engine.inputs.manifest_ordinals = vec![0];
    for hook in [0x2100u64, 0x2200u64] {
        let spec = LoaderContextSpec {
            view,
            loader: PinnedObjectId(9),
            mapping: Some(MapEntry {
                start: 0x4000,
                end: 0x5000,
                file_offset: 0x2000,
                permissions: *b"r-xp",
                device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
                inode: 7,
                raw_path: Some(b"/lib/ld.so".to_vec()),
            }),
            hook: SymbolFact {
                virtual_address: hook,
                file_offset: hook,
            },
            state_address: None,
        };
        let prepared = engine.loader_registry.preflight(spec).unwrap();
        let context = engine.loader_registry.prepare(prepared).unwrap();
        engine.loader_registry.mark_attached(context).unwrap();
    }
    assert_eq!(engine.loader_registry.ids_for_view(view).len(), 2);
    assert!(
        engine.request_refresh(pid, crate::attach::monotonic_ns()),
        "a refresh queues beside the ambiguity"
    );
    engine.refresh_queue.get_mut(&pid).unwrap().deferred_rearm = Some(view);
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let outcome = engine.attach_manifest_getters(view, &mut session, &mut additions_allowed);
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// NoneNoContext with a non-empty registry: prepared-but-unattached contexts
/// are not a deferred re-arm, so even a marked queued refresh files.
#[test]
fn manifest_getter_attach_with_unattached_contexts_and_mark_still_files_the_gap() {
    use scopekit_elf::SymbolFact;

    let sleeps = e06_spawn_sleeps(1);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let (path, offset) = executable_file_mapping(pid);
    let (manifest, pins) = manifest_and_pins_for(&path);
    let mut manifest = with_getters(manifest, &[("C_GetFunctionList", 0, offset + 0x10)]);
    manifest.surfaces.clear();
    assert!(crate::manifest_input::is_getter_only(&manifest));
    let _ = engine.publish.pinned.absorb(pins);
    engine.inputs.manifests = vec![manifest];
    engine.inputs.manifest_ordinals = vec![0];
    engine.getter.getter_loader_views.insert(view);
    assert!(!engine.loader_arming_gated(view));
    let spec = LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let prepared = engine.loader_registry.preflight(spec).unwrap();
    let _context = engine.loader_registry.prepare(prepared).unwrap();
    assert_eq!(engine.loader_registry.ids_for_view(view).len(), 1);
    assert!(
        engine.request_refresh(pid, crate::attach::monotonic_ns()),
        "a refresh queues beside the unattached context"
    );
    engine.refresh_queue.get_mut(&pid).unwrap().deferred_rearm = Some(view);
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let outcome = engine.attach_manifest_getters(view, &mut session, &mut additions_allowed);
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// Healthy twin: a typed deferred re-arm retries once with no gap, then the
/// landed re-arm attaches the getter with no gap.
#[test]
fn manifest_getter_attach_with_deferred_rearm_mark_retries_then_attaches_without_a_gap() {
    use scopekit_elf::SymbolFact;

    let sleeps = e06_spawn_sleeps(1);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let (path, offset) = executable_file_mapping(pid);
    let (manifest, pins) = manifest_and_pins_for(&path);
    let mut manifest = with_getters(manifest, &[("C_GetFunctionList", 0, offset + 0x10)]);
    manifest.surfaces.clear();
    assert!(crate::manifest_input::is_getter_only(&manifest));
    let _ = engine.publish.pinned.absorb(pins);
    engine.inputs.manifests = vec![manifest];
    engine.inputs.manifest_ordinals = vec![0];
    engine.getter.getter_loader_views.insert(view);
    assert!(!engine.loader_arming_gated(view));
    assert!(engine.loader_registry.ids_for_view(view).is_empty());
    assert!(
        engine.request_refresh(pid, crate::attach::monotonic_ns()),
        "the deferred arm's re-arm request queues"
    );
    engine.refresh_queue.get_mut(&pid).unwrap().deferred_rearm = Some(view);
    let mut session = ScriptedSession::with_records([], 0);
    session.dynamic_attach_reports_added = true;
    let mut additions_allowed = true;
    let outcome = engine.attach_manifest_getters(view, &mut session, &mut additions_allowed);
    assert_eq!(outcome, (false, false, true, false));
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live manifest getter hook"),
        "the retry files nothing: {:?}",
        engine.publish.counters.object_skips
    );
    // The re-arm lands next pass: one context attaches and the fresh arm
    // attempt consumes the mark.
    let spec = LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let prepared = engine.loader_registry.preflight(spec).unwrap();
    let context = engine.loader_registry.prepare(prepared).unwrap();
    engine.loader_registry.mark_attached(context).unwrap();
    engine.refresh_queue.get_mut(&pid).unwrap().deferred_rearm = None;
    let outcome = engine.attach_manifest_getters(view, &mut session, &mut additions_allowed);
    assert_ne!(
        outcome,
        (false, false, true, false),
        "the landed re-arm attaches instead of retrying"
    );
    assert!(
        session
            .dynamic_export_links
            .iter()
            .any(|link| link.0 == context),
        "the getter attached under the loader context: {:?}",
        session.dynamic_export_links
    );
    // The no-unique-context gap stays absent across retry plus attach.
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "no no-context gap across retry plus attach: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Getter-path settlement: a no-context row the manifest getter attach
/// filed for a view whose loader context later attaches is withdrawn at
/// capture end, like the refreshed-export row.
#[test]
fn manifest_getter_no_context_row_withdraws_at_capture_end_once_the_view_attaches() {
    use scopekit_elf::SymbolFact;

    let sleeps = e06_spawn_sleeps(1);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let (path, offset) = executable_file_mapping(pid);
    let (manifest, pins) = manifest_and_pins_for(&path);
    let mut manifest = with_getters(manifest, &[("C_GetFunctionList", 0, offset + 0x10)]);
    manifest.surfaces.clear();
    assert!(crate::manifest_input::is_getter_only(&manifest));
    let _ = engine.publish.pinned.absorb(pins);
    engine.inputs.manifests = vec![manifest];
    engine.inputs.manifest_ordinals = vec![0];
    engine.getter.getter_loader_views.insert(view);
    let mut session = ScriptedSession::with_records([], 0);
    session.dynamic_attach_reports_added = true;
    let mut additions_allowed = true;
    let outcome = engine.attach_manifest_getters(view, &mut session, &mut additions_allowed);
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "precondition: the transient filed its row: {:?}",
        engine.publish.counters.object_skips
    );
    // The arm lands on a later pass: one attached context, getters attach.
    let spec = LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let prepared = engine.loader_registry.preflight(spec).unwrap();
    let context = engine.loader_registry.prepare(prepared).unwrap();
    engine.loader_registry.mark_attached(context).unwrap();
    let _ = engine.attach_manifest_getters(view, &mut session, &mut additions_allowed);
    engine.settle_terminal_drain();
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "the landed retry withdraws its getter row at capture end: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        !engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "the plan getter row withdraws with the counter row: {:?}",
        engine.publish.plan.skipped
    );
}

/// Getter-path guard twin: a view that never gains a context keeps its
/// filed getter row at capture end.
#[test]
fn manifest_getter_no_context_row_stays_at_capture_end_when_the_view_never_attaches() {
    let sleeps = e06_spawn_sleeps(1);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let (path, offset) = executable_file_mapping(pid);
    let (manifest, pins) = manifest_and_pins_for(&path);
    let mut manifest = with_getters(manifest, &[("C_GetFunctionList", 0, offset + 0x10)]);
    manifest.surfaces.clear();
    assert!(crate::manifest_input::is_getter_only(&manifest));
    let _ = engine.publish.pinned.absorb(pins);
    engine.inputs.manifests = vec![manifest];
    engine.inputs.manifest_ordinals = vec![0];
    engine.getter.getter_loader_views.insert(view);
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let outcome = engine.attach_manifest_getters(view, &mut session, &mut additions_allowed);
    assert_eq!(outcome, (false, false, false, false));
    engine.settle_terminal_drain();
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "an unlanded getter arm keeps its row: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Getter settlement cause twin: a getter ambiguity files a permanent
/// row. A later collapse to one attached context lets the attach
/// proceed, but the row stays.
#[test]
fn manifest_getter_ambiguous_row_stays_at_capture_end_when_the_ambiguity_collapses_to_unique() {
    use scopekit_elf::SymbolFact;

    let sleeps = e06_spawn_sleeps(1);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let (path, offset) = executable_file_mapping(pid);
    let (manifest, pins) = manifest_and_pins_for(&path);
    let mut manifest = with_getters(manifest, &[("C_GetFunctionList", 0, offset + 0x10)]);
    manifest.surfaces.clear();
    assert!(crate::manifest_input::is_getter_only(&manifest));
    let _ = engine.publish.pinned.absorb(pins);
    engine.inputs.manifests = vec![manifest];
    engine.inputs.manifest_ordinals = vec![0];
    engine.getter.getter_loader_views.insert(view);
    let mut contexts = Vec::new();
    for hook in [0x2100u64, 0x2200u64] {
        let spec = LoaderContextSpec {
            view,
            loader: PinnedObjectId(9),
            mapping: Some(MapEntry {
                start: 0x4000,
                end: 0x5000,
                file_offset: 0x2000,
                permissions: *b"r-xp",
                device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
                inode: 7,
                raw_path: Some(b"/lib/ld.so".to_vec()),
            }),
            hook: SymbolFact {
                virtual_address: hook,
                file_offset: hook,
            },
            state_address: None,
        };
        let prepared = engine.loader_registry.preflight(spec).unwrap();
        let context = engine.loader_registry.prepare(prepared).unwrap();
        engine.loader_registry.mark_attached(context).unwrap();
        contexts.push(context);
    }
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let outcome = engine.attach_manifest_getters(view, &mut session, &mut additions_allowed);
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "precondition: the getter ambiguity filed its row: {:?}",
        engine.publish.counters.object_skips
    );
    // The ambiguity collapses: one context detaches, the getters attach
    // under the unique survivor.
    engine.loader_registry.tombstone(contexts[0]).unwrap();
    let _ = engine.attach_manifest_getters(view, &mut session, &mut additions_allowed);
    engine.settle_terminal_drain();
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "a collapsed getter ambiguity keeps its row: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "the plan getter row stands with the counter row: {:?}",
        engine.publish.plan.skipped
    );
}

/// A view whose manifest getter work a closed or spent pass skipped is
/// requested again even with no loader context (a static program's owner
/// is view-owned); a settled view is not.
#[test]
fn skipped_manifest_getter_views_are_requested_without_a_loader_context() {
    let sleeps = e06_spawn_sleeps(1);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    assert!(engine.loader_registry.ids_for_view(view).is_empty());
    let incomplete = BTreeSet::from([view]);
    engine.refresh_queue.remove_for_test(&pid);
    // No getter manifest: nothing to redo for an unarmed view.
    engine.request_skipped_export_views(SkipOrigin::TailClosed, &incomplete);
    assert!(!engine.refresh_queue.contains_key(&pid));
    accept_a_manifest_getter(&mut engine);
    engine.getter.getter_sites_settled.insert(view);
    engine.request_skipped_export_views(SkipOrigin::TailClosed, &incomplete);
    assert!(!engine.refresh_queue.contains_key(&pid), "settled");
    engine.getter.getter_sites_settled.remove(&view);
    engine.request_skipped_export_views(SkipOrigin::TailClosed, &incomplete);
    assert!(engine.refresh_queue.contains_key(&pid));
}

/// A failed orphan detach fails the pass closed like a retirement's does,
/// and the tick drains orphans even when no view runs a getter pass.
#[test]
fn a_failed_orphan_getter_detach_leaves_the_pass_incomplete() {
    let mut engine = Engine::empty();
    accept_a_manifest_getter(&mut engine);
    let context = LoaderContextId::view_owned(0).unwrap();
    engine.getter.orphaned_getter_contexts.push(context);
    let mut session = ScriptedSession::default();
    session.detach_failed = true;
    let mut additions_allowed = true;
    let outcome =
        engine.attach_manifest_getters(ProcessViewId::for_test(9), &mut session, &mut additions_allowed);
    assert_eq!(session.detached, vec![context]);
    assert!(!additions_allowed);
    assert!(!outcome.1, "the pass is incomplete");
    assert!(!engine.getter.getter_sites_settled.contains(&ProcessViewId::for_test(9)));
}

/// The settled cache skips the per-tick maps read only until the view is
/// rescanned, retired or released.
#[test]
fn settled_manifest_getter_sites_reopen_on_rescan_and_release() {
    let sleeps = e06_spawn_sleeps(1);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let view = engine.view_table.views[0].id();
    let admission = engine.view_table.views[0].view_admission();
    engine.getter.getter_sites_settled.insert(view);
    engine.note_scan_observed(view, admission, &[]);
    assert!(
        !engine.getter.getter_sites_settled.contains(&view),
        "a rescan reopens it"
    );
    engine.getter.getter_sites_settled.insert(view);
    engine.release_view_id(view);
    assert!(
        !engine.getter.getter_sites_settled.contains(&view),
        "a release clears it"
    );
}

/// Two single-view exploratory evictions file the same message. The
/// second is a dedup hit in `object_skips`, but it still removed a view,
/// its pins and its scan inputs, so the facts revision must move
/// (engine.rs commit-path comment: "Every merge-input mutation (...
/// evictions ...) bumps the revision").
#[test]
fn repeated_single_view_eviction_still_dirties_facts() {
    let sleeps = e06_spawn_sleeps(3);
    let mut pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    pids.sort_unstable();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let victims: Vec<ProcessViewId> = engine
        .view_table.views
        .iter()
        .map(|view| view.id())
        .filter(|id| engine.exploratory_evictable(*id))
        .collect();
    assert!(victims.len() >= 2, "two evictable sleep views: {victims:?}");
    engine.evict_exploratory_views(&BTreeSet::from([victims[0]]));
    let revision_after_first = engine.publish.facts_revision;
    let skips_after_first = engine.publish.counters.object_skips.len();
    let views_after_first = engine.view_table.views.len();
    engine.evict_exploratory_views(&BTreeSet::from([victims[1]]));
    assert_eq!(
        engine.view_table.views.len(),
        views_after_first - 1,
        "the second eviction displaced a view"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        skips_after_first,
        "the second eviction message is a dedup hit"
    );
    assert!(
        engine.publish.facts_revision > revision_after_first,
        "a real eviction must dirty the facts revision even when its message repeats: {} -> {}",
        revision_after_first,
        engine.publish.facts_revision
    );
}
