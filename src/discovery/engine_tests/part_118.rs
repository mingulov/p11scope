
/// Post-ready arming must not starve discovery: staged kernel records are
/// serviced by an ordinary inventory tick between initial arms, so a
/// program that execs (and dlopens a provider) during the arming window is
/// admitted then instead of waiting for every initial view to arm first.
/// On the unchunked completion no inventory pass runs until the backlog
/// drain after all arms, which never refreshes.
#[test]
fn complete_initial_arming_services_discovery_between_arms() {
    let views: Vec<_> = (0..3)
        .map(|id| ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap())
        .collect();
    let mut engine = lifecycle_discovered(views);
    engine.inputs.scope = Scope::Pid(std::process::id());
    engine.loader.initial_arming_pending = true;
    let mut session = ScriptedSession::default();
    // An out-of-scope exec record: servicing it runs a tick without
    // exec-refreshing the named views (which would re-arm them).
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(
        exec_record_for(1),
    )))]
    .into_iter()
    .collect();
    session
        .stage_discovery(1, 0)
        .expect("the exec record stages before arming");
    assert_eq!(engine.newcomer.inventory_passes, 0, "no tick before the completion");
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("healthy completion runs");
    assert_eq!(engine.loader_arms(), 3, "every initial view still arms");
    assert!(
        engine.newcomer.inventory_passes >= 1,
        "a discovery tick ran between arms instead of after all of them"
    );
}

/// Startup B4 twin (positive): a clean wide-scope post-ready completion
/// with a nonzero arming window names the window as a counted gap when
/// the completion added counting coverage — here a live export return
/// surfaces the seed table mid-completion, so a plan slot appears during
/// it and calls reaching that slot before it attached were not counted.
/// Export hooks attach before the completion (only their binding matters
/// here: the scripted return must name one); the slot is the trigger.
/// The window is forced through the test seam (scripted arms take
/// microseconds); the gap must reach both the counters and the published
/// plan skip list.
#[test]
fn complete_initial_arming_names_the_post_ready_window_as_a_gap() {
    let (_fixture, mut engine, mut session) =
        initial_export_route_from_seed(loaded_seed_provider_with_seed_table(false, true));
    engine.inputs.scope = Scope::System;
    // Closed universe: this completion measures the window and the
    // return's own slot, so the service tick must not admit live host
    // processes (a zero cap selects nothing new and retires nothing).
    engine.turnover.max_scan_pids = 0;
    session.dynamic_attach_reports_added = true;
    engine.attach_initial_exports(
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
    );
    let binding = *engine.selection.selection_bindings.values().next().unwrap();
    // The return below must travel the exhausted-authority path (like the
    // selection twin it copies) so the fresh table word becomes a slot.
    let tuple = LiveSelectionTuple {
        module: binding.provider,
        request: SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::Null,
            flags: 0,
        },
        rv: 0,
        result: Some(SelectionRequest {
            name: SelectionNameClass::Other,
            version: SelectionVersionClass::Other,
            flags: 0,
        }),
        inventory_matches: Vec::new(),
        authority: SelectionAuthority::None,
        count: 1,
    };
    for flags in 0..MAX_LIVE_SELECTION_TUPLES {
        engine
            .publish.capture_facts
            .history
            .selections
            .push(LiveSelectionTuple {
                request: SelectionRequest {
                    flags: flags as u64,
                    ..tuple.request
                },
                ..tuple.clone()
            });
    }
    let provider = engine.publish.pinned.summary(binding.object).unwrap();
    let file = engine.publish.pinned.file_for(binding.object).unwrap();
    let offset = ElfSnapshot::read(&file)
        .unwrap()
        .defined_symbol("seed_selection_table")
        .unwrap()
        .unwrap()
        .file_offset;
    let maps = parse_maps(&std::fs::read(format!("/proc/{}/maps", engine.view_table.views[0].pid())).unwrap())
        .unwrap();
    let mapping = maps
        .iter()
        .find(|mapping| {
            ObjectKey::of(mapping) == provider.key
                && offset
                    .checked_sub(mapping.file_offset)
                    .is_some_and(|delta| delta < mapping.end - mapping.start)
        })
        .unwrap();
    let address = mapping.start + offset - mapping.file_offset;
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_NULL;
    record.name_class = DISCOVERY_NAME_OTHER;
    record.selection_version_class = DISCOVERY_VERSION_OTHER;
    record.table_ptr = address;
    record.binding_id = binding.id;
    assert!(
        valid_discovery_record(&record),
        "real opaque transport carries an address, not fabricated prefix words"
    );
    engine.loader.initial_arming_pending = true;
    engine.apply_knobs.initial_arming_window_ms_for_test = Some(11);
    assert!(
        engine.publish.plan.slots.is_empty(),
        "no counting coverage before the completion"
    );
    session
        .dequeues
        .push_back(Ok(Some(crate::events::DiscoveryItem::Record(record))));
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("healthy completion runs");
    assert_eq!(
        engine.publish.plan.slots.len(),
        1,
        "the mid-completion return surfaced one counting slot"
    );
    let gap = engine
        .publish.counters
        .object_skips
        .iter()
        .find(|skip| skip.subject == "initial loader arming")
        .expect("the post-ready window names its gap");
    assert!(
        gap.reason.contains("11ms") && gap.reason.contains("were not counted"),
        "the gap names the window and the uncounted calls: {}",
        gap.reason
    );
    assert!(
        engine
            .publish.plan
            .skipped
            .iter()
            .any(|skip| skip.subject == "initial loader arming"),
        "the window gap reaches the published plan skip list"
    );
}

/// Startup B4 (export-only negative): a wide-scope completion whose only
/// added coverage is newly attached dynamic export hooks — every counting
/// slot already existed before the ready line — files no window gap even
/// with a long forced window. Export hooks detect provider publication;
/// they count no calls, so no calls in the window went uncounted. (The
/// container-exact `--cgroup` leg: 136 probes live since session start,
/// 227/227 calls counted, yet PARTIAL before this fix.)
#[test]
fn complete_initial_arming_files_no_window_gap_when_only_exports_attached() {
    let (_fixture, mut engine, mut session) = initial_export_route();
    engine.inputs.scope = Scope::System;
    // Closed universe: this completion must add no counting coverage, so
    // the service tick must not admit live host processes (a zero cap
    // selects nothing new and retires nothing).
    engine.turnover.max_scan_pids = 0;
    engine.loader.initial_arming_pending = true;
    engine.apply_knobs.initial_arming_window_ms_for_test = Some(9000);
    session.dynamic_attach_reports_added = true;
    // The seed route binds the provider but reads no tables, so the plan
    // carries no counting slots; stand one in on the bound module's real
    // ids for the pre-ready coverage the production scan provides (the
    // quiet `--cgroup` capture whose probes are live since session start).
    // B4 judges the slot delta, never slot provenance.
    assert!(
        !engine.publish.modules.is_empty() && !engine.publish.plan.modules.is_empty(),
        "the bound provider predates the completion"
    );
    engine.publish.plan.slots.push(plan::Slot {
        index: 0,
        descriptor_index: 1,
        object: engine.publish.modules[0].object,
        object_path: engine.publish.modules[0].scanned.path.clone(),
        file_offset: 0x1000,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[1],
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![engine.publish.plan.modules[0].id],
    });
    let triples_before: std::collections::BTreeSet<(u32, _, u64)> = engine
        .publish.plan
        .slots
        .iter()
        .map(|slot| (slot.index, slot.object, slot.file_offset))
        .collect();
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("healthy completion runs");
    assert!(
        !session.dynamic_attach_calls.is_empty(),
        "the completion attached export hooks post-ready"
    );
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .all(|slot| triples_before.contains(&(slot.index, slot.object, slot.file_offset))),
        "no plan slot appeared in the window: {:?}",
        engine.publish.plan.slots
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "initial loader arming"),
        "no window gap without added counting coverage: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Startup B4 twin (negative, no added coverage): a wide-scope completion
/// that runs a loader arm but adds no coverage — every export hook is
/// already attached and no plan slot appears — files no window gap even
/// with a long forced window: nothing became countable only at the end
/// of the window, so no calls in it went uncounted.
#[test]
fn complete_initial_arming_files_no_window_gap_when_no_coverage_added() {
    let (_fixture, mut engine, mut session, _binding) = attached_selection_route();
    engine.inputs.scope = Scope::System;
    // Closed universe: this completion must add no counting coverage, so
    // the service tick must not admit live host processes (a zero cap
    // selects nothing new and retires nothing).
    engine.turnover.max_scan_pids = 0;
    engine.loader.initial_arming_pending = true;
    engine.apply_knobs.initial_arming_window_ms_for_test = Some(9000);
    let arms_before = engine.arm_outcomes().len();
    let exports_before = session.dynamic_attach_calls.len();
    let slots_before = engine.publish.plan.slots.len();
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("healthy completion runs");
    assert!(
        engine.arm_outcomes().len() > arms_before,
        "the arm pass reached the armed view post-ready"
    );
    assert_eq!(
        session.dynamic_attach_calls.len(),
        exports_before,
        "no export hook attached in the window"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        slots_before,
        "no plan slot appeared in the window"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "initial loader arming"),
        "no window gap without added coverage: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Startup B4 twin (negative, pid scope): a `--pid` capture completes
/// initial arming before the `capturing:` line, so there is no post-ready
/// window to name — the completion files no window gap even when it adds
/// coverage inside a long forced window.
#[test]
fn complete_initial_arming_files_no_window_gap_for_pid_scope() {
    let (_fixture, mut engine, mut session) = initial_export_route();
    assert!(
        matches!(engine.inputs.scope, Scope::Pid(_)),
        "the route is a pid-scope capture"
    );
    engine.loader.initial_arming_pending = true;
    engine.apply_knobs.initial_arming_window_ms_for_test = Some(11);
    session.dynamic_attach_reports_added = true;
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("healthy completion runs");
    assert!(
        !session.dynamic_attach_calls.is_empty(),
        "the completion added coverage"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "initial loader arming"),
        "no window gap for a pid-scope completion: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Startup B4 twin (real clock): with no window seam set, a loader attach
/// that takes real time makes the completion measure a nonzero window on
/// the monotonic clock and name it — the production clock wiring, not the
/// forced-milliseconds seam. Two views split the duties: the plain seed
/// view arms during the completion, and its attach sleeps so the real
/// clock measures the window; the readable-table view is armed and
/// export-attached up front, and its scripted export return surfaces a
/// counting slot mid-completion, which is what names the gap.
#[test]
fn complete_initial_arming_measures_the_window_on_the_real_clock() {
    let (fixture_a, view_a, mut module_a, pins_a) = loaded_seed_provider();
    let _fixture_a = fixture_a;
    let (fixture_b, view_b, mut module_b, mut pins_b) =
        loaded_seed_provider_with_seed_table(false, true);
    let _fixture_b = fixture_b;
    let _view_b = view_b;
    for module in [&mut module_a, &mut module_b] {
        module.exports = vec![
            "C_GetFunctionList".into(),
            "C_GetInterfaceList".into(),
            "C_GetInterface".into(),
        ];
    }
    // Distinct view ids: the second child re-opens under id 1, and its
    // module rides that id so the candidate binds it to the right view.
    module_b.view = ProcessViewId::for_test(1);
    own_all_raws_under(&mut pins_b, ProcessViewId::for_test(1));
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    // Closed universe: this completion measures the window and the
    // return's own slot, so the service tick must not admit live host
    // processes (a zero cap selects nothing new and retires nothing).
    engine.turnover.max_scan_pids = 0;
    engine.view_table.ids.set_next(2);
    engine.view_table.views.push(view_a);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), _fixture_b.child.id()).unwrap());
    let mut pins = pins_a;
    let skipped = pins.absorb(pins_b);
    let candidate = engine
        .live_candidate(pins, vec![module_a, module_b], skipped)
        .unwrap();
    let mut session = ScriptedSession::default();
    session.dynamic_attach_reports_added = true;
    session.dynamic_loader_reports_added = true;
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .unwrap();
    assert!(outcome.accepted());
    // Only the table view arms up front; the plain view's loader stays
    // unarmed so the completion arms it and the attach sleeps.
    engine
        .arm_loader_or_partial(
            1,
            &mut session,
            &mut additions_allowed,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    // Its look would find the table by a scan; here the return finds it.
    engine.loader.clear_scans();
    assert!(additions_allowed);
    // Only the table view's exports attach up front: the scripted return
    // below must name a live binding. The plain view's exports attach
    // during the completion like production.
    let mut pending_views = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    let mut export_incomplete = BTreeSet::new();
    let outcome =
        engine.attach_refreshed_exports(ProcessViewId::for_test(1), &mut session, &mut additions_allowed);
    engine.note_export_attach_outcome(
        ProcessViewId::for_test(1),
        outcome,
        &mut pending_views,
        &mut closure,
        &mut export_incomplete,
    );
    let binding = *engine.selection.selection_bindings.values().next().unwrap();
    // The return below must travel the exhausted-authority path (like the
    // selection twin it copies) so the fresh table word becomes a slot.
    let tuple = LiveSelectionTuple {
        module: binding.provider,
        request: SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::Null,
            flags: 0,
        },
        rv: 0,
        result: Some(SelectionRequest {
            name: SelectionNameClass::Other,
            version: SelectionVersionClass::Other,
            flags: 0,
        }),
        inventory_matches: Vec::new(),
        authority: SelectionAuthority::None,
        count: 1,
    };
    for flags in 0..MAX_LIVE_SELECTION_TUPLES {
        engine
            .publish.capture_facts
            .history
            .selections
            .push(LiveSelectionTuple {
                request: SelectionRequest {
                    flags: flags as u64,
                    ..tuple.request
                },
                ..tuple.clone()
            });
    }
    let provider = engine.publish.pinned.summary(binding.object).unwrap();
    let file = engine.publish.pinned.file_for(binding.object).unwrap();
    let offset = ElfSnapshot::read(&file)
        .unwrap()
        .defined_symbol("seed_selection_table")
        .unwrap()
        .unwrap()
        .file_offset;
    let maps = parse_maps(&std::fs::read(format!("/proc/{}/maps", _fixture_b.child.id())).unwrap())
        .unwrap();
    let mapping = maps
        .iter()
        .find(|mapping| {
            ObjectKey::of(mapping) == provider.key
                && offset
                    .checked_sub(mapping.file_offset)
                    .is_some_and(|delta| delta < mapping.end - mapping.start)
        })
        .unwrap();
    let address = mapping.start + offset - mapping.file_offset;
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(_fixture_b.child.id()) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_NULL;
    record.name_class = DISCOVERY_NAME_OTHER;
    record.selection_version_class = DISCOVERY_VERSION_OTHER;
    record.table_ptr = address;
    record.binding_id = binding.id;
    assert!(
        valid_discovery_record(&record),
        "real opaque transport carries an address, not fabricated prefix words"
    );
    engine.loader.initial_arming_pending = true;
    assert!(
        engine.publish.plan.slots.is_empty(),
        "no counting coverage before the completion"
    );
    session.before_dynamic_loader_attach = Some(Box::new(|| {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }));
    session
        .dequeues
        .push_back(Ok(Some(crate::events::DiscoveryItem::Record(record))));
    let known: BTreeSet<_> = engine.publish.modules.iter().map(|m| m.object).collect();
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("healthy completion runs");
    // The look after the plain view's arm may add that view's own slots.
    let slots = &engine.publish.plan.slots;
    let returned = slots.iter().filter(|slot| slot.object == binding.object);
    assert_eq!(
        returned.count(),
        1,
        "the mid-completion return surfaced one counting slot"
    );
    assert!(slots.iter().all(|slot| known.contains(&slot.object)));
    let gap = engine
        .publish.counters
        .object_skips
        .iter()
        .find(|skip| skip.subject == "initial loader arming")
        .expect("the real-clock window names its gap");
    assert!(
        gap.reason.contains("ms after the capturing: line")
            && gap.reason.contains("were not counted"),
        "the gap names the measured window: {}",
        gap.reason
    );
    assert!(
        !gap.reason.contains("finished 0ms"),
        "the measured window is nonzero: {}",
        gap.reason
    );
}

/// Startup B4 twin (closed universe): a System-scope completion ticks
/// against the live host /proc, and on a quiet host the admission window
/// covers every pid — including a sibling test's live seed provider. The
/// tick deep-scans it, statically decodes its function table, and files a
/// second counting slot next to the mid-completion return's live one
/// (ci 43402732527: slots left 2, right 1). This twin parks the admission
/// cursor just below a live foreign readable-seed child — a window state
/// any earlier tick could leave behind — so the foreign admission is
/// deterministic on any host. The zero scan cap closes the universe (the
/// tick selects nothing new and retires nothing), keeping the exact count
/// at the return's own slot.
#[test]
fn complete_initial_arming_closed_universe_admits_no_foreign_slot() {
    let (fixture_a, view_a, mut module_a, pins_a) = loaded_seed_provider();
    let _fixture_a = fixture_a;
    let (fixture_b, view_b, mut module_b, mut pins_b) =
        loaded_seed_provider_with_seed_table(false, true);
    let _fixture_b = fixture_b;
    let _view_b = view_b;
    for module in [&mut module_a, &mut module_b] {
        module.exports = vec![
            "C_GetFunctionList".into(),
            "C_GetInterfaceList".into(),
            "C_GetInterface".into(),
        ];
    }
    // Distinct view ids: the second child re-opens under id 1, and its
    // module rides that id so the candidate binds it to the right view.
    module_b.view = ProcessViewId::for_test(1);
    own_all_raws_under(&mut pins_b, ProcessViewId::for_test(1));
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    // Closed universe: this completion measures the window and the
    // return's own slot, so the service tick must not admit live host
    // processes (a zero cap selects nothing new and retires nothing).
    engine.turnover.max_scan_pids = 0;
    engine.view_table.ids.set_next(2);
    engine.view_table.views.push(view_a);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), _fixture_b.child.id()).unwrap());
    let mut pins = pins_a;
    let skipped = pins.absorb(pins_b);
    let candidate = engine
        .live_candidate(pins, vec![module_a, module_b], skipped)
        .unwrap();
    let mut session = ScriptedSession::default();
    session.dynamic_attach_reports_added = true;
    session.dynamic_loader_reports_added = true;
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .unwrap();
    assert!(outcome.accepted());
    // Only the table view arms up front; the plain view's loader stays
    // unarmed so the completion arms it and the attach sleeps.
    engine
        .arm_loader_or_partial(
            1,
            &mut session,
            &mut additions_allowed,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    // Its look would find the table by a scan; here the return finds it.
    engine.loader.clear_scans();
    assert!(additions_allowed);
    // Only the table view's exports attach up front: the scripted return
    // below must name a live binding. The plain view's exports attach
    // during the completion like production.
    let mut pending_views = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    let mut export_incomplete = BTreeSet::new();
    let outcome =
        engine.attach_refreshed_exports(ProcessViewId::for_test(1), &mut session, &mut additions_allowed);
    engine.note_export_attach_outcome(
        ProcessViewId::for_test(1),
        outcome,
        &mut pending_views,
        &mut closure,
        &mut export_incomplete,
    );
    let binding = *engine.selection.selection_bindings.values().next().unwrap();
    // The return below must travel the exhausted-authority path (like the
    // selection twin it copies) so the fresh table word becomes a slot.
    let tuple = LiveSelectionTuple {
        module: binding.provider,
        request: SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::Null,
            flags: 0,
        },
        rv: 0,
        result: Some(SelectionRequest {
            name: SelectionNameClass::Other,
            version: SelectionVersionClass::Other,
            flags: 0,
        }),
        inventory_matches: Vec::new(),
        authority: SelectionAuthority::None,
        count: 1,
    };
    for flags in 0..MAX_LIVE_SELECTION_TUPLES {
        engine
            .publish.capture_facts
            .history
            .selections
            .push(LiveSelectionTuple {
                request: SelectionRequest {
                    flags: flags as u64,
                    ..tuple.request
                },
                ..tuple.clone()
            });
    }
    let provider = engine.publish.pinned.summary(binding.object).unwrap();
    let file = engine.publish.pinned.file_for(binding.object).unwrap();
    let offset = ElfSnapshot::read(&file)
        .unwrap()
        .defined_symbol("seed_selection_table")
        .unwrap()
        .unwrap()
        .file_offset;
    let maps = parse_maps(&std::fs::read(format!("/proc/{}/maps", _fixture_b.child.id())).unwrap())
        .unwrap();
    let mapping = maps
        .iter()
        .find(|mapping| {
            ObjectKey::of(mapping) == provider.key
                && offset
                    .checked_sub(mapping.file_offset)
                    .is_some_and(|delta| delta < mapping.end - mapping.start)
        })
        .unwrap();
    let address = mapping.start + offset - mapping.file_offset;
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(_fixture_b.child.id()) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_NULL;
    record.name_class = DISCOVERY_NAME_OTHER;
    record.selection_version_class = DISCOVERY_VERSION_OTHER;
    record.table_ptr = address;
    record.binding_id = binding.id;
    assert!(
        valid_discovery_record(&record),
        "real opaque transport carries an address, not fabricated prefix words"
    );
    // A live foreign provider this completion never set up, parked at the
    // head of the admission window: without the closed universe, the
    // completion's tick admits it and its static slot doubles the count.
    let (foreign, _foreign_view, _foreign_module, _foreign_pins) =
        loaded_seed_provider_with_seed_table(false, true);
    let foreign_pid = foreign.child.id();
    let _foreign = foreign;
    engine
        .scheduler
        .note_new_view_attempt(foreign_pid.saturating_sub(1));
    engine.loader.initial_arming_pending = true;
    assert!(
        engine.publish.plan.slots.is_empty(),
        "no counting coverage before the completion"
    );
    session.before_dynamic_loader_attach = Some(Box::new(|| {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }));
    session
        .dequeues
        .push_back(Ok(Some(crate::events::DiscoveryItem::Record(record))));
    let known: BTreeSet<_> = engine.publish.modules.iter().map(|m| m.object).collect();
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("healthy completion runs");
    // The look after the plain view's arm may add that view's own slots.
    let slots = &engine.publish.plan.slots;
    let returned = slots.iter().filter(|slot| slot.object == binding.object);
    assert_eq!(
        returned.count(),
        1,
        "the closed universe keeps the count at the return's own slot"
    );
    assert!(slots.iter().all(|slot| known.contains(&slot.object)));
    let gap = engine
        .publish.counters
        .object_skips
        .iter()
        .find(|skip| skip.subject == "initial loader arming")
        .expect("the real-clock window names its gap");
    assert!(
        gap.reason.contains("ms after the capturing: line")
            && gap.reason.contains("were not counted"),
        "the gap names the measured window: {}",
        gap.reason
    );
    assert!(
        !gap.reason.contains("finished 0ms"),
        "the measured window is nonzero: {}",
        gap.reason
    );
}

/// The arming window ends when the export attach settles; the discovery
/// staging that follows it is not part of the window a provider call
/// could have raced.
#[test]
fn completion_window_end_excludes_discovery_staging() {
    let completion = crate::test_support::split_sources::item_body(
        "src/discovery/engine.rs",
        "Engine::complete_initial_arming",
    );
    let exports = completion
        .find("self.attach_initial_exports(")
        .expect("the completion attaches initial exports");
    let armed = completion
        .find("armed_ns = crate::attach::monotonic_ns();")
        .expect("the completion stamps the window end");
    let staging = completion
        .find("session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, held)")
        .expect("the completion stages discovery after the exports");
    assert!(
        exports < armed && armed < staging,
        "the window ends at the export attach, before staging"
    );
}

/// Startup B4 twin (negative): gated views arm nothing post-ready, so even
/// a long forced window files no gap — no provider armed in it whose early
/// calls could have been missed.
#[test]
fn complete_initial_arming_files_no_window_gap_when_nothing_armed() {
    let views: Vec<_> = (0..3)
        .map(|id| ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap())
        .collect();
    let mut engine = lifecycle_discovered(views);
    // Provider-free views under system scope stay exploratory: the arming
    // gate skips them, so the completion attempts no arm.
    engine.inputs.scope = Scope::System;
    // Closed universe: this completion must add no counting coverage, so
    // the service tick must not admit live host processes (a zero cap
    // selects nothing new and retires nothing).
    engine.turnover.max_scan_pids = 0;
    engine.loader.initial_arming_pending = true;
    engine.apply_knobs.initial_arming_window_ms_for_test = Some(9000);
    let mut session = ScriptedSession::default();
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("gated completion runs");
    assert_eq!(engine.loader_arms(), 0, "no arm is attempted");
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "initial loader arming"),
        "no window gap without a post-ready arm: {:?}",
        engine.publish.counters.object_skips
    );
}

/// A regressing live produced snapshot retains the entire prior triple
/// — rejected produced is never mixed with new consumed or positions —
/// and files the live cross-check stale, like the counter path.
#[test]
fn regressing_live_produced_reading_retains_the_prior_triple() {
    let (_fixture, mut engine, _context, _add, _session) = armed_seed_route(1);
    engine.note_ring_reading(
        ProducedSnapshot {
            discovery: 100,
            events: 100,
        },
        crate::ring_accounting::RingConsumed {
            discovery: Some(100),
            events: Some(100),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((92800, 92800)),
            events: Some((500, 500)),
        },
    );
    engine.note_ring_reading(
        ProducedSnapshot {
            discovery: 110,
            events: 99,
        },
        crate::ring_accounting::RingConsumed {
            discovery: Some(109),
            events: Some(100),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((102080, 102080)),
            events: Some((600, 600)),
        },
    );
    let readings = engine.capture_facts().ring_readings();
    assert_eq!(
        readings.discovery.produced, 100,
        "a regressing snapshot retains the prior produced total"
    );
    assert_eq!(
        readings.discovery.consumed,
        Some(100),
        "rejected produced never mixes with new consumed"
    );
    assert_eq!(
        readings.events.produced, 100,
        "the regressing ring retains its prior produced total"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live ring accounting"
                && skip.reason
                    == "a produced counter decreased; the prior ring reading was retained"
        }),
        "the regression names the live cross-check: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Startup B4 twin (negative): a zero-millisecond window files no gap even
/// when the wide-scope completion added coverage — below the clock's
/// millisecond there is no window to name.
#[test]
fn complete_initial_arming_files_no_window_gap_when_arming_instant() {
    let (_fixture, mut engine, mut session) = initial_export_route();
    engine.inputs.scope = Scope::System;
    engine.loader.initial_arming_pending = true;
    engine.apply_knobs.initial_arming_window_ms_for_test = Some(0);
    session.dynamic_attach_reports_added = true;
    engine
        .complete_initial_arming(&mut session, &|| false)
        .expect("healthy completion runs");
    assert!(
        !session.dynamic_attach_calls.is_empty(),
        "the completion added coverage post-ready"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "initial loader arming"),
        "no window gap for an instant arming: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Startup B4 twin (no double count): a stop during the completion already
/// names the unvisited remainder, so the window gap stays unfiled — one
/// `initial loader arming` gap per capture, never two stacked entries.
#[test]
fn complete_initial_arming_stop_files_a_single_initial_arming_gap() {
    let views: Vec<_> = (0..3)
        .map(|id| ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap())
        .collect();
    let mut engine = lifecycle_discovered(views);
    engine.inputs.scope = Scope::Pid(std::process::id());
    engine.loader.initial_arming_pending = true;
    engine.apply_knobs.initial_arming_window_ms_for_test = Some(11);
    let mut session = ScriptedSession::default();
    let stop = std::rc::Rc::new(Cell::new(false));
    session.before_dynamic_loader_attach = Some(Box::new({
        let stop = std::rc::Rc::clone(&stop);
        move || stop.set(true)
    }));
    engine
        .complete_initial_arming(&mut session, &|| stop.get())
        .expect("a stop during arming is not an error");
    let gaps: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "initial loader arming")
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "exactly one initial-arming gap: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        gaps[0].reason.contains("not visited"),
        "the single gap is the stop remainder: {}",
        gaps[0].reason
    );
    assert!(
        !gaps[0].reason.contains("were not counted"),
        "the stop gap does not stack the window wording: {}",
        gaps[0].reason
    );
}

/// Startup B4: the post-ready window line names the milliseconds and the
/// uncounted calls in one `-v` line.
#[test]
fn startup_post_ready_window_line_names_ms_and_uncounted_calls() {
    assert_eq!(
        Engine::startup_post_ready_window_line(11327),
        "p11scope: post-ready arming window: initial loader arming finished 11327ms after capturing:; calls made before a provider armed were not counted"
    );
}
