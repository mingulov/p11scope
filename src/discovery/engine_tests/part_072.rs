
/// A metadata announcement that first observes a second provider in the
/// same view must not retire the already-covered provider: the scan
/// pins modules before restored tables exist, so its fresh pin set
/// lacks the covered table's dependency pins. Replacing the whole
/// view's ownership with that set drops exactly those pins and the
/// restored table can no longer bind, even though the covered
/// provider's files never changed.
#[test]
fn e07_metadata_rescan_with_new_provider_preserves_existing_coverage() {
    const TEST: &str = "discovery::engine::tests::e07_metadata_rescan_with_new_provider_preserves_existing_coverage";
    if !crate::test_support::isolation::enter(TEST, "e07-metadata-new-provider") {
        return;
    }
    let existing = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![existing.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let before = e07_active_targets(&engine);
    assert_eq!(before.len(), 1, "the first provider is covered: {before:?}");
    let slots = engine.publish.plan.slots.len();
    assert!(slots > 0, "the first provider plans slots");
    assert!(
        engine.view_pins_unchanged(view_id),
        "the covered provider's pins still validate"
    );

    // A second provider loads into the same process; the announcement
    // path rescans metadata-only and now observes both modules.
    let late = E07Provider::dlopen();
    engine.inputs.module_hints = vec![existing.path.clone(), late.path.clone()];
    e07_rescan_with_mode(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
        LoaderScanMode::MetadataOnly,
    );
    assert_eq!(
        e07_active_targets(&engine),
        before,
        "observing a new provider keeps the covered provider attached"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        slots,
        "no slot rows across the metadata announcement"
    );
    assert!(
        session
            .detached_slot_indices
            .iter()
            .flatten()
            .next()
            .is_none(),
        "no detach submissions on metadata: {:?}",
        session.detached_slot_indices
    );
    assert_eq!(
        session.attached_slots,
        vec![1, 0],
        "the announcement attaches nothing new"
    );

    // The deferred memory scan keeps the first provider's identity.
    // Whether that one scan also completes the new provider's table
    // coverage depends on its own completeness, which this twin does
    // not pin: the contract here is that validated coverage survives.
    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let after = e07_active_targets(&engine);
    assert!(
        before.is_subset(&after),
        "the first provider keeps its target: before={before:?} after={after:?}"
    );
    assert!(
        session
            .detached_slot_indices
            .iter()
            .flatten()
            .next()
            .is_none(),
        "zero detach submissions across the whole sequence: {:?}",
        session.detached_slot_indices
    );
}

/// A metadata announcement that contradicts one provider's identity
/// retires only that provider: the other provider in the same view is
/// unchanged, its pins still validate, and its restored table must
/// stay bound to the same dependency identity.
#[test]
fn e07_metadata_contradiction_in_one_provider_preserves_the_other() {
    const TEST: &str =
        "discovery::engine::tests::e07_metadata_contradiction_in_one_provider_preserves_the_other";
    if !crate::test_support::isolation::enter(TEST, "e07-metadata-contradiction") {
        return;
    }
    let first = E07Provider::dlopen();
    let second = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![first.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let first_targets = e07_active_targets(&engine);
    assert_eq!(
        first_targets.len(),
        1,
        "the first provider is covered: {first_targets:?}"
    );
    let first_module = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view_id)
        .expect("the first provider module is retained")
        .object;

    engine.inputs.module_hints = vec![first.path.clone(), second.path.clone()];
    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let before = e07_active_targets(&engine);
    assert_eq!(before.len(), 2, "both providers are covered: {before:?}");
    assert!(
        first_targets.is_subset(&before),
        "the first provider keeps its identity: {before:?}"
    );
    let second_target = before
        .difference(&first_targets)
        .next()
        .copied()
        .expect("the second provider adds one target");
    let second_module = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view_id && module.object != first_module)
        .expect("the second provider module is retained")
        .object;
    let first_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| first_targets.contains(&(slot.object, slot.file_offset)))
        .expect("the first provider plans a slot")
        .index;

    // Craft the contradiction: the first provider's retained ID now
    // holds the second provider's real file. Its own pins still
    // validate, but a fresh observation of the first provider no
    // longer merges into it.
    engine
        .publish.pinned
        .overwrite_test_entry(first_module, second_module);
    assert!(
        engine.view_pins_unchanged(view_id),
        "the spliced held files still validate"
    );

    e07_rescan_with_mode(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
        LoaderScanMode::MetadataOnly,
    );
    assert_eq!(
        e07_active_targets(&engine),
        BTreeSet::from([second_target]),
        "only the contradicted provider retires"
    );
    let retired: Vec<u32> = session
        .detached_slot_indices
        .iter()
        .flatten()
        .copied()
        .collect();
    assert_eq!(
        retired,
        vec![first_slot],
        "the announcement detaches exactly the contradicted slot"
    );
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        2,
        "the announcement attaches nothing new"
    );
}

/// A metadata retirement must release the omitted provider's pins: after a
/// real `dlclose`, a complete metadata scan retires the unloaded module's
/// facts, and the deferred complete memory rescans must not keep cloning
/// its ownership. A later mutation of only the unloaded file must not
/// poison the capture-wide pin revalidation that gates loader records,
/// loader catch-up and interface selection for the surviving provider.
#[test]
fn review_metadata_unmap_releases_omitted_provider_pins_after_memory_rescan() {
    const TEST: &str = "discovery::engine::tests::review_metadata_unmap_releases_omitted_provider_pins_after_memory_rescan";
    if !crate::test_support::isolation::enter(TEST, "e07-metadata-unmap") {
        return;
    }
    let first = E07Provider::dlopen();
    let second = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![first.path.clone(), second.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let before = e07_active_targets(&engine);
    assert_eq!(before.len(), 2, "both providers are covered: {before:?}");
    let first_path = first.path.clone();
    let first_path_text = first_path.display().to_string();
    let first_module = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view_id && module.scanned.path == first_path_text)
        .expect("the first provider module is retained")
        .clone();
    let old_id = first_module.object;

    // A real unmap whose file outlives its mapping: dlclose both of the
    // first provider's handles while its directory and file stay on disk.
    // SAFETY: both handles are live dlopen results owned by this test.
    unsafe {
        libc::dlclose(first.handle);
        libc::dlclose(first.interposer_handle);
    }
    let _keep_first_files = {
        let no_drop = std::mem::ManuallyDrop::new(first);
        // SAFETY: `no_drop` is never dropped, so moving the directory
        // guard out transfers its cleanup without a double dlclose.
        unsafe { std::ptr::read(&no_drop._dir) }
    };

    // A complete metadata snapshot now observes only the survivor.
    let (scan_result, _) = Engine::scan_retained_view_without_memory(
        &engine.view_table.views[0],
        &engine.inputs.module_hints,
        &engine.inputs.hooks,
        &mut engine.budget,
        false,
        &mut engine.stage_timings,
        &mut TeardownDeferralBudget::new(),
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    let (found, _, complete) = scan_result.expect("the metadata snapshot scans");
    assert!(complete, "the metadata snapshot is complete");
    assert_eq!(
        found.len(),
        1,
        "only the surviving provider is observed: {found:?}"
    );
    assert_eq!(found[0].path, second.path.display().to_string());

    e07_rescan_with_mode(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
        LoaderScanMode::MetadataOnly,
    );
    let surviving = e07_active_targets(&engine);
    assert_eq!(
        surviving.len(),
        1,
        "the surviving provider keeps its target: {surviving:?}"
    );
    assert!(
        engine.publish.modules.iter().all(|module| {
            module.scanned.view != view_id || module.scanned.path != first_path_text
        }),
        "the metadata step retires the unloaded module's facts"
    );

    // A complete memory snapshot agrees, and the deferred memory rescans
    // keep the survivor covered.
    let (scan_result, _) = Engine::scan_retained_view(
        &engine.view_table.views[0],
        &engine.inputs.module_hints,
        &engine.inputs.hooks,
        &mut engine.budget,
        false,
        &mut engine.stage_timings,
        &mut TeardownDeferralBudget::new(),
        None,
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    let (found, _, complete) = scan_result.expect("the memory snapshot scans");
    assert!(complete, "the memory snapshot is complete");
    assert_eq!(
        found.len(),
        1,
        "the memory snapshot omits the unloaded file"
    );
    for _ in 0..3 {
        e07_rescan(
            &mut engine,
            &mut session,
            context,
            &mut additions,
            &mut pending,
        );
    }
    assert_eq!(
        e07_active_targets(&engine),
        surviving,
        "the deferred memory rescans keep the survivor covered"
    );

    // The omitted provider's pins are reclaimed: its object leaves the
    // pin set and its file leaves discovery[].
    assert!(
        engine.publish.pinned.summary(old_id).is_none(),
        "old_id={old_id:?} must be reclaimed after the deferred memory rescans"
    );
    assert!(
        engine
            .publish.pinned
            .id_for_scanned(
                &first_module.scanned,
                first_module.scanned.key,
                &first_module.scanned.path
            )
            .is_none(),
        "the unloaded module's raw must no longer resolve"
    );
    assert!(
        !engine
            .publish.pinned
            .pinned()
            .any(|pinned| pinned.path == first_path_text.as_str()),
        "the unloaded file must leave discovery[]"
    );
    assert!(
        engine.publish.pinned.check_unchanged().expect("pins revalidate"),
        "pins validate before the unloaded file changes"
    );

    // Mutating only the unloaded file must not poison global validation.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&first_path)
        .and_then(|mut file| {
            use std::io::Write;
            file.write_all(b"mutated-after-unload")
        })
        .expect("the unloaded file appends");
    assert!(
        engine.publish.pinned.check_unchanged().expect("pins revalidate"),
        "changing the unloaded file must not fail global revalidation"
    );
}

/// A complete same-file rescan lowers proof it disproves: after one of two
/// same-file loads goes away, the retained load count drops back to one
/// instead of keeping the union maximum.
#[cfg(target_env = "gnu")]
#[test]
fn e07_complete_rescan_with_fewer_loads_lowers_load_count() {
    const TEST: &str =
        "discovery::engine::tests::e07_complete_rescan_with_fewer_loads_lowers_load_count";
    if !crate::test_support::isolation::enter(TEST, "e07-fewer-loads") {
        return;
    }
    let provider = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![provider.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let loads = |engine: &Engine| {
        engine
            .publish.modules
            .iter()
            .find(|module| module.scanned.view == view_id)
            .expect("the provider module is retained")
            .scanned
            .same_file_loads
    };
    assert_eq!(loads(&engine), 1, "a single load scans as one");

    let second = provider.open_second_load();
    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert_eq!(
        loads(&engine),
        2,
        "the double load is observed before the unload"
    );

    unsafe { libc::dlclose(second) };
    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let module = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view_id)
        .expect("the provider module is retained after the unload");
    assert_eq!(
        module.scanned.same_file_loads, 1,
        "a complete scan lowers the load count it disproved"
    );
    assert!(
        !module.scanned.double_loaded,
        "the single load clears the double-load flag"
    );
}

/// Late-route slot stability through the loader-rescan seam: repeated
/// complete rescans keep one stable active slot set (same pin IDs, same
/// slot indices, attach once, no detaches); a table change retires
/// exactly the stale targets; later rescans are quiet again.
#[test]
fn late_provider_loader_rescans_keep_stable_slots() {
    const TEST: &str = "discovery::engine::tests::late_provider_loader_rescans_keep_stable_slots";
    if !crate::test_support::isolation::enter(TEST, "e07-late-provider-slots") {
        return;
    }
    let provider = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![provider.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let attached = e07_active_targets(&engine);
    assert!(!attached.is_empty(), "the planted table is covered");
    let objects: Vec<PinnedObjectId> = engine
        .publish.modules
        .iter()
        .filter(|module| module.scanned.view == view_id)
        .map(|module| module.object)
        .collect();
    let slots = engine.publish.plan.slots.len();
    assert!(slots > 0, "a late load must plan slots");
    let indices: Vec<u32> = engine.publish.plan.slots.iter().map(|slot| slot.index).collect();
    let planned_slots = e07_active_slots(&engine);
    let attempts = engine.loader.loader_memory_scan_attempts;
    assert_eq!(attempts, 1, "the attach runs the loader seam once");

    // Call conservation: a known CALL script through the real
    // drain/reducer, synchronized with the evolving plan across the
    // stable rescans and the retirement below. Two calls before the
    // stable loop, one per stable round: seven in total.
    let pid = std::process::id();
    let mut calls = semantics::State::new(&engine.publish.plan);
    feed_slot_calls(&mut calls, pid, indices[0], 2);

    for round in 0..5 {
        let outcome = e07_rescan(
            &mut engine,
            &mut session,
            context,
            &mut additions,
            &mut pending,
        );
        assert!(!outcome.changed(), "stable rescan {round} changes nothing");
        assert_eq!(
            engine.loader.loader_memory_scan_attempts,
            attempts + 1 + round,
            "rescan {round} runs the loader seam"
        );
        let round_objects: Vec<PinnedObjectId> = engine
            .publish.modules
            .iter()
            .filter(|module| module.scanned.view == view_id)
            .map(|module| module.object)
            .collect();
        assert_eq!(round_objects, objects, "pin IDs stay stable");
        assert_eq!(
            e07_active_targets(&engine),
            attached,
            "the active target set stays stable"
        );
        assert_eq!(
            engine.publish.plan.slots.len(),
            slots,
            "no duplicate slot rows across loader rescans"
        );
        let round_indices: Vec<u32> = engine.publish.plan.slots.iter().map(|slot| slot.index).collect();
        assert_eq!(round_indices, indices, "slot indices stay stable");
        calls.sync_plan(&engine.publish.plan);
        feed_slot_calls(&mut calls, pid, indices[0], 1);
    }
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        1,
        "the coverage attaches once"
    );
    assert_eq!(
        session.attached_slots,
        vec![1, 0, 0, 0, 0, 0],
        "one attach call per rescan, slots only on the first"
    );
    assert_eq!(
        e07_request_targets(&session.attached_requests[0]),
        attached,
        "the first attach submits exactly the planned targets"
    );
    assert_eq!(
        session.attached_requests[0]
            .iter()
            .map(|(index, _, _)| *index)
            .collect::<Vec<_>>(),
        indices,
        "the first attach submits exactly the planned slots"
    );
    assert_eq!(
        e07_request_slots(&session.attached_requests[0]),
        planned_slots,
        "the first attach submits exactly the planned slot tuples"
    );
    assert!(
        session.attached_requests[1..]
            .iter()
            .all(|request| request.is_empty()),
        "stable rescans submit no attach targets: {:?}",
        session.attached_requests
    );
    assert_eq!(
        session.detached_slots.iter().sum::<usize>(),
        0,
        "no detaches while the provider is stable"
    );
    assert!(
        session
            .detached_slot_indices
            .iter()
            .flatten()
            .next()
            .is_none(),
        "no detach submissions while the provider is stable: {:?}",
        session.detached_slot_indices
    );

    provider.zero_version();
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(outcome.changed(), "changed bytes detach stale targets");
    assert!(
        e07_active_targets(&engine).is_empty(),
        "changed bytes retire stale targets"
    );
    let detached: usize = session.detached_slots.iter().sum();
    assert!(detached > 0, "the retirement detaches its slots");
    let retired: Vec<u32> = session
        .detached_slot_indices
        .iter()
        .flatten()
        .copied()
        .collect();
    assert_eq!(
        retired,
        vec![indices[0]],
        "the retirement submits its exact slot identity once"
    );
    calls.sync_plan(&engine.publish.plan);

    // Post-retirement rescans re-report `changed` (the plan rebuild drops
    // historical surfaces and the projection restores them): pre-existing
    // replacement behavior, left unpinned here. What must hold is that
    // nothing else moves: no targets, no repeat detaches, no new slots.
    for round in 0..2 {
        e07_rescan(
            &mut engine,
            &mut session,
            context,
            &mut additions,
            &mut pending,
        );
        assert!(
            e07_active_targets(&engine).is_empty(),
            "retired targets stay retired"
        );
        let round_objects: Vec<PinnedObjectId> = engine
            .publish.modules
            .iter()
            .filter(|module| module.scanned.view == view_id)
            .map(|module| module.object)
            .collect();
        assert_eq!(
            round_objects, objects,
            "post-change rescan {round} keeps pin IDs"
        );
        assert_eq!(
            engine.publish.plan.slots.len(),
            slots,
            "post-change rescan {round} adds no slot rows"
        );
        calls.sync_plan(&engine.publish.plan);
    }
    assert_eq!(
        session.detached_slots.iter().sum::<usize>(),
        detached,
        "no repeat detaches after the retirement"
    );
    let retired: Vec<u32> = session
        .detached_slot_indices
        .iter()
        .flatten()
        .copied()
        .collect();
    assert_eq!(
        retired,
        vec![indices[0]],
        "no repeat detach submissions after the retirement"
    );
    assert_eq!(
        counted_calls(&calls),
        7,
        "every covered call counts exactly once across rescans and retirement"
    );
}

/// A loader rescan against a stale process generation is an error, never a
/// retirement: the engine's modules, pins and plan are untouched.
#[test]
fn loader_rescan_with_a_stale_generation_refuses_without_mutation() {
    let mut child = SettledChild::spawn();
    let pid = child.id();
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let view_id = view.id();
    let mount_namespace = view.mount_namespace();
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    child.wait().expect("the sleeper is reaped");
    assert!(!view.still_the_same(), "the generation is stale");

    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    engine.view_table.ids.set_next(1);
    engine.publish.modules = vec![ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        object: PinnedObjectId(7),
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view_id,
            mount_namespace,
            key: ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode: 7,
            },
            path: "/lib/provider.so".to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        },
        entry_objects: Vec::new(),
        forward_verified: Vec::new(),
    }];
    let before = engine.publish.modules.clone();
    // A fake loader id is fine here: the stale scan errors before any
    // candidate admission could consult it.
    let context = {
        use scopekit_elf::SymbolFact;

        let prepared = engine
            .loader_registry
            .preflight(LoaderContextSpec {
                view: view_id,
                loader: PinnedObjectId(9),
                mapping: None,
                hook: SymbolFact {
                    virtual_address: 0x2100,
                    file_offset: 0x2100,
                },
                state_address: None,
            })
            .expect("a preflighted loader context");
        let context = engine
            .loader_registry
            .prepare(prepared)
            .expect("a prepared loader context");
        engine
            .loader_registry
            .mark_attached(context)
            .expect("an attached loader context");
        context
    };
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    let error = engine
        .process_validated_loader_scan(
            0,
            context,
            Some(1_000_000),
            None,
            None,
            &[],
            LoaderScanMode::Memory,
            &mut session,
            &mut additions,
            &mut pending,
            None,
        )
        .expect_err("a stale generation refuses");
    assert!(
        format!("{error:#}").contains("exited"),
        "the refusal names the exited generation: {error:#}"
    );
    assert_eq!(engine.publish.modules, before, "nothing is retired on refusal");
    assert_eq!(engine.view_table.views.len(), 1, "the view itself is untouched");
    assert!(engine.publish.plan.slots.is_empty());
}

/// Retention revalidation is per view and pin-exact: an untouched view
/// revalidates, and replacing one of its files fails it.
#[test]
fn view_pin_revalidation_detects_replaced_files() {
    let pid = std::process::id();
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let rooted = PathBuf::from(format!("/proc/{pid}/root{}", path.display()));
    let (_, key) = open_view_object(&view, &rooted, &mut budget).unwrap();
    let module = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key,
        path: path.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: Vec::new(),
        tables: Vec::new(),
        interfaces: Vec::new(),
    };
    let (pins, skipped) =
        pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    engine.publish.pinned = pins;
    let view_id = engine.view_table.views[0].id();

    assert!(
        engine.view_pins_unchanged(view_id),
        "an untouched view revalidates"
    );
    std::fs::write(&path, b"replaced").unwrap();
    assert!(
        !engine.view_pins_unchanged(view_id),
        "a replaced file fails revalidation"
    );
}
