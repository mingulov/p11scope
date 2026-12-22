
/// E07 negative control: a deleted provider file retires safely. The mapping
/// is gone from the namespace, the scan verifies absence, the targets
/// detach with the refusal as evidence.
#[test]
fn e07_deleted_provider_file_retires_safely_with_evidence() {
    const TEST: &str =
        "discovery::engine::tests::e07_deleted_provider_file_retires_safely_with_evidence";
    if !crate::test_support::isolation::enter(TEST, "e07-deleted-provider-file") {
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
    assert!(!e07_active_targets(&engine).is_empty());

    std::fs::remove_file(&provider.path).unwrap();
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(outcome.changed(), "the deleted file detaches its targets");
    assert!(
        e07_active_targets(&engine).is_empty(),
        "unavailable identity retires"
    );
    assert!(
        !engine.publish.counters.object_skips.is_empty(),
        "the refusal stays explicit evidence"
    );
}

/// E07 negative control: retention requires revalidation. An incomplete
/// rescan over a replaced (deleted) file must NOT retain: the pins no
/// longer validate, so the stale targets retire.
#[test]
fn e07_incomplete_rescan_over_replaced_files_does_not_retain() {
    const TEST: &str =
        "discovery::engine::tests::e07_incomplete_rescan_over_replaced_files_does_not_retain";
    if !crate::test_support::isolation::enter(TEST, "e07-incomplete-replaced") {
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
    assert!(!e07_active_targets(&engine).is_empty());

    std::fs::remove_file(&provider.path).unwrap();
    assert!(!engine.budget.charge(u64::MAX), "the budget stops");
    assert!(
        !engine.view_pins_unchanged(view_id),
        "the deleted file fails revalidation"
    );
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(
        e07_active_targets(&engine).is_empty(),
        "failed revalidation must not retain stale targets"
    );
    assert!(outcome.changed());
}

/// Late-route pin revalidation: a complete rescan that finds exactly the
/// same files (same maps keys) must still replace — not retain — when the
/// view's pins no longer validate. An in-place rewrite (same inode, new
/// bytes) keeps the key but fails `check_unchanged`; retaining would
/// credit the new bytes as the old file. The replacement takes the
/// ordinary collision path: the rewritten key fails closed (refused, not
/// admitted under either identity), the stale targets retire, and the
/// remaining pins validate.
#[test]
fn e07_same_files_with_changed_pins_replaces_stale_identity() {
    const TEST: &str =
        "discovery::engine::tests::e07_same_files_with_changed_pins_replaces_stale_identity";
    if !crate::test_support::isolation::enter(TEST, "e07-changed-pins") {
        return;
    }
    use std::io::Write as _;
    use std::os::unix::fs::MetadataExt as _;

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
    let before = e07_active_targets(&engine);
    assert!(
        !before.is_empty(),
        "the provider is attached before the rewrite"
    );
    assert!(
        engine.view_pins_unchanged(view_id),
        "pins validate before the rewrite"
    );
    let key = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view_id)
        .expect("the provider module is retained before the rewrite")
        .scanned
        .key;

    // In-place rewrite: same inode, new bytes. Appending keeps the ELF
    // parseable so the rescan still finds the same mapping key.
    let inode_before = std::fs::metadata(&provider.path).unwrap().ino();
    {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&provider.path)
            .unwrap();
        file.write_all(&[0u8; 16]).unwrap();
        file.sync_all().unwrap();
    }
    assert_eq!(
        std::fs::metadata(&provider.path).unwrap().ino(),
        inode_before,
        "the rewrite keeps the file key"
    );
    assert!(
        !engine.view_pins_unchanged(view_id),
        "the rewritten file fails revalidation"
    );

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(
        engine.publish.pinned.check_unchanged().unwrap(),
        "replaced pins validate; stale identity must retire, not be retained"
    );
    let after = e07_active_targets(&engine);
    assert!(
        after.is_disjoint(&before),
        "no stale target stays active: before={before:?} after={after:?}"
    );
    assert!(
        engine.publish.pinned.rejects(key),
        "the rewritten key fails closed through the collision path"
    );
}

/// Physical identity across a same-key rescan: a rename keeps the file
/// bytes (same device+inode) but bumps `st_ctime`, so pins fail
/// revalidation and the rescan replaces through the ordinary identity
/// path. The same digest under a changed pin is indistinguishable from
/// the btrfs/forgery shape, so the key fails closed like a rewrite:
/// no stale module is retained, no target stays active.
#[test]
fn e07_same_key_renamed_path_replaces_stale_module() {
    const TEST: &str = "discovery::engine::tests::e07_same_key_renamed_path_replaces_stale_module";
    if !crate::test_support::isolation::enter(TEST, "e07-renamed-path") {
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
    let before = e07_active_targets(&engine);
    assert!(
        !before.is_empty(),
        "the provider is attached before the rename"
    );
    let key = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view_id)
        .expect("the provider module is retained before the rename")
        .scanned
        .key;

    let renamed = provider.path.with_extension("renamed.so");
    std::fs::rename(&provider.path, &renamed).unwrap();
    engine.inputs.module_hints = vec![renamed.clone()];
    assert!(
        !engine.view_pins_unchanged(view_id),
        "a rename bumps ctime, so pins fail revalidation"
    );

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let view_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .filter(|module| module.scanned.view == view_id)
        .collect();
    assert!(
        view_modules.is_empty(),
        "the renamed scan retains no stale module"
    );
    let after = e07_active_targets(&engine);
    assert!(
        after.is_disjoint(&before),
        "no stale target stays active: before={before:?} after={after:?}"
    );
    assert!(
        engine.publish.pinned.rejects(key),
        "the same-digest divergence fails closed through the collision path"
    );
    assert!(
        engine.publish.pinned.check_unchanged().unwrap(),
        "replaced pins validate; stale identity must retire, not be retained"
    );
}

/// A complete same-file rescan replaces the tables it disproves: every
/// function word now points at a different address, so the stale targets
/// retire while the retargeted table stays covered.
#[test]
fn e07_complete_rescan_with_retargeted_table_retires_stale_targets() {
    const TEST: &str =
        "discovery::engine::tests::e07_complete_rescan_with_retargeted_table_retires_stale_targets";
    if !crate::test_support::isolation::enter(TEST, "e07-retargeted-table") {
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
    let before = e07_active_targets(&engine);
    assert!(!before.is_empty(), "the planted table is covered");
    let indices: Vec<u32> = engine.publish.plan.slots.iter().map(|slot| slot.index).collect();
    let before_slots = e07_active_slots(&engine);

    provider.retarget_table(provider.second_bootstrap);
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let after = e07_active_targets(&engine);
    let after_slots = e07_active_slots(&engine);
    assert!(
        outcome.changed(),
        "a retargeted table detaches stale targets"
    );
    assert!(!after.is_empty(), "the retargeted table stays covered");
    assert!(
        after.is_disjoint(&before),
        "no stale target stays active: before={before:?} after={after:?}"
    );
    assert_eq!(before.len(), 1, "one covered target before: {before:?}");
    assert_eq!(after.len(), 1, "one covered target after: {after:?}");
    assert_eq!(
        after.iter().next().expect("one target after").0,
        before.iter().next().expect("one target before").0,
        "the replacement keeps the dependency identity"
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
        "the replacement submits its exact stale slot identity once"
    );
    assert_eq!(
        session.attached_slots,
        vec![1, 1],
        "the replacement attaches exactly its new target"
    );
    assert_eq!(session.attached_requests.len(), 2);
    assert_eq!(
        e07_request_targets(&session.attached_requests[0]),
        before,
        "the first attach submits exactly the planned target"
    );
    assert_eq!(
        e07_request_targets(&session.attached_requests[1]),
        after,
        "the replacement submits exactly the planned new target"
    );
    assert_eq!(
        e07_request_slots(&session.attached_requests[0]),
        before_slots,
        "the first attach submits exactly the planned slot tuples"
    );
    assert_eq!(
        e07_request_slots(&session.attached_requests[1]),
        after_slots,
        "the replacement submits exactly the planned new slot tuples"
    );
    let (_, retarget_offset) = after.iter().next().copied().expect("one target after");
    assert_eq!(
        retarget_offset,
        e07_self_file_offset(provider.second_bootstrap),
        "the new target is the retargeted function's own file offset"
    );
    assert!(
        session.attached_requests[1]
            .iter()
            .all(|(index, _, _)| !indices.contains(index)),
        "the replacement never reuses the stale slot"
    );
}

/// An incomplete loader rescan must not merge fresh facts into a module
/// whose retained identity the fresh pins disprove. The retained module
/// keeps its raw observation but holds a distinct, self-consistent real
/// file (the forgery shape: its own pins validate); the in-memory table
/// retargets at the same time. The fresh target must not bind to the
/// disproved retained module ID.
#[test]
fn e07_incomplete_rescan_refuses_facts_for_disproved_module() {
    const TEST: &str =
        "discovery::engine::tests::e07_incomplete_rescan_refuses_facts_for_disproved_module";
    if !crate::test_support::isolation::enter(TEST, "e07-disproved-module") {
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
    let before = e07_active_targets(&engine);
    assert!(!before.is_empty(), "the planted table is covered");
    let module_id = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view_id)
        .expect("the provider module is retained")
        .object;
    let (dep_id, _) = before.iter().next().copied().expect("one covered target");
    assert_ne!(
        module_id, dep_id,
        "the planted target lives in the dependency"
    );

    // Craft the collision: the retained provider ID now holds the
    // dependency's real file. Its own pins still validate (a distinct,
    // unchanged held file), but a fresh observation of the provider no
    // longer merges into it.
    engine.publish.pinned.overwrite_test_entry(module_id, dep_id);
    assert!(
        engine.view_pins_unchanged(view_id),
        "the spliced held files still validate"
    );

    // The contradiction precondition, through the real proof: fresh pins
    // for the current observation do not reprove the retained identities.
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
    let (found, fresh_pins, _) = scan_result.expect("the view still scans");
    assert!(
        !engine.publish.pinned.fresh_pins_reprove(&fresh_pins, &found),
        "the fresh observation disproves the retained module"
    );

    // Fresh facts arrive under the same raw observation while the scan
    // itself reports incomplete.
    provider.retarget_table(provider.second_bootstrap);
    engine.loader.loader_force_record_scan_incomplete = true;
    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );

    let after = e07_active_targets(&engine);
    assert_eq!(
        after, before,
        "disproved fresh facts must not bind to the retained module: before={before:?} after={after:?}"
    );
}

/// The dependency leg of the incomplete-scan refusal: the owning module
/// still reproves, but a fresh table entry target contradicts its
/// retained dependency identity. The fresh target must not bind to the
/// disproved retained dependency ID either. Retention re-binds through
/// the strict path, and the retained offset was proven a function entry
/// when first bound, so its proof carries through retention without
/// re-proof against the spliced pin and without a drop: the capture
/// keeps its data (partial, never stop) while never-proven offsets
/// still refuse with the named counted gap (pinned at the bind seam).
#[test]
fn e07_incomplete_rescan_refuses_facts_for_disproved_dependency() {
    const TEST: &str =
        "discovery::engine::tests::e07_incomplete_rescan_refuses_facts_for_disproved_dependency";
    if !crate::test_support::isolation::enter(TEST, "e07-disproved-dependency") {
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
    let before = e07_active_targets(&engine);
    assert!(!before.is_empty(), "the planted table is covered");
    let module_id = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view_id)
        .expect("the provider module is retained")
        .object;
    let (dep_id, _) = before.iter().next().copied().expect("one covered target");
    assert_ne!(
        module_id, dep_id,
        "the planted target lives in the dependency"
    );

    // Craft the dependency collision: the retained dependency ID now
    // holds the provider's real file, while the owning module is
    // untouched and still reproves.
    engine.publish.pinned.overwrite_test_entry(dep_id, module_id);
    assert!(
        engine.view_pins_unchanged(view_id),
        "the spliced held files still validate"
    );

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
    let (found, fresh_pins, _) = scan_result.expect("the view still scans");
    assert!(
        !engine.publish.pinned.fresh_pins_reprove(&fresh_pins, &found),
        "the fresh observation disproves the retained dependency"
    );

    provider.retarget_table(provider.second_bootstrap);
    engine.loader.loader_force_record_scan_incomplete = true;
    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );

    // Non-vacuity: the spliced pin's proof evidence comes from the
    // provider file, not the dependency, so it cannot prove the
    // retained offset — this keep exercises the carried proof, not a
    // fresh re-proof (without the carry, `after` is empty).
    let (_, retained_offset) = before.iter().next().copied().expect("one covered target");
    assert!(
        !engine
            .publish.pinned
            .exports_for(dep_id)
            .iter()
            .any(|(_, offset)| *offset == retained_offset),
        "the spliced pin exports nothing at the retained offset"
    );
    assert!(
        engine
            .publish.pinned
            .function_starts_for(dep_id)
            .binary_search(&retained_offset)
            .is_err(),
        "the spliced pin proves no function start at the retained offset"
    );

    let after = e07_active_targets(&engine);
    assert_eq!(
        after, before,
        "disproved fresh facts must not bind to the retained dependency while its proven offsets carry their proof: before={before:?} after={after:?}"
    );
}

/// Positive guard for the incomplete-scan refusal: an incomplete rescan
/// whose fresh pins agree with the retained identities still retains
/// (partial evidence keeps the conservative union).
#[test]
fn e07_incomplete_rescan_with_agreeing_pins_retains() {
    const TEST: &str = "discovery::engine::tests::e07_incomplete_rescan_with_agreeing_pins_retains";
    if !crate::test_support::isolation::enter(TEST, "e07-agreeing-pins") {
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

    engine.loader.loader_force_record_scan_incomplete = true;
    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );

    assert_eq!(
        e07_active_targets(&engine),
        attached,
        "an agreeing incomplete rescan retains validated endpoints"
    );
    assert_eq!(
        session.detached_slots.iter().sum::<usize>(),
        0,
        "retention detaches nothing"
    );
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        1,
        "retention attaches nothing new"
    );
}

/// Positive guard for the incomplete-scan refusal: fresh facts that agree
/// with their retained identity still union on an incomplete scan — only
/// a disproved identity refuses, never a changed-but-agreed observation.
#[test]
fn e07_incomplete_rescan_unions_agreed_fresh_facts() {
    const TEST: &str = "discovery::engine::tests::e07_incomplete_rescan_unions_agreed_fresh_facts";
    if !crate::test_support::isolation::enter(TEST, "e07-unions-fresh-facts") {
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
    let before = e07_active_targets(&engine);
    assert!(!before.is_empty(), "the planted table is covered");

    provider.retarget_table(provider.second_bootstrap);
    engine.loader.loader_force_record_scan_incomplete = true;
    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );

    let after = e07_active_targets(&engine);
    assert!(
        after.is_superset(&before),
        "the union keeps retained targets: before={before:?} after={after:?}"
    );
    assert_eq!(
        after.len(),
        2,
        "agreed fresh facts union on an incomplete scan: before={before:?} after={after:?}"
    );
}

/// An unchanged metadata-only announcement must preserve validated
/// endpoints: no retirement, no dependency re-pinning, no slot churn.
/// Memory -> metadata -> memory keeps identical dependency IDs, active
/// targets and slot indices with zero detach/re-add.
#[test]
fn e07_metadata_only_rescan_preserves_validated_endpoints() {
    const TEST: &str =
        "discovery::engine::tests::e07_metadata_only_rescan_preserves_validated_endpoints";
    if !crate::test_support::isolation::enter(TEST, "e07-metadata-only") {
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
        attached,
        "a metadata announcement retires nothing"
    );
    let round_objects: Vec<PinnedObjectId> = engine
        .publish.modules
        .iter()
        .filter(|module| module.scanned.view == view_id)
        .map(|module| module.object)
        .collect();
    assert_eq!(
        round_objects, objects,
        "dependency IDs stay stable across metadata"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        slots,
        "no slot rows across a metadata announcement"
    );
    let round_indices: Vec<u32> = engine.publish.plan.slots.iter().map(|slot| slot.index).collect();
    assert_eq!(round_indices, indices, "slot indices stay stable");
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

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert_eq!(
        e07_active_targets(&engine),
        attached,
        "the follow-up memory scan finds the same coverage"
    );
    let round_objects: Vec<PinnedObjectId> = engine
        .publish.modules
        .iter()
        .filter(|module| module.scanned.view == view_id)
        .map(|module| module.object)
        .collect();
    assert_eq!(
        round_objects, objects,
        "dependency IDs stay stable across the round trip"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        slots,
        "no slot rows across the round trip"
    );
    assert!(
        session
            .detached_slot_indices
            .iter()
            .flatten()
            .next()
            .is_none(),
        "zero detach submissions across the round trip: {:?}",
        session.detached_slot_indices
    );
    assert_eq!(
        session.attached_slots,
        vec![1, 0, 0],
        "one attach call per rescan, slots only on the first"
    );
}
