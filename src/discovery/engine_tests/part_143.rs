#[test]
fn merge_ownership_e3_loader_shared_pin_stays_claimless() {
    // E3 × shared-pin: a loader assembly rides the carried module for
    // the shared pin; the scanned view keeps fresh claims, R keeps none.
    let (mut engine, object) = mo_shared_engine();
    let scanned = ProcessViewId::for_test(MO_VIEW_FRESH);
    engine
        .view_table.views
        .push(ProcessView::open(scanned, std::process::id()).unwrap());
    let (loader_module, loader_pins, local) = {
        let view_ref = engine
            .view_table.views
            .iter()
            .find(|view| view.id() == scanned)
            .expect("the engine retains the scanned view");
        let loader_module = crate::discovery::identity::test_fixture::small_owned_module(view_ref);
        let loader_pins = pin_test_module(view_ref, &loader_module);
        let local = loader_pins
            .id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
            .expect("the loader pin resolves");
        (loader_module, loader_pins, local)
    };
    let (candidate, retained) = engine
        .loader_candidate(scanned, &loader_module, &loader_pins, local, Vec::new())
        .unwrap();
    assert!(
        retained.is_some(),
        "the loader assembly ran and kept its loader"
    );
    mo_assert_retired_claimless(&candidate.pinned, "loader assembly");
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        ProcessViewId::for_test(MO_VIEW_L),
        object,
        "loader assembly",
    );
    mo_assert_carried_pin(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        object,
        false,
        "loader assembly",
    );
}
#[test]
fn merge_ownership_e3_loader_carried_provider_stays_claimless() {
    // E3 × carried: the sole-carried provider rides the loader assembly
    // claimless while the live view keeps its claims.
    let (mut engine, object_r, object_b) = mo_sole_engine();
    let scanned = ProcessViewId::for_test(MO_VIEW_FRESH);
    engine
        .view_table.views
        .push(ProcessView::open(scanned, std::process::id()).unwrap());
    let (loader_module, loader_pins, local) = {
        let view_ref = engine
            .view_table.views
            .iter()
            .find(|view| view.id() == scanned)
            .expect("the engine retains the scanned view");
        let loader_module = crate::discovery::identity::test_fixture::small_owned_module(view_ref);
        let loader_pins = pin_test_module(view_ref, &loader_module);
        let local = loader_pins
            .id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
            .expect("the loader pin resolves");
        (loader_module, loader_pins, local)
    };
    let (candidate, retained) = engine
        .loader_candidate(scanned, &loader_module, &loader_pins, local, Vec::new())
        .unwrap();
    assert!(
        retained.is_some(),
        "the loader assembly ran and kept its loader"
    );
    mo_assert_retired_claimless(&candidate.pinned, "loader assembly");
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        ProcessViewId::for_test(MO_VIEW_B),
        object_b,
        "loader assembly",
    );
    mo_assert_carried_pin(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        object_r,
        true,
        "loader assembly",
    );
}
#[test]
fn merge_ownership_e4_lowering_shared_pin_stays_claimless() {
    // E4 × shared-pin, through the entry's exact rebuild call: the full
    // entry refuses R-riding candidates (D2 staleness; pinned by the
    // refusal guard below), so the ownership seam is the choke call with
    // the entry's tick events (fresh observed view), mirrored here
    // argument-for-argument (absorb + merge + keep-set).
    let (mut engine, object) = mo_shared_engine();
    let observed = ProcessViewId::for_test(MO_VIEW_FRESH);
    engine
        .view_table.views
        .push(ProcessView::open(observed, std::process::id()).unwrap());
    let lowered = overlay_module(overlay_key(u64::from(MO_VIEW_FRESH)));
    assert_eq!(lowered.view, observed);
    let mut lowered_pins = overlay_view_pin(&lowered, 1003, OVERLAY_SHA, 3, false);
    record_scan_ownership(&mut lowered_pins, observed, lowered.key, &lowered.path);
    let mut candidate_pins = engine.publish.pinned.clone();
    let mut skipped = Vec::new();
    skipped.extend(candidate_pins.absorb(lowered_pins));
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut raw_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    merge_scanned_module(&mut raw_modules, lowered);
    let fresh = BTreeSet::from([observed]);
    let candidate = engine
        .live_candidate_with_events(
            candidate_pins,
            raw_modules,
            skipped,
            &BTreeSet::new(),
            &fresh,
            &BTreeSet::new(),
            None,
        )
        .unwrap();
    assert!(
        candidate
            .modules
            .iter()
            .any(|module| module.scanned.view == observed),
        "the lowered module joins the rebuilt candidate"
    );
    mo_assert_retired_claimless(&candidate.pinned, "lowering rebuild");
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        ProcessViewId::for_test(MO_VIEW_L),
        object,
        "lowering rebuild",
    );
    mo_assert_carried_pin(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        object,
        false,
        "lowering rebuild",
    );
}
#[test]
fn merge_ownership_e4_lowering_refuses_with_r_riding() {
    // D2 guard: the full lowering entry refuses a carried-riding
    // candidate (generation_stale) and mutates nothing — Step 2 must
    // preserve this apply behavior while centralizing claim filing.
    let (mut engine, _object) = mo_shared_engine();
    let observed = ProcessViewId::for_test(MO_VIEW_FRESH);
    engine
        .view_table.views
        .push(ProcessView::open(observed, std::process::id()).unwrap());
    let lowered = overlay_module(overlay_key(u64::from(MO_VIEW_FRESH)));
    assert_eq!(lowered.view, observed);
    let mut pins = overlay_view_pin(&lowered, 1003, OVERLAY_SHA, 3, false);
    record_scan_ownership(&mut pins, observed, lowered.key, &lowered.path);
    let mut session = ScriptedSession::with_records([], 0);
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == observed)
        .expect("the engine retains the observed view");
    let slots_before = engine.publish.plan.slots.len();
    assert_eq!(
        mo_generation_markers(&engine),
        0,
        "no refusal is recorded before the lowering"
    );
    let outcome = engine
        .apply_pinned_lowered_module(
            lowered.clone(),
            pins,
            Vec::new(),
            position,
            1_000_000,
            &mut session,
            &mut additions,
            &mut pending,
        )
        .unwrap();
    assert!(
        matches!(outcome, DiscoveryRecordOutcome::Applied { .. }),
        "the entry returns normally (refusal is an outcome, not an error)"
    );
    assert_eq!(
        mo_generation_markers(&engine),
        1,
        "the lowering refused at the currency check"
    );
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != observed),
        "the refused lowering commits nothing"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        slots_before,
        "the refused lowering leaves the plan untouched"
    );
    mo_assert_retired_claimless(&engine.publish.pinned, "refused lowering");
}
#[test]
fn merge_ownership_e4_lowering_carried_provider_stays_claimless() {
    // E4 × carried, through the entry's exact rebuild call (see the
    // shared twin for why the full entry is refusal-guarded, not
    // commit-asserted).
    let (mut engine, object_r, object_b) = mo_sole_engine();
    let observed = ProcessViewId::for_test(MO_VIEW_FRESH);
    engine
        .view_table.views
        .push(ProcessView::open(observed, std::process::id()).unwrap());
    let lowered = overlay_module(overlay_key(u64::from(MO_VIEW_FRESH)));
    assert_eq!(lowered.view, observed);
    let mut lowered_pins = overlay_view_pin(&lowered, 1003, OVERLAY_SHA, 3, false);
    record_scan_ownership(&mut lowered_pins, observed, lowered.key, &lowered.path);
    let mut candidate_pins = engine.publish.pinned.clone();
    let mut skipped = Vec::new();
    skipped.extend(candidate_pins.absorb(lowered_pins));
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut raw_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    merge_scanned_module(&mut raw_modules, lowered);
    let fresh = BTreeSet::from([observed]);
    let candidate = engine
        .live_candidate_with_events(
            candidate_pins,
            raw_modules,
            skipped,
            &BTreeSet::new(),
            &fresh,
            &BTreeSet::new(),
            None,
        )
        .unwrap();
    assert!(
        candidate
            .modules
            .iter()
            .any(|module| module.scanned.view == observed),
        "the lowered module joins the rebuilt candidate"
    );
    mo_assert_retired_claimless(&candidate.pinned, "lowering rebuild");
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        ProcessViewId::for_test(MO_VIEW_B),
        object_b,
        "lowering rebuild",
    );
    mo_assert_carried_pin(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        object_r,
        true,
        "lowering rebuild",
    );
}
/// Commit carried fixture modules into an e07 engine (whose plan starts
/// empty, so the rescan's rebuild visibly attaches them).
fn mo_commit_into_e07(engine: &mut Engine, pins: PinnedObjects, modules: Vec<ScannedModule>) {
    let skips = engine.publish.pinned.absorb(pins);
    assert!(skips.is_empty(), "{skips:?}");
    let bound = mo_bind_and_carry(&mut engine.publish.pinned, &modules);
    engine.publish.modules.extend(bound);
}
#[test]
fn merge_ownership_e5_loader_scan_shared_pin_stays_claimless() {
    // E5 × shared-pin, through the entry's exact rebuild call (empty-scan
    // shape): the full entry refuses R-riding candidates (D2 staleness;
    // pinned by the refusal guard below), so the ownership seam is the
    // choke call with the entry's tick events (fresh scanned view),
    // mirrored here argument-for-argument.
    let mut engine = e07_engine();
    let parts = mo_shared_pin_parts();
    mo_commit_into_e07(
        &mut engine,
        parts.pins,
        vec![parts.module_r, parts.module_l.clone()],
    );
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(MO_VIEW_L), std::process::id()).unwrap());
    let object = parts.object;
    let scanned = ProcessViewId::for_test(0);
    let raw_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .filter(|module| module.scanned.view != scanned)
        .map(|module| module.scanned.clone())
        .collect();
    assert_eq!(raw_modules.len(), 2, "R and L ride the rebuild");
    let fresh = BTreeSet::from([scanned]);
    let candidate = engine
        .live_candidate_with_events(
            engine.publish.pinned.clone(),
            raw_modules,
            Vec::new(),
            &BTreeSet::new(),
            &fresh,
            &BTreeSet::new(),
            None,
        )
        .unwrap();
    mo_assert_retired_claimless(&candidate.pinned, "loader scan rebuild");
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        ProcessViewId::for_test(MO_VIEW_L),
        object,
        "loader scan rebuild",
    );
    mo_assert_carried_pin(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        object,
        false,
        "loader scan rebuild",
    );
}
#[test]
fn merge_ownership_e5_loader_scan_refuses_with_r_riding() {
    // D2 guard: the full loader-scan entry refuses a carried-riding
    // candidate (generation_stale) and mutates nothing — Step 2 must
    // preserve this apply behavior while centralizing claim filing.
    let mut engine = e07_engine();
    let parts = mo_sole_pin_parts();
    mo_commit_into_e07(
        &mut engine,
        parts.pins,
        vec![parts.module_r, parts.module_b.clone()],
    );
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(MO_VIEW_B), std::process::id()).unwrap());
    let context = e07_loader_context(&mut engine, ProcessViewId::for_test(0));
    let mut session = ScriptedSession::with_records([], 0);
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    assert_eq!(
        mo_generation_markers(&engine),
        0,
        "no refusal is recorded before the rescan"
    );
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(
        matches!(outcome, DiscoveryRecordOutcome::Applied { .. }),
        "the entry returns normally (refusal is an outcome, not an error)"
    );
    assert_eq!(
        mo_generation_markers(&engine),
        1,
        "the rescan refused at the currency check"
    );
    assert!(
        engine.publish.plan.slots.is_empty(),
        "the refused rescan leaves the empty plan untouched"
    );
    assert_eq!(
        engine.publish.modules.len(),
        2,
        "the refused rescan commits no found modules"
    );
    mo_assert_retired_claimless(&engine.publish.pinned, "refused loader scan");
}
#[test]
fn merge_ownership_e5_loader_scan_carried_provider_stays_claimless() {
    // E5 × carried, through the entry's exact rebuild call (see the
    // shared twin for why the full entry is refusal-guarded, not
    // commit-asserted).
    let mut engine = e07_engine();
    let parts = mo_sole_pin_parts();
    mo_commit_into_e07(
        &mut engine,
        parts.pins,
        vec![parts.module_r, parts.module_b.clone()],
    );
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(MO_VIEW_B), std::process::id()).unwrap());
    let (object_r, object_b) = (parts.object_r, parts.object_b);
    let scanned = ProcessViewId::for_test(0);
    let raw_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .filter(|module| module.scanned.view != scanned)
        .map(|module| module.scanned.clone())
        .collect();
    assert_eq!(raw_modules.len(), 2, "R and B ride the rebuild");
    let fresh = BTreeSet::from([scanned]);
    let candidate = engine
        .live_candidate_with_events(
            engine.publish.pinned.clone(),
            raw_modules,
            Vec::new(),
            &BTreeSet::new(),
            &fresh,
            &BTreeSet::new(),
            None,
        )
        .unwrap();
    mo_assert_retired_claimless(&candidate.pinned, "loader scan rebuild");
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        ProcessViewId::for_test(MO_VIEW_B),
        object_b,
        "loader scan rebuild",
    );
    mo_assert_carried_pin(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        object_r,
        true,
        "loader scan rebuild",
    );
}

#[test]
fn merge_ownership_e6_learned_staging_shared_pin_stays_claimless() {
    // E6 × shared-pin, through the entry's exact rebuild call: the full
    // entry refuses R-riding candidates (D2 staleness; pinned by the
    // refusal guard below), so the ownership seam is the choke call with
    // the entry's tick events (no keep-set), mirrored here
    // argument-for-argument.
    let (mut engine, object) = mo_shared_engine();
    let raw_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let candidate = engine
        .live_candidate_with_events(
            engine.publish.pinned.clone(),
            raw_modules,
            Vec::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            None,
        )
        .unwrap();
    mo_assert_retired_claimless(&candidate.pinned, "learned staging rebuild");
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        ProcessViewId::for_test(MO_VIEW_L),
        object,
        "learned staging rebuild",
    );
    mo_assert_carried_pin(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        object,
        false,
        "learned staging rebuild",
    );
}

/// Module-only learned-staging apply never runs: the latch stays set
/// and no currency refusal is recorded (the apply never starts).
#[test]
fn module_only_apply_learned_staging_never_applies() {
    let (mut engine, _object) = mo_shared_engine();
    engine.inputs.module_only = vec![PathBuf::from("/opt/p.so")];
    engine.learn.learned_unapplied = true;
    let mut session = ScriptedSession::with_records([], 0);
    engine.apply_learned_staging(&mut session);
    assert!(engine.learn.learned_unapplied, "latch untouched in module-only");
    assert_eq!(mo_generation_markers(&engine), 0, "no apply attempted");
}

#[test]
fn merge_ownership_e6_learned_staging_refuses_with_r_riding() {
    // D2 guard: the file-only learned apply refuses a carried-riding
    // candidate (generation_stale): the latch stays set and nothing
    // commits — Step 2 must preserve this while centralizing filing.
    let (mut engine, _object) = mo_shared_engine();
    engine.learn.learned_unapplied = true;
    let modules_before = engine.publish.modules.len();
    let slots_before = engine.publish.plan.slots.len();
    assert_eq!(
        mo_generation_markers(&engine),
        0,
        "no refusal is recorded before the staging apply"
    );
    let mut session = ScriptedSession::with_records([], 0);
    engine.apply_learned_staging(&mut session);
    assert!(
        engine.learn.learned_unapplied,
        "the refused apply leaves the latch set for the ordinary refresh"
    );
    assert_eq!(
        mo_generation_markers(&engine),
        1,
        "the staging apply refused at the currency check"
    );
    assert_eq!(
        engine.publish.modules.len(),
        modules_before,
        "the refused apply commits no modules"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        slots_before,
        "the refused apply leaves the plan untouched"
    );
    mo_assert_retired_claimless(&engine.publish.pinned, "refused learned staging");
}

#[test]
fn merge_ownership_e6_learned_staging_carried_provider_stays_claimless() {
    // E6 × carried, through the entry's exact rebuild call (see the
    // shared twin for why the full entry is refusal-guarded, not
    // commit-asserted).
    let (mut engine, object_r, object_b) = mo_sole_engine();
    let raw_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let candidate = engine
        .live_candidate_with_events(
            engine.publish.pinned.clone(),
            raw_modules,
            Vec::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            None,
        )
        .unwrap();
    mo_assert_retired_claimless(&candidate.pinned, "learned staging rebuild");
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        ProcessViewId::for_test(MO_VIEW_B),
        object_b,
        "learned staging rebuild",
    );
    mo_assert_carried_pin(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        object_r,
        true,
        "learned staging rebuild",
    );
}

#[test]
fn merge_ownership_e7_selection_shared_pin_stays_claimless() {
    // E7 × shared-pin: the selection-claim rebuild rides the carried
    // module for the shared pin claimless while the live co-owner keeps
    // its claims. Driven through the production choke with E7's exact
    // inputs (production's `propose_selection_claim` output plus the
    // same empty keep set the inline site passes); the pending admission
    // on the candidate proves the selection path ran.
    let (_fixture, mut engine, _session, first_binding) = attached_selection_route();
    let parts = mo_shared_pin_parts();
    let skips = engine.publish.pinned.absorb(parts.pins);
    assert!(skips.is_empty(), "{skips:?}");
    let bound = mo_bind_and_carry(
        &mut engine.publish.pinned,
        &[parts.module_r, parts.module_l.clone()],
    );
    // Absorb into a non-empty pin set reassigns ids: resolve the shared
    // pin from the bound modules, not from the standalone parts.
    let object = bound
        .iter()
        .find(|module| module.scanned.view == ProcessViewId::for_test(MO_VIEW_L))
        .expect("L's module bound")
        .object;
    assert_eq!(
        bound
            .iter()
            .find(|module| module.scanned.view == ProcessViewId::for_test(MO_VIEW_R))
            .expect("R's module bound")
            .object,
        object,
        "R and L share one canonical pin after absorb"
    );
    engine.publish.modules.extend(bound);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(MO_VIEW_L), std::process::id()).unwrap());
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
    let raw_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let candidate = engine
        .live_candidate_with_selection(
            engine.publish.pinned.clone(),
            raw_modules,
            claims,
            tables,
            pending,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(
        candidate.selection_admission.is_some(),
        "the selection rebuild ran with its pending admission"
    );
    mo_assert_retired_claimless(&candidate.pinned, "selection rebuild");
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        ProcessViewId::for_test(MO_VIEW_L),
        object,
        "selection rebuild",
    );
    mo_assert_carried_pin(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        object,
        false,
        "selection rebuild",
    );
}

#[test]
fn merge_ownership_e7_selection_carried_provider_stays_claimless() {
    // E7 × carried: the sole-carried provider rides the selection-claim
    // rebuild claimless while the live view keeps its claims.
    let (_fixture, mut engine, _session, first_binding) = attached_selection_route();
    let parts = mo_sole_pin_parts();
    let skips = engine.publish.pinned.absorb(parts.pins);
    assert!(skips.is_empty(), "{skips:?}");
    let bound = mo_bind_and_carry(
        &mut engine.publish.pinned,
        &[parts.module_r, parts.module_b.clone()],
    );
    // Absorb into a non-empty pin set reassigns ids: resolve from bound.
    let object_r = bound
        .iter()
        .find(|module| module.scanned.view == ProcessViewId::for_test(MO_VIEW_R))
        .expect("R's module bound")
        .object;
    let object_b = bound
        .iter()
        .find(|module| module.scanned.view == ProcessViewId::for_test(MO_VIEW_B))
        .expect("B's module bound")
        .object;
    assert_ne!(object_r, object_b, "sole pins stay distinct after absorb");
    engine.publish.modules.extend(bound);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(MO_VIEW_B), std::process::id()).unwrap());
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
    let raw_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let candidate = engine
        .live_candidate_with_selection(
            engine.publish.pinned.clone(),
            raw_modules,
            claims,
            tables,
            pending,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(
        candidate.selection_admission.is_some(),
        "the selection rebuild ran with its pending admission"
    );
    mo_assert_retired_claimless(&candidate.pinned, "selection rebuild");
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        ProcessViewId::for_test(MO_VIEW_B),
        object_b,
        "selection rebuild",
    );
    mo_assert_carried_pin(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        object_r,
        true,
        "selection rebuild",
    );
}

// E10–E12 authority-all controls (fresh-scan binds with no carried
// modules — the ungated binder is honest here because no committed
// state rides):
//   E10 `rebuild_discovered`: initial aggregate rebuild —
//     `scan_and_prearm_for_one_split_file_build_one_provider` (with
//     the `live_scan_for_a_prearmed_split_file_joins_one_provider`
//     and distinct-files siblings) drives the real entry binding a
//     fresh scan (asserts the scan-sourced plan module).
//   E11 `scan_reconciled_snapshot`: read-only snapshot rebinding current
//     scan inputs into a fresh aggregate — the control below drives the
//     real entry with two fresh views (no committed input exists).
//   E12 `inspect_system` aggregation (`bind_collection`): per-member
//     fresh scans into a fresh aggregate, offline —
//     `aimed_inventory_capture_admits_heuristic_module_first_come`
//     drives a member-bearing collect through the bind (32 admitted
//     endpoints), `bind_collection_populated_member_files_exact_derived_claims`
//     asserts its exact derived claims, and
//     `privileged_k1_no_route_collect_system_witness` (ignored
//     privileged cell) drives a real member-bearing collect.
//     `staged_count_manifest_defers_to_the_next_pass` drives the entry
//     with zero members, so the module binder is not reached there.

#[test]
fn merge_ownership_e11_snapshot_binds_fresh_views_with_claims() {
    // E11 × authority-all: the read-only snapshot rebinds current scan
    // inputs (fresh per-scan state, never committed modules) into a
    // fresh aggregate. Both views bind with claims.
    let mut engine = Engine::empty();
    for minor in [11u64, 12u64] {
        let module = overlay_module(overlay_key(minor));
        let mut pins = overlay_view_pin(&module, 2000 + minor, OVERLAY_SHA, 1, false);
        record_scan_ownership(&mut pins, module.view, module.key, &module.path);
        engine.view_table.scan_inputs.insert(
            module.view,
            ScanInput {
                modules: vec![module],
                pins,
                counters: DiscoveryCounters::default(),
            },
        );
    }
    let (modules, pinned) = engine.scan_reconciled_snapshot();
    assert_eq!(modules.len(), 2, "both fresh views bind");
    for view in [ProcessViewId::for_test(11), ProcessViewId::for_test(12)] {
        assert!(
            pinned.view_claims(view).is_some(),
            "the fresh view owns its snapshot claims: {view:?}"
        );
    }
    // The fresh-entry grant itself, not just row availability: each bound
    // row files its exact table object, its exact (object, offset)
    // targets, and its pins after the one recorded scan pin (the scan pin
    // names the row's own key and path, so it resolves to the same
    // object). A deny-all mutation at the snapshot caller files none of
    // this while both rows still reconcile.
    for view in [ProcessViewId::for_test(11), ProcessViewId::for_test(12)] {
        let module = modules
            .iter()
            .find(|module| module.scanned.view == view)
            .unwrap_or_else(|| panic!("the fresh row bound: {view:?}"));
        mo_assert_exact_row_claims(&pinned, module, &[module.object], "snapshot bind");
    }
}

/// One production-entry outcome: whether the entry committed, and how
/// many currency-check refusals it recorded. Each cell asserts its own
/// post-state internally; the case table asserts these two bits.
struct MoEntryOutcome {
    committed: bool,
    generation_markers: usize,
}

struct MoEntryCase {
    name: &'static str,
    run: fn() -> MoEntryOutcome,
    expect_committed: bool,
    expect_markers: usize,
}

/// E1 × carried, through build + apply: an unrelated refresh with R's
/// carried row riding refuses at the currency check and commits nothing.
fn mo_entry_e1_carried() -> MoEntryOutcome {
    let (mut engine, object) = mo_shared_engine();
    let modules_before = engine.publish.modules.clone();
    let plan_before = engine.publish.plan.clone();
    assert_eq!(mo_generation_markers(&engine), 0);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let candidate = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        candidate
            .modules
            .iter()
            .any(|module| module.scanned.view == ProcessViewId::for_test(MO_VIEW_R)),
        "R's carried row rides the refresh"
    );
    let mut session = ScriptedSession::with_records([], 0);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(!outcome.accepted(), "the carried-riding refresh refuses");
    assert_eq!(
        engine.publish.modules, modules_before,
        "the refusal commits no modules"
    );
    assert_eq!(
        engine.publish.plan, plan_before,
        "the refusal leaves the plan untouched"
    );
    mo_assert_retired_claimless(&engine.publish.pinned, "refused refresh");
    mo_assert_live_owner(
        &engine.publish.pinned,
        &engine.publish.modules,
        &engine.publish.plan,
        ProcessViewId::for_test(MO_VIEW_L),
        object,
        "refused refresh",
    );
    MoEntryOutcome {
        committed: false,
        generation_markers: mo_generation_markers(&engine),
    }
}
