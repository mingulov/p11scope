
/// Planner authority for one merged module, the `authority_of` shape from
/// `remapped_legacy_prefix_carries_only_the_fresh_extension_proof`: the
/// getter-present fixture blocks the sole leg, so linkage is the only leg
/// that can grant here.
fn mo_merge_authority_of(scanned: &ScannedModule) -> plan::AttachPlan {
    let object = PinnedObjectId(42);
    let reconciled = ReconciledModule {
        scanned: scanned.clone(),
        object,
        entry_objects: scanned
            .tables
            .iter()
            .map(|table| vec![object; table.entries.len()])
            .collect(),
        forward_verified: scanned
            .tables
            .iter()
            .map(|table| vec![false; table.entries.len()])
            .collect(),
        exports: std::sync::Arc::from(vec![("C_GetFunctionList".to_string(), 0x1000u64)]),
        getter_present: true,
        witness_fault: false,
    };
    plan::build_from_sources(
        std::slice::from_ref(&reconciled),
        &[],
        &PinnedObjects::empty(),
    )
}

#[test]
fn merge_ownership_direct_multi_row_link_drops_on_superseded_mapping() {
    // Direct × addr-change: one incoming module carries the same table at
    // two mappings, each with its own exact-standard link. Both rows union
    // onto one destination; the surviving row shows the second mapping, so
    // the second link re-derives onto it and the first link drops to
    // unlinked history — it must never point at another mapping's row.
    let key = mo_merge_key();
    let path = "/opt/p.so";
    let view = ProcessViewId::for_test(0);
    let existing = mo_merge_module(view, key, path, vec![], vec![]);
    let incoming = mo_merge_module(
        view,
        key,
        path,
        vec![
            mo_merge_table(key, path, 0x1000, false),
            mo_merge_table(key, path, 0x2000, false),
        ],
        vec![
            mo_merge_interface(0, Some(0)),
            mo_merge_interface(1, Some(1)),
        ],
    );
    let mut modules = vec![existing];
    merge_scanned_module(&mut modules, incoming);
    assert_eq!(modules.len(), 1, "same module unions, not twins");
    assert_eq!(
        modules[0].tables.len(),
        1,
        "one normalized table unions onto one row"
    );
    assert_eq!(
        modules[0].tables[0].address, 0x2000,
        "the fresher mapping wins the row"
    );
    assert_eq!(modules[0].interfaces.len(), 2);
    assert_eq!(
        modules[0].interfaces[0].table, None,
        "a superseded mapping keeps its link history unlinked"
    );
    assert_eq!(
        modules[0].interfaces[1].table,
        Some(0),
        "the surviving mapping keeps its own link"
    );
}

#[test]
fn merge_ownership_direct_repeated_remap_coalesces_unlinked_history() {
    // Direct × repeat-remap: alternating remaps of one linked table must
    // not accumulate an unlinked history row per remap — the invalidated
    // association coalesces with its equivalent unlinked record.
    let key = mo_merge_key();
    let path = "/opt/p.so";
    let view = ProcessViewId::for_test(0);
    let mut modules = vec![mo_merge_module(
        view,
        key,
        path,
        vec![mo_merge_table(key, path, 0x1000, false)],
        vec![mo_merge_interface(0, Some(0))],
    )];
    for round in 0..32 {
        let address = if round % 2 == 0 { 0x2000 } else { 0x1000 };
        merge_scanned_module(
            &mut modules,
            mo_merge_module(
                view,
                key,
                path,
                vec![mo_merge_table(key, path, address, false)],
                vec![mo_merge_interface(0, Some(0))],
            ),
        );
    }
    assert_eq!(modules.len(), 1);
    assert_eq!(modules[0].tables.len(), 1);
    let linked = modules[0]
        .interfaces
        .iter()
        .filter(|interface| interface.table.is_some())
        .count();
    let unlinked = modules[0]
        .interfaces
        .iter()
        .filter(|interface| interface.table.is_none())
        .count();
    assert_eq!(linked, 1, "one current link survives the remaps");
    assert_eq!(
        unlinked, 1,
        "repeated remaps keep one history row, not one per remap"
    );
}

#[test]
fn merge_ownership_direct_multi_row_union_grants_no_linkage() {
    // Direct × planner: the authority consequence of the superseded-mapping
    // rule. The merged row at the fresh address carries the fresh proof but
    // no linkage from the old mapping, so no leg grants and the prefix
    // stays count-only.
    let key = mo_merge_key();
    let path = "/opt/p.so";
    let view = ProcessViewId::for_test(0);
    let existing = mo_merge_module(view, key, path, vec![], vec![]);
    let incoming = mo_merge_module(
        view,
        key,
        path,
        vec![
            mo_merge_table(key, path, 0x1000, true),
            mo_merge_table(key, path, 0x2000, true),
        ],
        vec![mo_merge_interface(0, Some(0))],
    );
    let mut modules = vec![existing];
    merge_scanned_module(&mut modules, incoming);
    assert_eq!(modules.len(), 1, "same module unions, not twins");
    assert_eq!(modules[0].tables.len(), 1);
    assert_eq!(modules[0].tables[0].address, 0x2000);
    assert!(
        modules[0].tables[0].extension_impossible,
        "the union honors the fresh decode's proof"
    );
    assert_eq!(modules[0].interfaces.len(), 1);
    assert_eq!(
        modules[0].interfaces[0].table, None,
        "the superseded mapping's link drops"
    );
    let merged_authority = mo_merge_authority_of(&modules[0]);
    assert_eq!(merged_authority.slots.len(), 68);
    assert!(
        merged_authority
            .slots
            .iter()
            .all(|slot| !slot.semantic_authorized),
        "a superseded link never authorizes the surviving mapping"
    );
    assert!(
        merged_authority.standard_layout_evidence().is_empty(),
        "no leg grants on the multi-row union"
    );
    assert!(
        merged_authority
            .slots
            .iter()
            .all(|slot| slot.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY),
        "the multi-row union stays count-only"
    );
}

/// A live view whose committed module carries `tables`: refreshed scans
/// for it union through E1's `merge_scanned_module` call. Refreshed pins
/// re-pin the same file (a rescan that found the provider), so the merge
/// input binds instead of purging.
fn mo_merge_engine(
    view: ProcessViewId,
    key: ObjectKey,
    path: &str,
    tables: Vec<ScannedTable>,
    interfaces: Vec<ScannedInterface>,
) -> Engine {
    let committed = mo_merge_module(view, key, path, tables, interfaces);
    let mut pins = overlay_view_pin(&committed, 999, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut pins, view, key, path);
    // Strict-bind evidence for the rebuild choke (see the shared-pin parts).
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&committed));
    let (bound, skipped) = bind_scanned_modules(std::slice::from_ref(&committed), &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(bound.len(), 1);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.plan = plan::build_from_reconciled_modules(&bound);
    engine.publish.pinned = pins;
    engine.publish.modules = bound;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine
        .view_table.views
        .push(ProcessView::open(view, std::process::id()).unwrap());
    engine
}

fn mo_refresh_pins(module: &ScannedModule, mount_id: u64) -> PinnedObjects {
    let mut pins = overlay_view_pin(module, mount_id, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut pins, module.view, module.key, &module.path);
    // Strict-bind evidence for the rebuild choke (see the shared-pin parts).
    pins.prove_scanned_entries_for_test(std::slice::from_ref(module));
    pins
}

#[test]
fn merge_ownership_e1_refresh_multi_row_link_drops() {
    // E1 × addr-change: a refreshed scan carries the same table at two
    // mappings with asymmetric links. The union row shows the second
    // mapping; its link survives and the first mapping's link drops.
    let key = mo_merge_key();
    let path = "/opt/p.so";
    let view = ProcessViewId::for_test(7);
    // The retained row sits at a third address with live slots, so the
    // owned-run rescan carry rides it into the raw set as the union
    // target; both incoming rows remap onto it in turn.
    let mut engine = mo_merge_engine(
        view,
        key,
        path,
        vec![mo_merge_table(key, path, 0x0800, false)],
        vec![],
    );
    // Owned run: rescanned modules union into the retained module instead
    // of replacing it, so the refresh exercises the merge seam.
    engine.owned_run.owned_run_pid = Some(424242);
    let rescan = mo_merge_module(
        view,
        key,
        path,
        vec![
            mo_merge_table(key, path, 0x1000, false),
            mo_merge_table(key, path, 0x2000, false),
        ],
        vec![
            mo_merge_interface(0, Some(0)),
            mo_merge_interface(1, Some(1)),
        ],
    );
    let pins = mo_refresh_pins(&rescan, 1000);
    let refreshed = vec![(view, vec![rescan], pins)];
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let candidate = engine
        .inventory_candidate(&empty, &refreshed, &[], Vec::new(), &empty)
        .unwrap();
    let merged = candidate
        .modules
        .iter()
        .find(|module| module.scanned.view == view)
        .expect("the refreshed module binds through the union");
    assert_eq!(
        merged.scanned.tables.len(),
        1,
        "one normalized table unions onto one row"
    );
    assert_eq!(merged.scanned.tables[0].address, 0x2000);
    assert_eq!(merged.scanned.interfaces.len(), 2);
    assert_eq!(
        merged.scanned.interfaces[0].table, None,
        "a superseded mapping keeps its link history unlinked"
    );
    assert_eq!(
        merged.scanned.interfaces[1].table,
        Some(0),
        "the surviving mapping keeps its own link"
    );
}

#[test]
fn merge_ownership_e1_repeated_refresh_coalesces_history() {
    // E1 × repeat-remap: three alternating refreshed rescans of one linked
    // table keep one history row, not one per remap.
    let key = mo_merge_key();
    let path = "/opt/p.so";
    let view = ProcessViewId::for_test(7);
    let mut engine = mo_merge_engine(
        view,
        key,
        path,
        vec![mo_merge_table(key, path, 0x1000, false)],
        vec![mo_merge_interface(0, Some(0))],
    );
    // Owned run: rescanned modules union into the retained module instead
    // of replacing it, so each refresh exercises the merge seam.
    engine.owned_run.owned_run_pid = Some(424242);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    for round in 0..3u64 {
        let address = if round % 2 == 0 { 0x2000 } else { 0x1000 };
        let rescan = mo_merge_module(
            view,
            key,
            path,
            vec![mo_merge_table(key, path, address, false)],
            vec![mo_merge_interface(0, Some(0))],
        );
        let pins = mo_refresh_pins(&rescan, 1000 + round);
        let refreshed = vec![(view, vec![rescan], pins)];
        let candidate = engine
            .inventory_candidate(&empty, &refreshed, &[], Vec::new(), &empty)
            .unwrap();
        engine.publish.plan = candidate.plan;
        engine.publish.pinned = candidate.pinned;
        engine.publish.modules = candidate.modules;
    }
    let merged = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view)
        .expect("the refreshed module binds through the unions");
    assert_eq!(merged.scanned.tables.len(), 1);
    let linked = merged
        .scanned
        .interfaces
        .iter()
        .filter(|interface| interface.table.is_some())
        .count();
    let unlinked = merged
        .scanned
        .interfaces
        .iter()
        .filter(|interface| interface.table.is_none())
        .count();
    assert_eq!(linked, 1, "one current link survives the refreshes");
    assert_eq!(
        unlinked, 1,
        "repeated refreshes keep one history row, not one per remap"
    );
}

/// Lower one module through E4 and commit it: the entry merges, rebuilds
/// and applies, so the module's content in committed state proves the
/// merge ran.
fn mo_apply_lowered(engine: &mut Engine, lowered: &ScannedModule, mount_id: u64) {
    let mut pins = overlay_view_pin(lowered, mount_id, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut pins, lowered.view, lowered.key, &lowered.path);
    // Strict-bind evidence for the rebuild choke (see the shared-pin parts).
    pins.prove_scanned_entries_for_test(std::slice::from_ref(lowered));
    let mut session = ScriptedSession::with_records([], 0);
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == lowered.view)
        .expect("the engine retains the observed view");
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
        "the lowering applied"
    );
}

#[test]
fn merge_ownership_e4_lowered_multi_row_link_drops() {
    // E4 × addr-change: a lowered module carries the same table at two
    // mappings with asymmetric links. The union row shows the second
    // mapping; its link survives and the first mapping's link drops.
    let key = mo_merge_key();
    let path = "/opt/p.so";
    let view = ProcessViewId::for_test(7);
    let mut engine = mo_merge_engine(view, key, path, vec![], vec![]);
    let lowered = mo_merge_module(
        view,
        key,
        path,
        vec![
            mo_merge_table(key, path, 0x1000, false),
            mo_merge_table(key, path, 0x2000, false),
        ],
        vec![
            mo_merge_interface(0, Some(0)),
            mo_merge_interface(1, Some(1)),
        ],
    );
    mo_apply_lowered(&mut engine, &lowered, 1000);
    let merged = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view)
        .expect("the lowered module joined the committed state");
    assert_eq!(
        merged.scanned.tables.len(),
        1,
        "one normalized table unions onto one row"
    );
    assert_eq!(merged.scanned.tables[0].address, 0x2000);
    assert_eq!(merged.scanned.interfaces.len(), 2);
    assert_eq!(
        merged.scanned.interfaces[0].table, None,
        "a superseded mapping keeps its link history unlinked"
    );
    assert_eq!(
        merged.scanned.interfaces[1].table,
        Some(0),
        "the surviving mapping keeps its own link"
    );
}

#[test]
fn merge_ownership_e4_repeated_lowering_coalesces_history() {
    // E4 × repeat-remap: three alternating lowered remaps of one linked
    // table keep one history row, not one per remap.
    let key = mo_merge_key();
    let path = "/opt/p.so";
    let view = ProcessViewId::for_test(7);
    let mut engine = mo_merge_engine(
        view,
        key,
        path,
        vec![mo_merge_table(key, path, 0x1000, false)],
        vec![mo_merge_interface(0, Some(0))],
    );
    for round in 0..3u64 {
        let address = if round % 2 == 0 { 0x2000 } else { 0x1000 };
        let lowered = mo_merge_module(
            view,
            key,
            path,
            vec![mo_merge_table(key, path, address, false)],
            vec![mo_merge_interface(0, Some(0))],
        );
        mo_apply_lowered(&mut engine, &lowered, 1000 + round);
    }
    let merged = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view)
        .expect("the lowered module joined the committed state");
    assert_eq!(merged.scanned.tables.len(), 1);
    let linked = merged
        .scanned
        .interfaces
        .iter()
        .filter(|interface| interface.table.is_some())
        .count();
    let unlinked = merged
        .scanned
        .interfaces
        .iter()
        .filter(|interface| interface.table.is_none())
        .count();
    assert_eq!(linked, 1, "one current link survives the lowerings");
    assert_eq!(
        unlinked, 1,
        "repeated lowerings keep one history row, not one per remap"
    );
}

/// Owner 1 (admission refactor) staging: a failed newcomer's fresh
/// pin set exactly as production `record_scanned_candidate` files it
/// on the current tree — no pin, no ownership, the carried key
/// rejection plus the named skip. (Owner 1b updates this helper to
/// the new production shape: no pin, no ownership, no rejection,
/// named skip only.)
fn admission_owner1_failed_fresh(key: ObjectKey) -> (PinnedObjects, Vec<Skipped>) {
    let mut fresh = PinnedObjects::empty();
    let mut skips = Vec::new();
    skips.extend(fresh.reapply_rejected_keys(&BTreeSet::from([key])));
    assert!(fresh.rejects(key), "the fresh set carries the refusal");
    skips.push(Skipped {
        subject: OVERLAY_PATH.into(),
        reason: "mapping identity unavailable".into(),
    });
    (fresh, skips)
}

/// Owner 1 (admission refactor) staging: a failed newcomer's fresh
/// set with no carried rejection — no pin, no ownership, named skip
/// only. Exactly what a handle-budget wait files on every tree, and
/// what every unproven failure files after owner 1b.
fn admission_owner1_unproven_fresh() -> (PinnedObjects, Vec<Skipped>) {
    let skips = vec![Skipped {
        subject: OVERLAY_PATH.into(),
        reason: "mapping identity unavailable".into(),
    }];
    (PinnedObjects::empty(), skips)
}

/// Owner 1 (admission refactor) staging: a view that proved the
/// provider file — pin plus scan-time ownership, exactly what
/// `record_scanned_candidate` files on success — with synthetic
/// entries proved so strict live binds accept the peer.
fn admission_owner1_proven_peer(minor: u64, entries: u32) -> (ScannedModule, PinnedObjects) {
    let key = overlay_key(minor);
    let mut raw = overlay_module(key);
    raw.tables[0].entries = overlay_entries(&raw, first_offsets(entries));
    let mut pins = overlay_view_pin(&raw, 1, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut pins, raw.view, key, OVERLAY_PATH);
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&raw));
    (raw, pins)
}

/// Owner 1 (admission refactor), `inventory_candidate` cell: a
/// newcomer whose own pin failed keeps the proven peer's pin alive
/// (leg A, no-nuke) and binds nothing through the peer's identical
/// raw (leg B, fence), on both the rejection-carrying and the
/// rejection-free fresh shape. RED pre-refactor: leg A nukes the
/// peer, leg B binds the newcomer through it.
#[test]
fn admission_owner1_inventory_candidate_keeps_peer_and_binds_no_refused_module() {
    for leg in ["carried", "clean"] {
        let (raw, mut pins) = admission_owner1_proven_peer(210, 4);
        let (modules, skipped) = bind_scanned_modules(std::slice::from_ref(&raw), &mut pins);
        assert!(skipped.is_empty(), "{skipped:?}");
        let mut engine = Engine::empty();
        engine.publish.plan = plan::build_from_reconciled_modules(&modules);
        engine.publish.pinned = pins;
        engine.publish.modules = modules;
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        engine.publish_current_capture_facts().unwrap();
        assert_eq!(engine.publish.plan.active_slot_count(), 4);
        engine
            .view_table.views
            .push(ProcessView::open(raw.view, std::process::id()).unwrap());
        let mut session = ScriptedSession::default();
        session
            .attach_targets(
                &engine.publish.plan.slots,
                &engine.publish.pinned,
                &std::collections::BTreeSet::new(),
            )
            .unwrap();

        // The newcomer: the same exact raw module under a different
        // view, whose own pin failed — no fresh pin, no ownership
        // claim, one named skip. Mirrors the fresh per-scan set
        // production absorbs for the candidate.
        let view2 = ProcessViewId::for_test(211);
        let mut newcomer = raw.clone();
        newcomer.view = view2;
        let (fresh, skips) = match leg {
            "carried" => admission_owner1_failed_fresh(raw.key),
            _ => admission_owner1_unproven_fresh(),
        };
        let peer = ProcessView::open(view2, std::process::id()).unwrap();
        let candidate = engine
            .inventory_candidate(
                &std::collections::BTreeSet::new(),
                &[],
                &[(peer, vec![newcomer], fresh)],
                skips,
                &std::collections::BTreeSet::new(),
            )
            .unwrap();

        // Leg A (no-nuke): the physical pin is still the one retained
        // object, whatever the fresh shape carried.
        assert_eq!(
            candidate.pinned.pinned().count(),
            1,
            "[{leg}] the proven peer survives the failed newcomer"
        );
        // Leg B (fence): the retained view's module is the only bound
        // one; the refused newcomer module binds nothing through the
        // peer's identical raw.
        assert_eq!(
            candidate.modules.len(),
            1,
            "[{leg}] the refused newcomer module must not bind ({} bound)",
            candidate.modules.len()
        );
        assert_eq!(candidate.modules[0].scanned.view, raw.view);
        // Zero derived claims for the refused view ...
        let refused_claims = candidate.pinned.view_claims(view2);
        assert!(
            refused_claims.is_none_or(|claims| claims.tables.is_empty()
                && claims.targets.is_empty()
                && claims.pins.is_empty()),
            "[{leg}] the refused view owns nothing: {refused_claims:?}"
        );

        // Applying the candidate keeps every proven slot and detaches
        // no probe.
        let mut additions_allowed = true;
        engine
            .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
            .unwrap();
        assert_eq!(
            engine.publish.plan.active_slot_count(),
            4,
            "[{leg}] every proven slot stays active"
        );
        assert!(
            session.detached_slot_indices.iter().all(Vec::is_empty),
            "[{leg}] no probe detached: {:?}",
            session.detached_slot_indices
        );
    }
}

/// Owner 1 (admission refactor), `rebuild_discovered` cell: the
/// startup aggregate keeps the proven view's pin and binds only its
/// module when a second view's scan of the same file failed. RED
/// pre-refactor (the carried failure nukes the peer, or the failed
/// view binds through it).
#[test]
fn admission_owner1_rebuild_keeps_peer_and_binds_no_refused_module() {
    for leg in ["carried", "clean"] {
        let (raw, pins) = admission_owner1_proven_peer(212, 4);
        let mut newcomer = raw.clone();
        newcomer.view = ProcessViewId::for_test(213);
        let (fresh, skips) = match leg {
            "carried" => admission_owner1_failed_fresh(raw.key),
            _ => admission_owner1_unproven_fresh(),
        };
        let mut engine = Engine::empty();
        engine.view_table.scan_inputs.insert(
            raw.view,
            ScanInput {
                modules: vec![raw.clone()],
                pins,
                counters: DiscoveryCounters::default(),
            },
        );
        let newcomer_counters = DiscoveryCounters {
            object_skips: skips,
            ..Default::default()
        };
        engine.view_table.scan_inputs.insert(
            newcomer.view,
            ScanInput {
                modules: vec![newcomer],
                pins: fresh,
                counters: newcomer_counters,
            },
        );
        rebuild_discovered(&mut engine).unwrap();
        let bound_views: Vec<ProcessViewId> = engine
            .publish.modules
            .iter()
            .map(|module| module.scanned.view)
            .collect();
        assert_eq!(
            bound_views,
            vec![raw.view],
            "[{leg}] only the proving view binds: {bound_views:?}"
        );
        assert_eq!(
            engine.publish.pinned.pinned().count(),
            1,
            "[{leg}] the proven pin survives the failed view"
        );
        assert!(
            !engine.publish.pinned.rejects(raw.key),
            "[{leg}] the key stays admitted"
        );
    }
}

/// Owner 1 (admission refactor), `scan_reconciled_snapshot` cell:
/// the snapshot binds only the proving view's module when a second
/// view's scan of the same file failed. RED pre-refactor.
#[test]
fn admission_owner1_snapshot_binds_no_refused_module() {
    for leg in ["carried", "clean"] {
        let (raw, pins) = admission_owner1_proven_peer(214, 4);
        let mut newcomer = raw.clone();
        newcomer.view = ProcessViewId::for_test(215);
        let (fresh, skips) = match leg {
            "carried" => admission_owner1_failed_fresh(raw.key),
            _ => admission_owner1_unproven_fresh(),
        };
        let mut engine = Engine::empty();
        engine.view_table.scan_inputs.insert(
            raw.view,
            ScanInput {
                modules: vec![raw.clone()],
                pins,
                counters: DiscoveryCounters::default(),
            },
        );
        let newcomer_counters = DiscoveryCounters {
            object_skips: skips,
            ..Default::default()
        };
        engine.view_table.scan_inputs.insert(
            newcomer.view,
            ScanInput {
                modules: vec![newcomer],
                pins: fresh,
                counters: newcomer_counters,
            },
        );
        let (modules, pins) = engine.scan_reconciled_snapshot();
        let bound_views: Vec<ProcessViewId> =
            modules.iter().map(|module| module.scanned.view).collect();
        assert_eq!(
            bound_views,
            vec![raw.view],
            "[{leg}] only the proving view binds: {bound_views:?}"
        );
        assert!(!pins.rejects(raw.key), "[{leg}] the key stays admitted");
    }
}

/// Commits one overlay row, pinned as `inode`, for a view of this process;
/// returns that view and the row's object.
fn seed_overlay_row(
    engine: &mut Engine,
    key: scopekit_procfs::maps::ObjectKey,
    inode: u64,
) -> (ProcessViewId, crate::discovery::identity::PinnedObjectId) {
    let me = std::process::id();
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_r = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_r = ProcessView::open(id_r, me).unwrap();
    let mut module = overlay_module(key);
    module.view = id_r;
    let mut pins = overlay_view_pin(&module, inode, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut pins, id_r, key, &module.path);
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
    let seed = engine
        .inventory_candidate(
            &empty,
            &[],
            &[(view_r, vec![module], pins)],
            Vec::new(),
            &empty,
        )
        .unwrap();
    engine.publish.plan = seed.plan;
    engine.publish.pinned = seed.pinned;
    engine.publish.modules = seed.modules;
    engine.view_table.views.push(ProcessView::open(id_r, me).unwrap());
    let object = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == id_r)
        .expect("the seed row commits")
        .object;
    (id_r, object)
}

/// Retires the seeding view while newcomer `mark` still waits for admission:
/// the row must stay, carried by the reserved view.
fn retire_into_carrier(
    engine: &mut Engine,
    id_r: ProcessViewId,
    object: crate::discovery::identity::PinnedObjectId,
    mark: u32,
) {
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    engine.newcomer.newcomer_first_seen.insert(mark, None);
    let removed = engine
        .inventory_candidate(&BTreeSet::from([id_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = removed.plan;
    engine.publish.pinned = removed.pinned;
    engine.publish.modules = removed.modules;
    engine.view_table.views.retain(|view| view.id() != id_r);
    engine.release_view_id(id_r);
    assert!(
        engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "the carrier commits under the pending mark"
    );
}

#[test]
fn carried_fix1_cached_currency_excludes_reserved_carrier() {
    // Finding 1: a stable committed carrier with a pending newcomer must
    // never enter generation-currency checks. The cached builders must use
    // the same process-generation predicate as the full builder, or
    // preflight reports the reserved owner as a lost process generation
    // and refuses a checked-clean admission on an unchanged state.
    let key = overlay_key(778);
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let (id_r, object) = seed_overlay_row(&mut engine, key, 6000);
    retire_into_carrier(&mut engine, id_r, object, 424242);
    engine.publish.plan_rebuild_stable = true;
    // Cached path 1: the unchanged tick.
    let unchanged = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        !unchanged.views.contains(&Engine::CARRIED_VIEW_ID),
        "unchanged currency names no reserved owner: {:?}",
        unchanged.views
    );
    let session = ScriptedSession::default();
    let admission = engine.inventory_candidate_admission(&session, &unchanged, &empty, &[], &empty);
    assert!(
        admission.stale_views.is_empty(),
        "a stable carrier is not a stale generation: {:?}",
        admission.stale_views
    );
    // The staleness choke itself never compares the reserved owner as a
    // generation, even when one reaches it directly.
    assert!(
        stale_process_views(&[], &[], &BTreeSet::from([Engine::CARRIED_VIEW_ID])).is_empty(),
        "staleness skips the reserved owner"
    );
    // Cached path 2: empty churn carrying a checked-clean newcomer.
    let id_n = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_n = ProcessView::open(id_n, me).unwrap();
    let churn = engine
        .inventory_candidate(
            &empty,
            &[],
            &[(view_n, Vec::new(), PinnedObjects::empty())],
            Vec::new(),
            &empty,
        )
        .unwrap();
    assert!(
        !churn.views.contains(&Engine::CARRIED_VIEW_ID),
        "empty-churn currency names no reserved owner: {:?}",
        churn.views
    );
    assert!(
        churn.views.contains(&id_n),
        "the checked-clean newcomer stays in currency"
    );
    let view_n2 = ProcessView::open(id_n, me).unwrap();
    let admission2 = engine.inventory_candidate_admission(
        &session,
        &churn,
        &empty,
        &[(view_n2, Vec::new(), PinnedObjects::empty())],
        &empty,
    );
    assert!(
        admission2.stale_views.is_empty(),
        "no false loss beside the checked-clean newcomer: {:?}",
        admission2.stale_views
    );
    // Commit the newcomer: admitted, carrier still visible and claimless.
    engine.publish.plan = churn.plan;
    engine.publish.pinned = churn.pinned;
    engine.publish.modules = churn.modules;
    engine.view_table.views.push(ProcessView::open(id_n, me).unwrap());
    assert!(
        engine.view_table.views.iter().any(|view| view.id() == id_n),
        "the checked-clean newcomer commits"
    );
    assert!(
        engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "the carrier stays visible beside the admission"
    );
    assert!(
        engine.publish.pinned.view_claims(Engine::CARRIED_VIEW_ID).is_none(),
        "the carrier stays claimless beside the admission"
    );
    // Forced-full twin: the same currency through the full rebuild.
    engine.set_disable_empty_tick_fast_path_for_test(true);
    let full = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        full.built_by_full_rebuild,
        "the twin takes the full rebuild"
    );
    assert!(
        !full.views.contains(&Engine::CARRIED_VIEW_ID),
        "full currency names no reserved owner either"
    );
}
