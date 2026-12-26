
/// A System engine with R carried on the shared pin and L listed live.
fn mo_shared_engine() -> (Engine, PinnedObjectId) {
    let parts = mo_shared_pin_parts();
    let mut pins = parts.pins;
    let bound = mo_bind_and_carry(&mut pins, &[parts.module_r, parts.module_l.clone()]);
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
        .push(ProcessView::open(ProcessViewId::for_test(MO_VIEW_L), std::process::id()).unwrap());
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| engine.publish.plan.is_active(slot.index) && slot.object == parts.object),
        "the fixture starts attached"
    );
    (engine, parts.object)
}

/// A System engine with R carried on a sole pin and B listed live.
fn mo_sole_engine() -> (Engine, PinnedObjectId, PinnedObjectId) {
    let parts = mo_sole_pin_parts();
    let mut pins = parts.pins;
    let bound = mo_bind_and_carry(&mut pins, &[parts.module_r, parts.module_b.clone()]);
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
        .push(ProcessView::open(ProcessViewId::for_test(MO_VIEW_B), std::process::id()).unwrap());
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| engine.publish.plan.is_active(slot.index) && slot.object == parts.object_r),
        "the fixture starts attached"
    );
    (engine, parts.object_r, parts.object_b)
}

#[test]
fn merge_ownership_e1_inventory_shared_pin_stays_claimless() {
    // E1 × shared-pin: R retires with live co-owner L on one canonical
    // pin. Candidate 1 carries R under the reserved carrier; candidate 2
    // is an unrelated refresh while a newcomer waits. The live co-owner
    // covers the file, so the redundant carrier drops at assembly — the
    // rebind never happens and no claims can refile under R. Suppression
    // is per-view, never per-object; stale retirement then no-ops
    // without touching L.
    let parts = mo_shared_pin_parts();
    let module_b = overlay_module(overlay_key(u64::from(MO_VIEW_B)));
    let mut pins = parts.pins;
    assert!(
        pins.absorb(overlay_view_pin(&module_b, 1001, OVERLAY_SHA, 2, false))
            .is_empty()
    );
    record_scan_ownership(&mut pins, module_b.view, module_b.key, &module_b.path);
    let bound = mo_bind_and_carry(
        &mut pins,
        &[parts.module_r, parts.module_l.clone(), module_b.clone()],
    );
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.plan = plan::build_from_reconciled_modules(&bound);
    engine.publish.pinned = pins;
    engine.publish.modules = bound;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    for view in [MO_VIEW_L, MO_VIEW_B] {
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(view), std::process::id()).unwrap());
    }
    let view_r = ProcessViewId::for_test(MO_VIEW_R);
    let view_l = ProcessViewId::for_test(MO_VIEW_L);
    let view_b = ProcessViewId::for_test(MO_VIEW_B);
    let object = parts.object;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let carried = engine
        .inventory_candidate(&BTreeSet::from([view_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    mo_assert_retired_claimless(&carried.pinned, "removal carry");
    mo_assert_live_owner(
        &carried.pinned,
        &carried.modules,
        &carried.plan,
        view_l,
        object,
        "removal carry",
    );
    mo_assert_carried_pin(
        &carried.pinned,
        &carried.modules,
        &carried.plan,
        object,
        false,
        "removal carry",
    );
    engine.publish.plan = carried.plan;
    engine.publish.pinned = carried.pinned;
    engine.publish.modules = carried.modules;
    // A waiting newcomer: the refresh preserves carried pins instead of
    // purging them, so R's carried module binds again through the rebind
    // under test (with an empty preserve set the co-owned raw would decay
    // at the purge instead — see the decay twin below).
    engine.newcomer.newcomer_first_seen.insert(999_999, Some(1));
    let refreshed = vec![(view_b, Vec::new(), PinnedObjects::empty())];
    let next = engine
        .inventory_candidate(&empty, &refreshed, &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        next.built_by_full_rebuild,
        "the refresh rebuilds (no cached-plan shortcut)"
    );
    assert!(
        next.modules
            .iter()
            .all(|module| module.scanned.view != Engine::CARRIED_VIEW_ID),
        "the redundant carrier drops at assembly instead of rebinding"
    );
    mo_assert_retired_claimless(&next.pinned, "unrelated refresh");
    mo_assert_live_owner(
        &next.pinned,
        &next.modules,
        &next.plan,
        view_l,
        object,
        "unrelated refresh",
    );
    mo_assert_carried_pin(
        &next.pinned,
        &next.modules,
        &next.plan,
        object,
        false,
        "unrelated refresh",
    );
    // Stale retirement no-ops: assembly already dropped the redundant
    // carrier, so the live co-owner keeps the coverage untouched.
    let stale: BTreeSet<ProcessViewId> = BTreeSet::from([view_r]);
    let mut session = ScriptedSession::default();
    let mut outcome = super::ApplyOutcome::default();
    let mut staled = next;
    engine.retire_stale_candidate_sources(&mut session, &mut staled, &stale, &mut outcome);
    assert!(
        staled
            .modules
            .iter()
            .all(|module| module.scanned.view != view_r),
        "stale retirement drops the live-co-owned carried module as redundant"
    );
    mo_assert_retired_claimless(&staled.pinned, "stale retirement");
    mo_assert_live_owner(
        &staled.pinned,
        &staled.modules,
        &staled.plan,
        view_l,
        object,
        "stale retirement",
    );
    mo_assert_carried_pin(
        &staled.pinned,
        &staled.modules,
        &staled.plan,
        object,
        false,
        "stale retirement",
    );
}

#[test]
fn merge_ownership_e1_reused_view_id_releases_while_carried_row_rides() {
    // E1 × view-id reuse: R retires live alongside L with carry, so R's
    // row is re-owned by the reserved carrier while its numeric ID
    // returns to the free list. A later admission reuses that ID at
    // once: the retained row rides claimless under the carrier and can
    // never file claims under the reused numeric view. Once a live row
    // covers the carrier's file, the redundant carrier drops.
    let parts = mo_shared_pin_parts();
    let mut pins = parts.pins;
    // R stays live here (both views file claims); the retirement below
    // carries R through the production removal path.
    let (bound, skipped) =
        bind_scanned_modules(&[parts.module_r, parts.module_l.clone()], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(bound.len(), 2, "both live views bind");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.view_table.ids.set_next(100);
    engine.publish.plan = plan::build_from_reconciled_modules(&bound);
    engine.publish.pinned = pins;
    engine.publish.modules = bound;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    for view in [MO_VIEW_R, MO_VIEW_L] {
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(view), std::process::id()).unwrap());
    }
    let view_r = ProcessViewId::for_test(MO_VIEW_R);
    let view_l = ProcessViewId::for_test(MO_VIEW_L);
    let object = parts.object;
    assert!(
        engine.publish.pinned.view_claims(view_r).is_some(),
        "R starts live with its own claims"
    );
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| engine.publish.plan.is_active(slot.index) && slot.object == object),
        "the fixture starts attached"
    );
    // Commit R's retirement with carry, then release the ID exactly as
    // the tick does after an accepted apply.
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let carried = engine
        .inventory_candidate(&BTreeSet::from([view_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    mo_assert_retired_claimless(&carried.pinned, "removal carry");
    mo_assert_live_owner(
        &carried.pinned,
        &carried.modules,
        &carried.plan,
        view_l,
        object,
        "removal carry",
    );
    mo_assert_carried_pin(
        &carried.pinned,
        &carried.modules,
        &carried.plan,
        object,
        false,
        "removal carry",
    );
    engine.publish.plan = carried.plan;
    engine.publish.pinned = carried.pinned;
    engine.publish.modules = carried.modules;
    engine.view_table.views.retain(|view| view.id() != view_r);
    engine.release_view_id(view_r);
    assert!(
        engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "R's carried row stays committed under the reserved carrier after the release"
    );
    // The real admission path reuses the freed ID at once: the retained
    // row rides under the reserved carrier (claimless, binds only), so no
    // numeric view collides with the reused-ID generation.
    let me = std::process::id();
    let max_scan_pids = engine.turnover.max_scan_pids;
    let (new_views, _, _) = engine.admit_inventory_new_views(
        vec![me],
        &AdmissionLedger::Free {
            backlog: BTreeSet::new(),
        },
        max_scan_pids,
        &mut || Some(0),
    );
    let admitted = new_views
        .iter()
        .find(|(view, _, _)| view.pid() == me)
        .expect("the admission staged the member");
    assert_eq!(
        admitted.0.id(),
        view_r,
        "the freed ID is reused while its carried row rides under the carrier"
    );
    // The next allocation mints: the free list is empty again. The
    // replacement generation files exactly its own rows' claims; R stays
    // claimless with both slots attached.
    let fresh = engine.allocate_view_id_for_newcomer(me).unwrap();
    assert_eq!(
        fresh,
        ProcessViewId::for_test(100),
        "allocation mints once the freed ID is taken"
    );
    let fresh_view = ProcessView::open(fresh, me).unwrap();
    let module_n = overlay_module(overlay_key(u64::from(fresh.get())));
    assert_eq!(module_n.view, fresh);
    let mut pins_n = overlay_view_pin(&module_n, 1004, OVERLAY_SHA, 4, false);
    let dir = tempfile::tempdir().unwrap();
    crate::discovery::identity::test_fixture::reback(&mut pins_n, &crate::discovery::identity::test_fixture::backing_file(&dir, "new.so"));
    record_scan_ownership(&mut pins_n, fresh, module_n.key, &module_n.path);
    // Strict-bind evidence for the rebuild choke (see the shared-pin parts).
    pins_n.prove_scanned_entries_for_test(std::slice::from_ref(&module_n));
    let candidate = engine
        .inventory_candidate(
            &empty,
            &[],
            &[(fresh_view, vec![module_n], pins_n)],
            Vec::new(),
            &empty,
        )
        .unwrap();
    assert!(
        candidate
            .modules
            .iter()
            .all(|module| module.scanned.view != Engine::CARRIED_VIEW_ID),
        "the redundant carrier drops once the live co-owner covers its file"
    );
    let object_n = candidate
        .modules
        .iter()
        .find(|module| module.scanned.view == fresh)
        .expect("the replacement generation's row rides")
        .object;
    assert_ne!(object_n, object, "the generations cover distinct objects");
    let fresh_claims = candidate
        .pinned
        .view_claims(fresh)
        .expect("the replacement generation files claims");
    assert!(
        !fresh_claims.pins.contains(&object)
            && !fresh_claims.tables.contains(&object)
            && !fresh_claims.targets.iter().any(|(id, _)| *id == object),
        "the replacement generation files only its own rows' claims"
    );
    mo_assert_retired_claimless(&candidate.pinned, "replacement admission");
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        view_l,
        object,
        "replacement admission",
    );
    mo_assert_live_owner(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        fresh,
        object_n,
        "replacement admission",
    );
    mo_assert_carried_pin(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        object,
        false,
        "replacement admission",
    );
    // Committing the replacement candidate leaves the live co-owner and
    // the replacement generation reporting, the object attached, and no
    // carried rows behind: every file has a live row.
    engine.publish.plan = candidate.plan;
    engine.publish.pinned = candidate.pinned;
    engine.publish.modules = candidate.modules;
    engine.view_table.views.push(ProcessView::open(fresh, me).unwrap());
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == view_l && module.object == object),
        "the live co-owner still reports the object"
    );
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == fresh && module.object == object_n),
        "the replacement generation still reports its object"
    );
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != Engine::CARRIED_VIEW_ID),
        "no carried rows remain once live rows cover every object"
    );
}

#[test]
fn carried_view_ids_system_sequential_views_recycle_ids_and_bound_modules() {
    // Detailed view-ID churn: Scope::System admitting and exiting 1100
    // sequential views mapping one object (a Detailed process-view
    // allocator exercise, not an Inventory endpoint-sizing result).
    // Allocation must keep succeeding (an exited view's ID recycles
    // once its carried row no longer names it), committed modules must
    // stay bounded (carried rows merge under one reserved owner and
    // drop once a live row covers the object), no held ID may leak
    // (partial leakage fails here, not just exhaustion), and minted
    // IDs stay at a small stable maximum. Every iteration drives the
    // commit seam (`refresh_held_view_ids`, as the commit does) and
    // the release seam (`release_view_id`), so the maintained
    // named/held sets — not just the free list — prove exact.
    let key = overlay_key(777);
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let mut prev: Option<ProcessViewId> = None;
    let mut admitted: u32 = 0;
    for i in 0..=1100u32 {
        let id = match engine.allocate_view_id_for_newcomer(me) {
            Ok(id) => id,
            Err(_) => break,
        };
        let view = ProcessView::open(id, me).unwrap();
        let mut module = overlay_module(key);
        module.view = id;
        let mut pins = overlay_view_pin(&module, 5000 + u64::from(i), OVERLAY_SHA, 1, false);
        record_scan_ownership(&mut pins, id, key, &module.path);
        pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
        let removed = prev.map(|p| BTreeSet::from([p])).unwrap_or_default();
        let candidate = engine
            .inventory_candidate(
                &removed,
                &[],
                &[(view, vec![module], pins)],
                Vec::new(),
                &empty,
            )
            .unwrap();
        engine.publish.plan = candidate.plan;
        engine.publish.pinned = candidate.pinned;
        engine.publish.modules = candidate.modules;
        // The commit seam: rebuild the maintained sets beside the
        // assignment, exactly as committing this candidate would.
        engine.refresh_held_view_ids();
        if let Some(p) = prev {
            engine.view_table.views.retain(|view| view.id() != p);
            engine.release_view_id(p);
        }
        engine.view_table.views.push(ProcessView::open(id, me).unwrap());
        if i == 0 {
            let object = engine
                .publish.modules
                .iter()
                .find(|module| module.scanned.view == id)
                .expect("the first row commits")
                .object;
            assert!(
                engine
                    .publish.plan
                    .slots
                    .iter()
                    .any(|slot| engine.publish.plan.is_active(slot.index) && slot.object == object),
                "the fixture starts attached (carry gate open)"
            );
        }
        prev = Some(id);
        admitted += 1;
    }
    eprintln!(
        "carried-view-ids probe: admitted={admitted} modules={}",
        engine.publish.modules.len()
    );
    assert_eq!(
        admitted, 1101,
        "allocation keeps succeeding across 1100 sequential views"
    );
    assert!(
        engine.publish.modules.len() <= 4,
        "committed modules stay bounded, got {}",
        engine.publish.modules.len()
    );
    assert!(
        engine.view_table.ids.held().is_empty(),
        "no held ID leaks across the churn, got {:?}",
        engine.view_table.ids.held()
    );
    assert!(
        engine.view_table.ids.next() <= 4,
        "minted IDs stay at a small stable maximum, got {}",
        engine.view_table.ids.next()
    );
    // The named set is exact: every committed row's view and no other.
    let named_rows: BTreeSet<u32> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.view.get())
        .collect();
    assert_eq!(
        *engine.view_table.ids.named(), named_rows,
        "the maintained named set matches the committed rows"
    );
}

#[test]
fn carried_view_ids_system_carried_row_reports_until_detach() {
    // Twin: the carried row still reports (covers its object) on the tick
    // its view exits, then retires once no live view maps the object and no
    // newcomer waits (proven unmapped) instead of riding forever.
    let key = overlay_key(778);
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let covers = |engine: &Engine, object: PinnedObjectId| {
        engine.publish.modules.iter().any(|module| module.object == object)
    };
    let admit = |engine: &mut Engine, raw_id: u64| {
        let id = engine.allocate_view_id_for_newcomer(me).unwrap();
        let view = ProcessView::open(id, me).unwrap();
        let mut module = overlay_module(key);
        module.view = id;
        let mut pins = overlay_view_pin(&module, raw_id, OVERLAY_SHA, 1, false);
        record_scan_ownership(&mut pins, id, key, &module.path);
        pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
        let candidate = engine
            .inventory_candidate(
                &empty,
                &[],
                &[(view, vec![module], pins)],
                Vec::new(),
                &empty,
            )
            .unwrap();
        engine.publish.plan = candidate.plan;
        engine.publish.pinned = candidate.pinned;
        engine.publish.modules = candidate.modules;
        engine.view_table.views.push(ProcessView::open(id, me).unwrap());
        id
    };
    let id_r = admit(&mut engine, 6000);
    let object = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == id_r)
        .expect("the seed row commits")
        .object;
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| engine.publish.plan.is_active(slot.index) && slot.object == object),
        "the fixture starts attached (carry gate open)"
    );
    // Tick 1: R exits with no successor and no pending newcomer.
    let removed = engine
        .inventory_candidate(&BTreeSet::from([id_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = removed.plan;
    engine.publish.pinned = removed.pinned;
    engine.publish.modules = removed.modules;
    engine.view_table.views.retain(|view| view.id() != id_r);
    engine.release_view_id(id_r);
    assert!(
        covers(&engine, object),
        "the carried row still reports on its view's exit tick"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "the pin survives while the carrier row still reports"
    );
    assert!(
        engine.publish.pinned.carried_ids().contains(&object),
        "the riding pin reads as carried coverage while the row reports"
    );
    // Tick 2 (quiet, nothing pending): the unmapped carrier retires.
    let quiet = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = quiet.plan;
    engine.publish.pinned = quiet.pinned;
    engine.publish.modules = quiet.modules;
    assert!(
        !covers(&engine, object),
        "the unmapped carried row retires instead of riding forever"
    );
    assert!(
        engine.publish.pinned.summary(object).is_none(),
        "the carrier-only pin reclaims with its last row"
    );
    assert!(
        !engine.publish.pinned.carried_ids().contains(&object),
        "the reclaimed pin leaves carried coverage"
    );
    // Ticks 3-4: the quiet-tick fast path must not shelter a droppable
    // carrier. Re-carry under a pending newcomer (hold), drain the mark,
    // settle, then tick quietly.
    let id_s = admit(&mut engine, 6001);
    // The tick-2 detach reclaimed the pin, so the re-admit pins the
    // same file under a fresh object id; resolve it for the hold below.
    let object = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == id_s)
        .expect("the re-admit commits under a fresh object after the reclaim")
        .object;
    engine.newcomer.newcomer_first_seen.insert(424242, None);
    let recarried = engine
        .inventory_candidate(&BTreeSet::from([id_s]), &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = recarried.plan;
    engine.publish.pinned = recarried.pinned;
    engine.publish.modules = recarried.modules;
    engine.view_table.views.retain(|view| view.id() != id_s);
    engine.release_view_id(id_s);
    assert!(
        covers(&engine, object),
        "the carrier holds while a newcomer waits"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "the re-admitted pin survives while the new carrier holds"
    );
    engine.newcomer.newcomer_first_seen.remove(&424242);
    engine.publish.plan_rebuild_stable = true;
    let settled = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = settled.plan;
    engine.publish.pinned = settled.pinned;
    engine.publish.modules = settled.modules;
    assert!(
        !covers(&engine, object),
        "the settled quiet tick drops the proven-unmapped carrier"
    );
    assert!(
        engine.publish.pinned.summary(object).is_none(),
        "the settled detach reclaims the carrier-only pin"
    );
}

#[test]
fn carried_view_ids_owned_conservative_releases_and_bounds() {
    // Owned-run shape of the same leak: conservative_candidate carries with
    // the same reserved owner, drops live-covered carriers synchronously,
    // and frees the numeric ID at once.
    let parts = mo_shared_pin_parts();
    let mut pins = parts.pins;
    let (bound, skipped) =
        bind_scanned_modules(&[parts.module_r, parts.module_l.clone()], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(bound.len(), 2, "both live views bind");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(std::process::id());
    engine.owned_run.owned_run_pid = Some(std::process::id());
    engine.view_table.ids.set_next(100);
    engine.publish.plan = plan::build_from_reconciled_modules(&bound);
    engine.publish.pinned = pins;
    engine.publish.modules = bound;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    for view in [MO_VIEW_R, MO_VIEW_L] {
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(view), std::process::id()).unwrap());
    }
    let view_r = ProcessViewId::for_test(MO_VIEW_R);
    let view_l = ProcessViewId::for_test(MO_VIEW_L);
    let object = parts.object;
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| engine.publish.plan.is_active(slot.index) && slot.object == object),
        "the fixture starts attached (carry gate open)"
    );
    let carried = engine
        .conservative_candidate(&BTreeSet::from([view_r]), &BTreeSet::new())
        .unwrap();
    engine.publish.plan = carried.plan;
    engine.publish.pinned = carried.pinned;
    engine.publish.modules = carried.modules;
    engine.view_table.views.retain(|view| view.id() != view_r);
    engine.release_view_id(view_r);
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == view_l && module.object == object),
        "the live co-owner still reports the object"
    );
    assert!(
        !engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == view_r),
        "the retired view names no committed row"
    );
    let reused = engine.allocate_view_id().unwrap();
    assert_eq!(reused, view_r, "the retired row's ID returns to admission");
}

#[test]
fn merge_ownership_e1_inventory_shared_pin_empty_preserve_ends_carry() {
    // E1 × shared-pin decay shape (GREEN guard): with an empty preserve
    // set the unrelated refresh purges R's unowned raw alias — the pin
    // stays via L's alias — and the live co-owner covers the file, so
    // the redundant carrier drops at assembly with no claims ever
    // refiled. Coverage continues through the live co-owner. This pins
    // the pin-level decay plus the synchronous end of the carry; the
    // refile hazard (preserved pin, module still binding) is the twin
    // above.
    let parts = mo_shared_pin_parts();
    let module_b = overlay_module(overlay_key(u64::from(MO_VIEW_B)));
    let mut pins = parts.pins;
    assert!(
        pins.absorb(overlay_view_pin(&module_b, 1001, OVERLAY_SHA, 2, false))
            .is_empty()
    );
    record_scan_ownership(&mut pins, module_b.view, module_b.key, &module_b.path);
    let bound = mo_bind_and_carry(
        &mut pins,
        &[parts.module_r, parts.module_l.clone(), module_b.clone()],
    );
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.plan = plan::build_from_reconciled_modules(&bound);
    engine.publish.pinned = pins;
    engine.publish.modules = bound;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    for view in [MO_VIEW_L, MO_VIEW_B] {
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(view), std::process::id()).unwrap());
    }
    let view_r = ProcessViewId::for_test(MO_VIEW_R);
    let view_l = ProcessViewId::for_test(MO_VIEW_L);
    let view_b = ProcessViewId::for_test(MO_VIEW_B);
    let object = parts.object;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let carried = engine
        .inventory_candidate(&BTreeSet::from([view_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        carried.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "R's module rides the removal carry under the reserved carrier"
    );
    engine.publish.plan = carried.plan;
    engine.publish.pinned = carried.pinned;
    engine.publish.modules = carried.modules;
    assert!(
        engine.newcomer.newcomer_first_seen.is_empty(),
        "no newcomers wait, so the refresh preserves nothing"
    );
    let refreshed = vec![(view_b, Vec::new(), PinnedObjects::empty())];
    let next = engine
        .inventory_candidate(&empty, &refreshed, &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        next.built_by_full_rebuild,
        "the refresh rebuilds (no cached-plan shortcut)"
    );
    assert!(
        next.modules
            .iter()
            .all(|module| module.scanned.view != view_r),
        "the purge ends the co-owned carry by dropping its raw alias"
    );
    mo_assert_retired_claimless(&next.pinned, "unrelated refresh");
    mo_assert_live_owner(
        &next.pinned,
        &next.modules,
        &next.plan,
        view_l,
        object,
        "unrelated refresh",
    );
    mo_assert_carried_pin(
        &next.pinned,
        &next.modules,
        &next.plan,
        object,
        false,
        "unrelated refresh",
    );
}
#[test]
fn merge_ownership_e2_conservative_shared_pin_stays_claimless() {
    // E2 × shared-pin: R retires with live co-owner L on one canonical
    // pin. Replay 1 carries R; replay 2 has no new retirements. The
    // already-carried module must not regain claims under R.
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    let parts = mo_shared_pin_parts();
    let mut pins = parts.pins;
    let bound = mo_bind_and_carry(&mut pins, &[parts.module_r, parts.module_l.clone()]);
    let mut engine = Engine::empty();
    engine.inputs.scope = cgroup;
    engine.owned_run.owned_run_pid = Some(424242);
    engine.publish.plan = plan::build_from_reconciled_modules(&bound);
    engine.publish.pinned = pins;
    engine.publish.modules = bound;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(MO_VIEW_L), std::process::id()).unwrap());
    let view_r = ProcessViewId::for_test(MO_VIEW_R);
    let view_l = ProcessViewId::for_test(MO_VIEW_L);
    let object = parts.object;
    let keys: BTreeSet<ObjectKey> = BTreeSet::new();
    let carried = engine
        .conservative_candidate(&BTreeSet::from([view_r]), &keys)
        .unwrap();
    mo_assert_retired_claimless(&carried.pinned, "retiring replay");
    mo_assert_live_owner(
        &carried.pinned,
        &carried.modules,
        &carried.plan,
        view_l,
        object,
        "retiring replay",
    );
    mo_assert_carried_pin(
        &carried.pinned,
        &carried.modules,
        &carried.plan,
        object,
        false,
        "retiring replay",
    );
    engine.publish.plan = carried.plan;
    engine.publish.pinned = carried.pinned;
    engine.publish.modules = carried.modules;
    let later = engine
        .conservative_candidate(&BTreeSet::new(), &keys)
        .unwrap();
    mo_assert_retired_claimless(&later.pinned, "later replay");
    mo_assert_live_owner(
        &later.pinned,
        &later.modules,
        &later.plan,
        view_l,
        object,
        "later replay",
    );
    mo_assert_carried_pin(
        &later.pinned,
        &later.modules,
        &later.plan,
        object,
        false,
        "later replay",
    );
}
