
#[test]
fn merge_ownership_e8_release_shared_pin_stays_claimless() {
    // E8 × shared-pin: R and L share one provider file; X owns a
    // distinct file. After E1 carries R, releasing X rebuilds the
    // remaining owners' facts: R rides claimless, L keeps its claims,
    // and the shared pin stays resolvable without becoming carried.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_x, 3);
    let module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let module_l = mo_reassign(providers[0].clone(), fixture.view_live);
    let module_x = mo_reassign(providers[1].clone(), fixture.view_x);
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_l]);
    seed_claims(&mut fixture.engine, fixture.view_x, &[module_x]);
    let shared = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_r)
        .expect("R's module seeded")
        .object;
    assert_eq!(
        fixture
            .engine
            .publish.modules
            .iter()
            .find(|module| module.scanned.view == fixture.view_live)
            .expect("L's module seeded")
            .object,
        shared,
        "R and L share one canonical pin"
    );
    mo_carry_r(&mut fixture);
    fixture.engine.release_scoped_owner(fixture.view_x).unwrap();
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .all(|view| view.id() != fixture.view_x),
        "the release dropped the owner's view"
    );
    assert!(
        fixture
            .engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != fixture.view_x),
        "the release dropped the owner's modules"
    );
    assert!(
        fixture.engine.publish.pinned.view_claims(fixture.view_r).is_none(),
        "the retired view owns no claims (scoped release)"
    );
    mo_assert_owner_live(
        &fixture.engine.publish.pinned,
        &fixture.engine.publish.modules,
        &fixture.engine.publish.plan,
        fixture.view_live,
        "scoped release",
    );
    assert!(
        fixture.engine.publish.pinned.summary(shared).is_some(),
        "the shared pin stays resolvable (scoped release)"
    );
    assert!(
        !fixture.engine.publish.pinned.carried_ids().contains(&shared),
        "a live-co-owned pin is owned, not carried (scoped release)"
    );
}

#[test]
fn merge_ownership_e8_release_carried_provider_stays_claimless() {
    // E8 × carried: R owns a sole provider file; X owns a distinct file
    // and Y a third. After E1 carries R, releasing X rebuilds the rest:
    // R rides claimless, Y keeps its claims, X is gone.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_x, 3);
    let module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let module_y = mo_reassign(providers[2].clone(), fixture.view_live);
    let module_x = mo_reassign(providers[1].clone(), fixture.view_x);
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_y]);
    seed_claims(&mut fixture.engine, fixture.view_x, &[module_x]);
    let sole = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_r)
        .expect("R's module seeded")
        .object;
    mo_carry_r(&mut fixture);
    fixture.engine.release_scoped_owner(fixture.view_x).unwrap();
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .all(|view| view.id() != fixture.view_x),
        "the release dropped the owner's view"
    );
    assert!(
        fixture
            .engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != fixture.view_x),
        "the release dropped the owner's modules"
    );
    assert!(
        fixture.engine.publish.pinned.view_claims(fixture.view_r).is_none(),
        "the retired view owns no claims (scoped release)"
    );
    mo_assert_owner_live(
        &fixture.engine.publish.pinned,
        &fixture.engine.publish.modules,
        &fixture.engine.publish.plan,
        fixture.view_live,
        "scoped release",
    );
    assert!(
        fixture.engine.publish.pinned.summary(sole).is_some(),
        "the carried pin stays resolvable (scoped release)"
    );
    assert!(
        fixture.engine.publish.pinned.carried_ids().contains(&sole),
        "the sole-carried pin reads as carried coverage (scoped release)"
    );
}

#[test]
fn merge_ownership_e8_release_drains_released_owner_pins() {
    // E8 x release drain: X owns a distinct provider file while R and L
    // share another. Releasing X must drain X's solely-owned pins from
    // the committed set (the remove_view call in release_scoped_owner),
    // not merely drop its view and modules: without the drain, X's pins
    // would linger resolvable-but-claimless (stale carried coverage)
    // and X's ID occupancy would never return. The live owner's pins
    // and slots, and the shared pin, all survive.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_x, 3);
    let module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let module_l = mo_reassign(providers[0].clone(), fixture.view_live);
    let module_x = mo_reassign(providers[1].clone(), fixture.view_x);
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_l]);
    seed_claims(
        &mut fixture.engine,
        fixture.view_x,
        std::slice::from_ref(&module_x),
    );
    let x_object = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_x)
        .expect("X's module seeded")
        .object;
    let shared = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_live)
        .expect("L's module seeded")
        .object;
    assert_ne!(x_object, shared, "X owns a distinct pin");
    assert!(
        fixture.engine.publish.pinned.summary(x_object).is_some(),
        "X's pin is resolvable before release"
    );
    mo_carry_r(&mut fixture);
    fixture.engine.release_scoped_owner(fixture.view_x).unwrap();
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .all(|view| view.id() != fixture.view_x),
        "the release dropped the owner's view"
    );
    assert!(
        fixture
            .engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != fixture.view_x),
        "the release dropped the owner's modules"
    );
    assert!(
        fixture.engine.publish.pinned.view_claims(fixture.view_x).is_none(),
        "the released owner files no claims"
    );
    assert!(
        fixture.engine.publish.pinned.summary(x_object).is_none(),
        "the released owner's sole pin drains from the committed set"
    );
    assert!(
        !fixture
            .engine
            .publish.pinned
            .module_aliased_under(&module_x, fixture.view_x),
        "the released owner's module no longer routes"
    );
    assert!(
        !fixture.engine.publish.pinned.carried_ids().contains(&x_object),
        "the drained pin does not linger as carried coverage"
    );
    assert!(
        !fixture
            .engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { fixture.engine.publish.plan.is_active(slot.index) && slot.object == x_object }),
        "the drained pin keeps no active slots (retired rows may linger as tombstones)"
    );
    mo_assert_owner_live(
        &fixture.engine.publish.pinned,
        &fixture.engine.publish.modules,
        &fixture.engine.publish.plan,
        fixture.view_live,
        "scoped release drain",
    );
    assert!(
        fixture.engine.publish.pinned.summary(shared).is_some(),
        "the shared pin stays resolvable (scoped release drain)"
    );
}

#[test]
fn merge_ownership_e8_release_preserves_pin_shared_with_a_carried_view() {
    // E8 x carried-shared: R and X share one provider file, L owns a
    // distinct file. After E1 carries R, releasing X must preserve the
    // shared pin: R's retained carried module still rides and keeps its
    // active slot ("retained carried ride"), while X's own view and
    // modules are gone.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_x, 3);
    let module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let module_x = mo_reassign(providers[0].clone(), fixture.view_x);
    let module_l = mo_reassign(providers[1].clone(), fixture.view_live);
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_l]);
    seed_claims(&mut fixture.engine, fixture.view_x, &[module_x]);
    let shared = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_r)
        .expect("R's module seeded")
        .object;
    assert_eq!(
        fixture
            .engine
            .publish.modules
            .iter()
            .find(|module| module.scanned.view == fixture.view_x)
            .expect("X's module seeded")
            .object,
        shared,
        "R and X share one canonical pin"
    );
    mo_carry_r(&mut fixture);
    assert!(
        fixture.engine.publish.pinned.summary(shared).is_some(),
        "the shared pin is resolvable before release"
    );
    assert!(
        fixture.engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == shared
        }),
        "R's module rides before release"
    );
    assert!(
        fixture
            .engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { fixture.engine.publish.plan.is_active(slot.index) && slot.object == shared }),
        "the shared object has an active slot before release"
    );
    fixture.engine.release_scoped_owner(fixture.view_x).unwrap();
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .all(|view| view.id() != fixture.view_x),
        "the release dropped the owner's view"
    );
    assert!(
        fixture
            .engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != fixture.view_x),
        "the release dropped the owner's modules"
    );
    assert!(
        fixture.engine.publish.pinned.summary(shared).is_some(),
        "the carried shared pin survives X's release"
    );
    assert!(
        fixture.engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == shared
        }),
        "R's retained carried module still rides after X's release"
    );
    assert!(
        fixture
            .engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { fixture.engine.publish.plan.is_active(slot.index) && slot.object == shared }),
        "the carried shared pin keeps an active slot after X's release"
    );
}

#[test]
fn merge_ownership_e8_release_shared_pin_with_live_and_carried_riders_survives() {
    // E8 x both: R, X and L all share one provider file. After E1
    // carries R, releasing X preserves the shared pin for the live
    // claimant L and the carried rider R; X itself is fully gone.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_x, 3);
    let module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let module_x = mo_reassign(providers[0].clone(), fixture.view_x);
    let module_l = mo_reassign(providers[0].clone(), fixture.view_live);
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_l]);
    seed_claims(&mut fixture.engine, fixture.view_x, &[module_x]);
    let shared = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_r)
        .expect("R's module seeded")
        .object;
    assert_eq!(
        fixture
            .engine
            .publish.modules
            .iter()
            .find(|module| module.scanned.view == fixture.view_x)
            .expect("X's module seeded")
            .object,
        shared,
        "R and X share one canonical pin"
    );
    assert_eq!(
        fixture
            .engine
            .publish.modules
            .iter()
            .find(|module| module.scanned.view == fixture.view_live)
            .expect("L's module seeded")
            .object,
        shared,
        "L shares the same canonical pin"
    );
    mo_carry_r(&mut fixture);
    fixture.engine.release_scoped_owner(fixture.view_x).unwrap();
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .all(|view| view.id() != fixture.view_x),
        "the release dropped the owner's view"
    );
    assert!(
        fixture
            .engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != fixture.view_x),
        "the release dropped the owner's modules"
    );
    assert!(
        fixture.engine.publish.pinned.summary(shared).is_some(),
        "the shared pin survives X's release"
    );
    assert!(
        fixture.engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == shared
        }),
        "R's retained carried module still rides after X's release"
    );
    assert!(
        fixture
            .engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { fixture.engine.publish.plan.is_active(slot.index) && slot.object == shared }),
        "the shared pin keeps an active slot after X's release"
    );
    mo_assert_owner_live(
        &fixture.engine.publish.pinned,
        &fixture.engine.publish.modules,
        &fixture.engine.publish.plan,
        fixture.view_live,
        "scoped release riders",
    );
}

#[test]
fn merge_ownership_e8_release_pin_shared_with_a_live_claimant_survives() {
    // E8 x live-shared: X and L share one provider file; R owns a
    // distinct file and is carried. Releasing X preserves the shared
    // pin for the live claimant L through both retention paths (L's
    // claims and the riding-module keep set); X itself is fully gone.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_x, 3);
    let module_r = mo_reassign(providers[1].clone(), fixture.view_r);
    let module_x = mo_reassign(providers[0].clone(), fixture.view_x);
    let module_l = mo_reassign(providers[0].clone(), fixture.view_live);
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_l]);
    seed_claims(&mut fixture.engine, fixture.view_x, &[module_x]);
    let shared = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_x)
        .expect("X's module seeded")
        .object;
    assert_eq!(
        fixture
            .engine
            .publish.modules
            .iter()
            .find(|module| module.scanned.view == fixture.view_live)
            .expect("L's module seeded")
            .object,
        shared,
        "X and L share one canonical pin"
    );
    mo_carry_r(&mut fixture);
    fixture.engine.release_scoped_owner(fixture.view_x).unwrap();
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .all(|view| view.id() != fixture.view_x),
        "the release dropped the owner's view"
    );
    assert!(
        fixture
            .engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != fixture.view_x),
        "the release dropped the owner's modules"
    );
    assert!(
        fixture.engine.publish.pinned.summary(shared).is_some(),
        "the live-shared pin survives X's release"
    );
    mo_assert_owner_live(
        &fixture.engine.publish.pinned,
        &fixture.engine.publish.modules,
        &fixture.engine.publish.plan,
        fixture.view_live,
        "scoped release live-shared",
    );
}

#[test]
fn merge_ownership_e8_release_preserves_dependency_pin_referenced_by_a_carried_view() {
    // E8 x carried-dependency: R's module binds one ordinary self
    // entry plus one entry in a distinct dependency object; X owns
    // and claims that dependency; L is unrelated and live. After E1
    // carries R, releasing X must preserve the dependency pin (the
    // keep closure covers bound entry targets, not just provider
    // objects): R's dependency entry stays bound and its active
    // dependency endpoint survives, while X is fully gone.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_x, 3);
    let mut module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let dep_entry = crate::discovery::scan::ScannedEntry {
        name: "C_Initialize",
        object: providers[2].key,
        object_path: providers[2].path.clone(),
        file_offset: providers[2].tables[0].entries[0].file_offset,
    };
    module_r.tables[0].entries.push(dep_entry);
    let module_x = mo_reassign(providers[2].clone(), fixture.view_x);
    let module_l = mo_reassign(providers[1].clone(), fixture.view_live);
    seed_claims(&mut fixture.engine, fixture.view_x, &[module_x]);
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_l]);
    let dep_object = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_x)
        .expect("X's module seeded")
        .object;
    let r_object = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_r)
        .expect("R's module seeded")
        .object;
    assert_ne!(dep_object, r_object, "the dependency is a distinct object");
    let r_entries: Vec<_> = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_r)
        .expect("R's module seeded")
        .entry_objects
        .iter()
        .flatten()
        .copied()
        .collect();
    assert!(
        r_entries.contains(&dep_object),
        "R's dependency entry binds pre-release"
    );
    assert!(
        r_entries.contains(&r_object),
        "R's self entry binds pre-release"
    );
    assert!(
        fixture
            .engine
            .publish.pinned
            .view_claims(fixture.view_x)
            .is_some_and(|claims| claims.pins.contains(&dep_object)),
        "X claims the dependency before R is carried"
    );
    mo_carry_r(&mut fixture);
    assert!(
        fixture.engine.publish.pinned.summary(dep_object).is_some(),
        "the dependency is resolvable before release"
    );
    assert!(
        fixture
            .engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { fixture.engine.publish.plan.is_active(slot.index) && slot.object == dep_object }),
        "the dependency has an active endpoint before release"
    );
    fixture.engine.release_scoped_owner(fixture.view_x).unwrap();
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .all(|view| view.id() != fixture.view_x),
        "the release dropped the owner's view"
    );
    assert!(
        fixture
            .engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != fixture.view_x),
        "the release dropped the owner's modules"
    );
    assert!(
        fixture.engine.publish.pinned.summary(dep_object).is_some(),
        "the carried module's dependency object survives X's release"
    );
    let r_entries_after: Vec<_> = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == r_object)
        .expect("R's retained carried module still rides after X's release")
        .entry_objects
        .iter()
        .flatten()
        .copied()
        .collect();
    assert!(
        r_entries_after.contains(&dep_object),
        "R's dependency entry stays bound after X's release"
    );
    assert!(
        fixture
            .engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { fixture.engine.publish.plan.is_active(slot.index) && slot.object == dep_object }),
        "the carried dependency keeps an active endpoint after X's release"
    );
}

#[test]
fn restore_start_publication_preserves_pin_shared_with_a_carried_view() {
    // Rollback twin for the E8 keep rule: R and X share one provider
    // file; R is carried then X's view departs mid-attempt. Restoring
    // the failed start must not purge the carried-shared pin: R's
    // module still rides and keeps its active slot, while the removed
    // view's own modules are gone.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_x, 2);
    let module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let module_x = mo_reassign(providers[0].clone(), fixture.view_x);
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_x, &[module_x]);
    let shared = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_r)
        .expect("R's module seeded")
        .object;
    assert_eq!(
        fixture
            .engine
            .publish.modules
            .iter()
            .find(|module| module.scanned.view == fixture.view_x)
            .expect("X's module seeded")
            .object,
        shared,
        "R and X share one canonical pin"
    );
    mo_carry_r(&mut fixture);
    assert!(
        fixture.engine.publish.pinned.summary(shared).is_some(),
        "the shared pin is resolvable before restore"
    );
    assert!(
        fixture
            .engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { fixture.engine.publish.plan.is_active(slot.index) && slot.object == shared }),
        "the shared object has an active slot before restore"
    );
    let snapshot = crate::discovery::engine::StartPublicationSnapshot {
        plan: fixture.engine.publish.plan.clone(),
        pinned: fixture.engine.publish.pinned.clone(),
        discovery: fixture.engine.publish.discovery.clone(),
        modules: fixture.engine.publish.modules.clone(),
        corroboration: fixture.engine.publish.counters.corroboration.clone(),
        manifest_fallbacks: fixture.engine.publish.counters.manifest_fallbacks.clone(),
        views: fixture.engine.view_table.views.iter().map(|view| view.id()).collect(),
        next_selection_binding_id: fixture.engine.selection.next_selection_binding_id,
        selection_bindings: fixture.engine.selection.selection_bindings.clone(),
        selection_claims: fixture.engine.selection.selection_claims.clone(),
        selection_tables: fixture.engine.selection.selection_tables.clone(),
    };
    fixture
        .engine
        .view_table.views
        .retain(|view| view.id() != fixture.view_x);
    fixture.engine.restore_start_publication(snapshot);
    assert!(
        fixture.engine.publish.pinned.summary(shared).is_some(),
        "the carried shared pin survives the restore"
    );
    assert!(
        fixture.engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == shared
        }),
        "R's retained carried module still rides after restore"
    );
    assert!(
        fixture
            .engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { fixture.engine.publish.plan.is_active(slot.index) && slot.object == shared }),
        "the carried shared pin keeps an active slot after restore"
    );
    assert!(
        fixture
            .engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != fixture.view_x),
        "the restore dropped the removed view's modules"
    );
}

#[test]
fn restore_start_publication_preserves_dependency_pin_referenced_by_a_carried_view() {
    // Rollback twin for the dependency closure: R binds a self entry
    // plus an entry in a distinct dependency object X owns; R is
    // carried, then X's view departs mid-attempt. Restoring the failed
    // start must preserve the dependency pin (the rollback keep covers
    // bound entry targets, not just provider objects): R's dependency
    // entry stays bound over a live raw route and keeps its active
    // endpoint, while the removed view's own modules are gone.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_x, 3);
    let mut module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let dep_entry = crate::discovery::scan::ScannedEntry {
        name: "C_Initialize",
        object: providers[2].key,
        object_path: providers[2].path.clone(),
        file_offset: providers[2].tables[0].entries[0].file_offset,
    };
    module_r.tables[0].entries.push(dep_entry);
    let module_x = mo_reassign(providers[2].clone(), fixture.view_x);
    let module_l = mo_reassign(providers[1].clone(), fixture.view_live);
    seed_claims(&mut fixture.engine, fixture.view_x, &[module_x]);
    seed_claims(
        &mut fixture.engine,
        fixture.view_r,
        std::slice::from_ref(&module_r),
    );
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_l]);
    let dep_object = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_x)
        .expect("X's module seeded")
        .object;
    mo_carry_r(&mut fixture);
    assert!(
        fixture.engine.publish.pinned.summary(dep_object).is_some(),
        "the dependency is resolvable before restore"
    );
    // The carry re-owns R's rows under the reserved carrier: the raw
    // route resolves through the carried module, not the stale view.
    let carried_r = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == Engine::CARRIED_VIEW_ID)
        .expect("R's carried module rides before restore")
        .scanned
        .clone();
    assert_eq!(
        fixture
            .engine
            .publish.pinned
            .id_for_scanned(&carried_r, providers[2].key, &providers[2].path),
        Some(dep_object),
        "the dependency raw route resolves before restore"
    );
    assert!(
        fixture
            .engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { fixture.engine.publish.plan.is_active(slot.index) && slot.object == dep_object }),
        "the dependency has an active endpoint before restore"
    );
    let snapshot = crate::discovery::engine::StartPublicationSnapshot {
        plan: fixture.engine.publish.plan.clone(),
        pinned: fixture.engine.publish.pinned.clone(),
        discovery: fixture.engine.publish.discovery.clone(),
        modules: fixture.engine.publish.modules.clone(),
        corroboration: fixture.engine.publish.counters.corroboration.clone(),
        manifest_fallbacks: fixture.engine.publish.counters.manifest_fallbacks.clone(),
        views: fixture.engine.view_table.views.iter().map(|view| view.id()).collect(),
        next_selection_binding_id: fixture.engine.selection.next_selection_binding_id,
        selection_bindings: fixture.engine.selection.selection_bindings.clone(),
        selection_claims: fixture.engine.selection.selection_claims.clone(),
        selection_tables: fixture.engine.selection.selection_tables.clone(),
    };
    fixture
        .engine
        .view_table.views
        .retain(|view| view.id() != fixture.view_x);
    fixture.engine.restore_start_publication(snapshot);
    assert!(
        fixture.engine.publish.pinned.summary(dep_object).is_some(),
        "the carried module's dependency object survives the restore"
    );
    let r_entries_after: Vec<_> = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == Engine::CARRIED_VIEW_ID)
        .expect("R's retained carried module still rides after restore")
        .entry_objects
        .iter()
        .flatten()
        .copied()
        .collect();
    assert!(
        r_entries_after.contains(&dep_object),
        "R's dependency entry stays bound after restore"
    );
    assert_eq!(
        fixture
            .engine
            .publish.pinned
            .id_for_scanned(&carried_r, providers[2].key, &providers[2].path),
        Some(dep_object),
        "R's dependency raw route survives the restore"
    );
    assert!(
        fixture
            .engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { fixture.engine.publish.plan.is_active(slot.index) && slot.object == dep_object }),
        "the carried dependency keeps an active endpoint after restore"
    );
    assert!(
        fixture
            .engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != fixture.view_x),
        "the restore dropped the removed view's modules"
    );
}

#[test]
fn merge_ownership_e8_release_drained_pin_keeps_no_active_slots() {
    // Slot-focused twin for the sole-owner drain: X owns a distinct
    // file and is released. The only assertion family is slot state:
    // no ACTIVE slot may reference X's drained pin (retired tombstone
    // rows may linger). This isolates the slot outcome that the drain
    // twin asserts downstream of its pin/module lines: combined
    // drain+filter loss fails here, while either single loss is
    // covered before slots are reached.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_x, 1);
    let module_x = mo_reassign(providers[0].clone(), fixture.view_x);
    seed_claims(&mut fixture.engine, fixture.view_x, &[module_x]);
    let x_object = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_x)
        .expect("X's module seeded")
        .object;
    fixture.engine.release_scoped_owner(fixture.view_x).unwrap();
    assert!(
        !fixture
            .engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { fixture.engine.publish.plan.is_active(slot.index) && slot.object == x_object }),
        "the drained pin keeps no active slots"
    );
}

#[test]
fn merge_ownership_e8_release_owner_without_filed_custody_succeeds() {
    // E8 x no-custody: X is a retained owner that never filed any pin
    // custody (no modules seeded, so no ownership row exists and the
    // removal returns None). The release still succeeds as a benign
    // no-op drain: X's view and record drop, other owners are
    // untouched. Occurrence of the None path in this fixture is proven
    // separately by running it under an expect() probe (must panic).
    let mut fixture = mo_owners();
    assert!(
        fixture.engine.publish.pinned.view_claims(fixture.view_x).is_none(),
        "X files no custody before release"
    );
    fixture.engine.release_scoped_owner(fixture.view_x).unwrap();
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .all(|view| view.id() != fixture.view_x),
        "the release dropped the owner's view"
    );
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .any(|view| view.id() == fixture.view_live),
        "the live owner stays listed"
    );
    assert!(
        fixture
            .engine
            .view_table.views
            .iter()
            .any(|view| view.id() == fixture.view_r),
        "the carried owner stays listed"
    );
}
