
#[test]
fn merge_ownership_e9_reconcile_shared_pin_stays_claimless() {
    // E9 × shared-pin: R and L share one provider file. After E1 carries
    // R, a partial receipt for L (its committed file plus one fresh
    // file) reconciles: R rides claimless, L keeps its claims, and the
    // fresh file visibly joins (proving the receipt merged).
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_live, 3);
    let module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let module_l = mo_reassign(providers[0].clone(), fixture.view_live);
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_l]);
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
    let fresh = mo_reassign(providers[2].clone(), fixture.view_live);
    let committed = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_live)
        .expect("L's committed module rides the receipt")
        .scanned
        .clone();
    let scanned = receipt(
        &mut fixture.engine,
        fixture.view_live,
        vec![committed, fresh],
        true,
    );
    assert!(matches!(scanned, ScanReceipt::AdditionsOnly(_)));
    let prepared = fixture
        .engine
        .prepare_inventory_reconciliation(scanned, &mut FixtureImages)
        .unwrap();
    let candidate = prepared.candidate();
    assert_eq!(
        candidate.modules.len(),
        3,
        "the receipt merges its fresh file with the committed modules"
    );
    assert!(
        candidate.pinned.view_claims(fixture.view_r).is_none(),
        "the retired view owns no claims (reconciliation)"
    );
    mo_assert_owner_live(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        fixture.view_live,
        "reconciliation",
    );
    assert!(
        candidate.pinned.summary(shared).is_some(),
        "the shared pin stays resolvable (reconciliation)"
    );
    assert!(
        !candidate.pinned.carried_ids().contains(&shared),
        "a live-co-owned pin is owned, not carried (reconciliation)"
    );
}

#[test]
fn merge_ownership_e9_reconcile_carried_provider_stays_claimless() {
    // E9 × carried: R owns a sole file, Y a distinct file. After E1
    // carries R, a partial receipt for Y reconciles: R rides claimless,
    // Y keeps its claims, and the fresh file visibly joins.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_live, 3);
    let module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let module_y = mo_reassign(providers[1].clone(), fixture.view_live);
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_y]);
    let sole = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_r)
        .expect("R's module seeded")
        .object;
    mo_carry_r(&mut fixture);
    let fresh = mo_reassign(providers[2].clone(), fixture.view_live);
    let committed = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_live)
        .expect("Y's committed module rides the receipt")
        .scanned
        .clone();
    let scanned = receipt(
        &mut fixture.engine,
        fixture.view_live,
        vec![committed, fresh],
        true,
    );
    assert!(matches!(scanned, ScanReceipt::AdditionsOnly(_)));
    let prepared = fixture
        .engine
        .prepare_inventory_reconciliation(scanned, &mut FixtureImages)
        .unwrap();
    let candidate = prepared.candidate();
    assert_eq!(
        candidate.modules.len(),
        3,
        "the receipt merges its fresh file with the committed modules"
    );
    assert!(
        candidate.pinned.view_claims(fixture.view_r).is_none(),
        "the retired view owns no claims (reconciliation)"
    );
    mo_assert_owner_live(
        &candidate.pinned,
        &candidate.modules,
        &candidate.plan,
        fixture.view_live,
        "reconciliation",
    );
    assert!(
        candidate.pinned.summary(sole).is_some(),
        "the carried pin stays resolvable (reconciliation)"
    );
    assert!(
        candidate.pinned.carried_ids().contains(&sole),
        "the sole-carried pin reads as carried coverage (reconciliation)"
    );
}

/// One decoded table in the mapped-module shape (`provider_module`):
/// same normalized content at any address, so two rows at distinct
/// addresses are one remapped table.
fn mo_surgery_table(module: &ScannedModule, address: u64) -> ScannedTable {
    ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Initialize",
            object: module.key,
            object_path: module.path.clone(),
            file_offset: 0x1000,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }
}

fn mo_surgery_interface(index: usize, table: Option<usize>) -> ScannedInterface {
    ScannedInterface {
        index,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table,
    }
}

#[test]
fn merge_ownership_e9_receipt_multi_row_link_drops() {
    // E9 × addr-change: a receipt carries the owner's table at two
    // mappings with asymmetric links. The union row shows the second
    // mapping; its link survives and the first mapping's link drops.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_live, 2);
    let module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let mut module_l = mo_reassign(providers[1].clone(), fixture.view_live);
    module_l.tables = Vec::new();
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_l]);
    mo_carry_r(&mut fixture);
    let committed = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_live)
        .expect("L's committed module rides the receipt")
        .scanned
        .clone();
    assert!(
        committed.tables.is_empty(),
        "the union target starts without rows"
    );
    let mut rescan = committed.clone();
    rescan.tables = vec![
        mo_surgery_table(&committed, 0x1000),
        mo_surgery_table(&committed, 0x2000),
    ];
    rescan.interfaces = vec![
        mo_surgery_interface(0, Some(0)),
        mo_surgery_interface(1, Some(1)),
    ];
    let scanned = receipt(&mut fixture.engine, fixture.view_live, vec![rescan], true);
    assert!(matches!(scanned, ScanReceipt::AdditionsOnly(_)));
    let prepared = fixture
        .engine
        .prepare_inventory_reconciliation(scanned, &mut FixtureImages)
        .unwrap();
    let candidate = prepared.candidate();
    let merged = candidate
        .modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_live)
        .expect("the receipt module binds through the union");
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
    assert!(
        candidate.pinned.view_claims(fixture.view_r).is_none(),
        "the retired view owns no claims (reconciliation)"
    );
}

#[test]
fn merge_ownership_e9_repeated_receipt_coalesces_history() {
    // E9 × repeat-remap: three alternating receipts of one linked table
    // keep one history row, not one per remap.
    let mut fixture = mo_owners();
    let providers = mo_providers(&fixture, fixture.view_live, 2);
    let module_r = mo_reassign(providers[0].clone(), fixture.view_r);
    let mut module_l = mo_reassign(providers[1].clone(), fixture.view_live);
    module_l.tables = vec![mo_surgery_table(&module_l, 0x1000)];
    module_l.interfaces = vec![mo_surgery_interface(0, Some(0))];
    seed_claims(&mut fixture.engine, fixture.view_r, &[module_r]);
    seed_claims(&mut fixture.engine, fixture.view_live, &[module_l]);
    mo_carry_r(&mut fixture);
    for round in 1..4u64 {
        let address = if round % 2 == 1 { 0x2000 } else { 0x1000 };
        let committed = fixture
            .engine
            .publish.modules
            .iter()
            .find(|module| module.scanned.view == fixture.view_live)
            .expect("L's committed module rides the receipt")
            .scanned
            .clone();
        let mut rescan = committed.clone();
        rescan.tables = vec![mo_surgery_table(&committed, address)];
        rescan.interfaces = vec![mo_surgery_interface(0, Some(0))];
        let scanned = receipt_at(
            &mut fixture.engine,
            fixture.view_live,
            vec![rescan],
            true,
            round,
        );
        assert!(matches!(scanned, ScanReceipt::AdditionsOnly(_)));
        let prepared = fixture
            .engine
            .prepare_inventory_reconciliation(scanned, &mut FixtureImages)
            .unwrap();
        let candidate = prepared.candidate();
        fixture.engine.publish.plan.clone_from(&candidate.plan);
        fixture.engine.publish.pinned.clone_from(&candidate.pinned);
        fixture.engine.publish.modules.clone_from(&candidate.modules);
    }
    let merged = fixture
        .engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == fixture.view_live)
        .expect("the receipt module binds through the unions");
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
    assert_eq!(linked, 1, "one current link survives the receipts");
    assert_eq!(
        unlinked, 1,
        "repeated receipts keep one history row, not one per remap"
    );
}
