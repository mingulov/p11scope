
/// Scan authority for argument reads needs interface linkage, a live
/// function-list return or manifest corroboration. Export-name
/// agreement alone (every table entry matches the object's own
/// `.dynsym`) proves names, not the table a caller actually uses: the
/// scan subset must not mint from it, and the provider counts as a
/// refusal. The same table with a live return mints.
#[test]
fn native_semantic_scan_subset_refuses_exports_only_tables() {
    let fixture = ProviderFixture::new();
    let mut exports_only = fixture.source(["C_SignInit", "C_Sign"]);
    exports_only.scanned.tables[0].live_return = false;
    let symbols: Vec<(String, u64)> = exports_only.scanned.tables[0]
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    exports_only.exports = std::sync::Arc::from(symbols);
    let plan = crate::plan::build_from_sources_scan_authorized(
        std::slice::from_ref(&exports_only),
        &[],
        &fixture.pins,
    );
    assert!(
        !plan.slots.is_empty(),
        "the exports-only table is still planned (counts)"
    );
    assert!(
        plan.slots.iter().all(|slot| !slot.semantic_authorized),
        "an exports-only table never carries semantic authority"
    );

    let live = fixture.source(["C_SignInit", "C_Sign"]);
    let plan = crate::plan::build_from_sources_scan_authorized(
        std::slice::from_ref(&live),
        &[],
        &fixture.pins,
    );
    assert!(
        !plan.slots.is_empty() && plan.slots.iter().all(|slot| slot.semantic_authorized),
        "the live-return twin carries semantic authority"
    );
}

/// A sole-complete-table module over a fixture's pins: 68-entry 2.x full
/// table, no linkage or live return, export witness agreeing, single load,
/// finished scan. Tests clear the flag for refuse twins; exports always
/// agree so unfinished-ness is the only refusal leg under test.
pub(crate) fn sole_complete_source(fixture: &ProviderFixture) -> ReconciledModule {
    let object = fixture.pins.pinned().next().unwrap().id;
    let key = fixture.pins.raw_keys_for(object)[0];
    let view =
        crate::process::ProcessView::open(crate::process::ProcessViewId::for_test(0), std::process::id())
            .unwrap();
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(names.len(), 68);
    let entries: Vec<ScannedEntry> = names
        .into_iter()
        .enumerate()
        .map(|(index, name)| ScannedEntry {
            name,
            object: key,
            object_path: fixture.manifest.module_path.clone(),
            file_offset: 0x1000 + (index as u64) * 8,
        })
        .collect();
    let exports: std::sync::Arc<[(String, u64)]> = std::sync::Arc::from(
        entries
            .iter()
            .map(|entry| (entry.name.to_string(), entry.file_offset))
            .collect::<Vec<_>>(),
    );
    ReconciledModule {
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            path: fixture.manifest.module_path.clone(),
            tables_scan_finished: true,
            tables_decode_stopped: false,
            decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries,
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
        object,
        entry_objects: vec![vec![object; 68]],
        forward_verified: vec![vec![false; 68]],
        exports,
        getter_present: false,
        witness_fault: false,
    }
}

/// The sole-complete grant through the real mint, not just the plan seam:
/// a finished single table mints 68 semantic slots without linkage or live
/// return.
#[test]
fn native_semantic_scan_subset_sole_complete_mints_via_real_seam() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let sole = sole_complete_source(&fixture);
    let mut engine = engine_for_test(Vec::new(), vec![sole], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    let subset = prepared
        .subset
        .expect("a finished sole complete table mints through the real seam");
    assert_eq!(subset.plan().slots.len(), 68);
    assert!(
        subset
            .plan()
            .slots
            .iter()
            .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
        "sole-complete slots carry semantics"
    );
}

/// Controller ruling 2026-12-05 (bounded interim): the scan mint
/// admitting one provider plans and pins only that provider. The other
/// complete provider in the same scan (a short-lived copy) is neither
/// required nor pinned, so deleting its file cannot fail the start's
/// pinned-object check. Twins: the unrestricted mint takes both and its
/// pins see the deletion; an admission matching nothing mints nothing.
#[test]
fn native_semantic_scan_subset_admitting_pins_only_admitted_providers() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    use std::collections::BTreeSet;
    let stayed = ProviderFixture::new();
    let churn = ProviderFixture::new();
    let mut pins = stayed.pins.clone();
    assert!(pins.absorb(churn.pins.clone()).is_empty());
    let module_for = |fixture: &ProviderFixture| {
        let mut module = sole_complete_source(fixture);
        let object = pins
            .id_for_path(&fixture.manifest.module_path)
            .expect("pinned in the union");
        module.object = object;
        module.entry_objects = vec![vec![object; module.scanned.tables[0].entries.len()]];
        module
    };
    let modules = vec![module_for(&stayed), module_for(&churn)];
    let (stayed_id, churn_id) = (modules[0].object, modules[1].object);
    assert_ne!(stayed_id, churn_id);
    let stayed_key = pins.content_key(stayed_id).expect("a digest");
    assert_ne!(Some(stayed_key.clone()), pins.content_key(churn_id));
    let mut engine = engine_for_test(Vec::new(), Vec::new(), pins.clone());
    let full = SemanticInputs::new(Vec::new())
        .prepare_scan(&mut engine, Some((modules.clone(), pins.clone())))
        .subset
        .expect("both providers mint unrestricted");
    assert_eq!(
        full.required().keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([stayed_id, churn_id])
    );
    let (admitted, displaced) = SemanticInputs::new(Vec::new()).prepare_scan_admitting(
        &mut engine,
        Some((modules.clone(), pins.clone())),
        &BTreeSet::from([stayed_key]),
    );
    let admitted = admitted.subset.expect("the admitted provider mints");
    let churn_path = pins.summary(churn_id).expect("pinned").path.to_string();
    assert_eq!(
        displaced
            .expect("a minted subset splits its pins")
            .paths_for_test(),
        vec![churn_path],
        "the copy's pin is handed back for the reclaim, not dropped in the mint"
    );
    assert_eq!(
        admitted.required().keys().copied().collect::<Vec<_>>(),
        vec![stayed_id]
    );
    assert_eq!(
        admitted
            .pins()
            .pinned()
            .map(|summary| summary.id)
            .collect::<Vec<_>>(),
        vec![stayed_id],
        "the copy is never pinned"
    );
    assert!(
        admitted
            .plan()
            .slots
            .iter()
            .all(|slot| slot.object == stayed_id),
        "the copy is never planned"
    );
    let (nothing, none_displaced) = SemanticInputs::new(Vec::new()).prepare_scan_admitting(
        &mut engine,
        Some((modules, pins.clone())),
        &BTreeSet::new(),
    );
    assert!(nothing.subset.is_none(), "an empty admission mints nothing");
    assert!(none_displaced.is_none(), "nothing minted, nothing split");
    // The copy goes away: the admitted subset never notices; the
    // unrestricted one would refuse the start.
    std::fs::remove_file(&churn.manifest.module_path).unwrap();
    assert_eq!(admitted.pins().check_unchanged(), Ok(true));
    assert_eq!(full.pins().check_unchanged(), Ok(false));
}

/// A stashed scan that found no provider mints nothing, even when the
/// engine's creation-time modules could seed one; only a missing stash
/// falls back to them.
#[test]
fn empty_stashed_scan_mints_no_provider() {
    let provider = ProviderFixture::new();
    let mut module = sole_complete_source(&provider);
    let pins = provider.pins.clone();
    let object = pins
        .id_for_path(&provider.manifest.module_path)
        .expect("pinned");
    module.object = object;
    module.entry_objects = vec![vec![object; module.scanned.tables[0].entries.len()]];
    let mut engine = engine_for_test(Vec::new(), vec![module], pins.clone());
    let fallback = SemanticInputs::new(Vec::new()).prepare_scan(&mut engine, None);
    assert!(
        fallback.subset.is_some(),
        "no stash: the engine's modules seed the mint"
    );
    let empty = SemanticInputs::new(Vec::new()).prepare_scan(
        &mut engine,
        Some((
            Vec::new(),
            crate::discovery::identity::PinnedObjects::empty(),
        )),
    );
    assert!(
        empty.subset.is_none(),
        "an empty current scan mints nothing"
    );
}

/// The coordinator's start mint follows the seal's admission: with the
/// stayed provider's key it mints, plans and pins only that provider
/// (never the whole scanned set, so deleting the churn copy leaves its
/// pins unchanged); with the admission lifted it mints every complete
/// provider but pins only planned ones (a stray scan pin outside every
/// module is dropped), unlike the settle peek, which keeps every pin.
#[test]
fn coordinator_scan_start_mint_follows_the_seal_admission() {
    use std::collections::BTreeSet;
    let stayed = ProviderFixture::new();
    let churn = ProviderFixture::new();
    let stray = ProviderFixture::new();
    let mut pins = stayed.pins.clone();
    assert!(pins.absorb(churn.pins.clone()).is_empty());
    assert!(pins.absorb(stray.pins.clone()).is_empty());
    let module_for = |fixture: &ProviderFixture| {
        let mut module = sole_complete_source(fixture);
        let object = pins
            .id_for_path(&fixture.manifest.module_path)
            .expect("pinned in the union");
        module.object = object;
        module.entry_objects = vec![vec![object; module.scanned.tables[0].entries.len()]];
        module
    };
    let modules = vec![module_for(&stayed), module_for(&churn)];
    let (stayed_id, churn_id) = (modules[0].object, modules[1].object);
    let stray_id = pins
        .id_for_path(&stray.manifest.module_path)
        .expect("the stray copy is pinned by the scan");
    let stayed_key = pins.content_key(stayed_id).expect("a digest");
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator.set_scan_mint_sources_for_test((modules, pins));
    let pinned =
        |subset: &crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset| {
            subset
                .pins()
                .pinned()
                .map(|summary| summary.id)
                .collect::<BTreeSet<_>>()
        };
    let peek = coordinator
        .peek_scan_semantic_subset()
        .subset
        .expect("the peek mints");
    assert_eq!(
        pinned(&peek),
        BTreeSet::from([stayed_id, churn_id, stray_id])
    );
    let stayed_path = stayed.manifest.module_path.clone();
    coordinator.set_scan_mint_admission(Some(BTreeMap::from([(stayed_key, stayed_path)])));
    let admitted = coordinator
        .prepare_scan_semantic_subset()
        .subset
        .expect("the admitted provider mints");
    assert_eq!(
        admitted.required().keys().copied().collect::<Vec<_>>(),
        vec![stayed_id],
        "the start mints only the admitted provider"
    );
    assert_eq!(pinned(&admitted), BTreeSet::from([stayed_id]));
    coordinator.set_scan_mint_admission(None);
    let unrestricted = coordinator
        .prepare_scan_semantic_subset()
        .subset
        .expect("every complete provider mints");
    assert_eq!(
        unrestricted
            .required()
            .keys()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([stayed_id, churn_id])
    );
    assert_eq!(
        pinned(&unrestricted),
        BTreeSet::from([stayed_id, churn_id]),
        "the unrestricted start drops the stray scan pin"
    );
    std::fs::remove_file(&churn.manifest.module_path).unwrap();
    assert_eq!(admitted.pins().check_unchanged(), Ok(true));
    assert_eq!(unrestricted.pins().check_unchanged(), Ok(false));
}

/// The unrestricted start mint (a floor-less seat: a failed peek or the
/// horizon without a stayed provider) pins only what its plan uses: a
/// scan-pinned object outside every module (live lu26 2026-12-06: an
/// incomplete fixture provider copy) is dropped, so its deletion before
/// attach cannot refuse the start. Twin: the full mint the settle peeks
/// keeps that pin and sees the deletion.
#[test]
fn native_semantic_scan_start_mint_pins_only_planned_providers() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    use std::collections::BTreeSet;
    let provider = ProviderFixture::new();
    let stray = ProviderFixture::new();
    let mut pins = provider.pins.clone();
    assert!(pins.absorb(stray.pins.clone()).is_empty());
    let mut module = sole_complete_source(&provider);
    let object = pins
        .id_for_path(&provider.manifest.module_path)
        .expect("pinned in the union");
    let stray_id = pins
        .id_for_path(&stray.manifest.module_path)
        .expect("the stray copy is pinned by the scan");
    assert_ne!(object, stray_id);
    module.object = object;
    module.entry_objects = vec![vec![object; module.scanned.tables[0].entries.len()]];
    let mut engine = engine_for_test(Vec::new(), Vec::new(), pins.clone());
    let full = SemanticInputs::new(Vec::new())
        .prepare_scan(&mut engine, Some((vec![module.clone()], pins.clone())))
        .subset
        .expect("the provider mints");
    let (start, displaced) = SemanticInputs::new(Vec::new())
        .prepare_scan_start(&mut engine, Some((vec![module], pins.clone())));
    let start = start.subset.expect("the start mints the same provider");
    let stray_path = pins.summary(stray_id).expect("pinned").path.to_string();
    assert_eq!(
        displaced
            .expect("a minted subset splits its pins")
            .paths_for_test(),
        vec![stray_path],
        "the stray copy's pin is handed back for the reclaim"
    );
    assert_eq!(
        full.required().keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([object])
    );
    assert_eq!(
        start.required().keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([object])
    );
    assert_eq!(start.plan().slots.len(), full.plan().slots.len());
    assert_eq!(
        full.pins()
            .pinned()
            .map(|summary| summary.id)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([object, stray_id]),
        "the peek mint keeps every scan pin"
    );
    assert_eq!(
        start
            .pins()
            .pinned()
            .map(|summary| summary.id)
            .collect::<Vec<_>>(),
        vec![object],
        "the start never pins the stray copy"
    );
    std::fs::remove_file(&stray.manifest.module_path).unwrap();
    assert_eq!(start.pins().check_unchanged(), Ok(true));
    assert_eq!(full.pins().check_unchanged(), Ok(false));
}

/// The production settle identity across two real mints whose pin
/// stores number the same two providers differently (absorbed in
/// opposite orders, the live lu26 shifting-id shape): the mint-local ids
/// differ, the peek identities are equal, and each carries its path.
#[test]
fn scan_seal_peek_identities_are_stable_across_reordered_mints() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    use std::collections::BTreeSet;
    let first = ProviderFixture::new();
    let second = ProviderFixture::new();
    let mint = |order: [&ProviderFixture; 2]| {
        let mut pins = order[0].pins.clone();
        assert!(pins.absorb(order[1].pins.clone()).is_empty());
        let modules: Vec<_> = order
            .iter()
            .map(|fixture| {
                let mut module = sole_complete_source(fixture);
                let object = pins
                    .id_for_path(&fixture.manifest.module_path)
                    .expect("pinned in the union");
                module.object = object;
                module.entry_objects = vec![vec![object; module.scanned.tables[0].entries.len()]];
                module
            })
            .collect();
        let ids: Vec<PinnedObjectId> = modules.iter().map(|module| module.object).collect();
        let mut engine = engine_for_test(Vec::new(), Vec::new(), pins.clone());
        let subset = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, pins)))
            .subset
            .expect("both providers mint");
        (ids, crate::inventory::scan_seal_peek_identities(&subset))
    };
    let (ids_a, peek_a) = mint([&first, &second]);
    let (ids_b, peek_b) = mint([&second, &first]);
    assert_ne!(
        ids_a[0], ids_b[1],
        "the mints number the first provider differently"
    );
    assert_eq!(peek_a.len(), 2);
    assert_eq!(peek_a, peek_b, "one provider set across reordered mints");
    assert_eq!(
        peek_a.values().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            first.manifest.module_path.clone(),
            second.manifest.module_path.clone()
        ])
    );
}

/// Blocking twin: the same single table from an unfinished scan refuses
/// through the real mint.
#[test]
fn native_semantic_scan_subset_sole_complete_unfinished_refuses_via_real_seam() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let mut sole = sole_complete_source(&fixture);
    sole.scanned.tables_scan_finished = false;
    let mut engine = engine_for_test(Vec::new(), vec![sole], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared.subset.is_none(),
        "an unfinished sole table refuses through the real seam"
    );
}

/// A second table candidate refuses the sole grant even when it is
/// exports-only (agreeing exports, no linkage or live return): any second
/// candidate — exports-only or otherwise — fails the exactly-one gate.
#[test]
fn native_semantic_scan_subset_sole_complete_exports_only_second_table_refuses() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let mut sole = sole_complete_source(&fixture);
    let mut second = sole.scanned.tables[0].clone();
    second.address = 0x8000;
    second.file_offset = Some(0x1000);
    sole.scanned.tables.push(second);
    sole.entry_objects
        .push(vec![sole.object; sole.scanned.tables[0].entries.len()]);
    sole.forward_verified
        .push(vec![false; sole.scanned.tables[0].entries.len()]);
    let mut engine = engine_for_test(Vec::new(), vec![sole], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared.subset.is_none(),
        "an exports-only second table refuses the sole grant"
    );
}

/// Dedupe twin: two views of one object disagree on tables (one sees a
/// single table, the other sees two). Both orders refuse — the mint keeps
/// the maximum, so a truncated single-table view never grants sole.
#[test]
fn native_semantic_scan_subset_sole_complete_one_vs_two_views_refuse_both_orders() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    let fixture = ProviderFixture::new();
    let one = sole_complete_source(&fixture);
    let mut two = one.clone();
    let mut second = two.scanned.tables[0].clone();
    second.address = 0x8000;
    second.file_offset = Some(0x1000);
    two.scanned.tables.push(second);
    two.entry_objects
        .push(vec![two.object; two.scanned.tables[0].entries.len()]);
    two.forward_verified
        .push(vec![false; two.scanned.tables[0].entries.len()]);
    for (label, modules) in [
        ("one-first", vec![one.clone(), two.clone()]),
        ("two-first", vec![two.clone(), one.clone()]),
    ] {
        let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
        let prepared = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, fixture.pins.clone())));
        assert!(
            prepared.subset.is_none(),
            "{label}: 1-vs-2 views of one object refuse the sole grant"
        );
    }
}

/// A same-count different-content sole view: the same 68-entry 2.x full
/// table decoded at another file offset. Alone it mints (pinned below),
/// so multi-view refusals blame disagreement, never a defective view.
fn sole_variant_source(fixture: &ProviderFixture) -> ReconciledModule {
    let mut variant = sole_complete_source(fixture);
    variant.scanned.tables[0].address = 0x7100;
    variant.scanned.tables[0].file_offset = Some(0x1000);
    variant
}

/// An empty finished view of the same object: this vantage saw no table.
fn sole_empty_source(fixture: &ProviderFixture) -> ReconciledModule {
    let mut empty = sole_complete_source(fixture);
    empty.scanned.tables.clear();
    empty.entry_objects.clear();
    empty.forward_verified.clear();
    empty
}

/// Control: the variant table mints alone through the real mint.
#[test]
fn native_semantic_scan_subset_sole_complete_variant_mints_alone() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let variant = sole_variant_source(&fixture);
    let mut engine = engine_for_test(Vec::new(), vec![variant], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    let subset = prepared
        .subset
        .expect("a sole-valid variant table mints alone");
    assert_eq!(subset.plan().slots.len(), 68);
}

/// Same-count different-content views refuse in both orders: two
/// finished views describing the one table differently prove nothing
/// about exactly-one.
#[test]
fn native_semantic_scan_subset_sole_complete_content_disagree_refuses_both_orders() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    let fixture = ProviderFixture::new();
    let table = sole_complete_source(&fixture);
    let variant = sole_variant_source(&fixture);
    for (label, modules) in [
        ("table-first", vec![table.clone(), variant.clone()]),
        ("variant-first", vec![variant.clone(), table.clone()]),
    ] {
        let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
        let prepared = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, fixture.pins.clone())));
        assert!(
            prepared.subset.is_none(),
            "{label}: same-count different-content views refuse the sole grant"
        );
    }
}

/// Sticky disagreement: a disagreeing view refuses in every rotation, not
/// just when it arrives last — a later agreeing view must not OR the
/// finished flag back.
#[test]
fn native_semantic_scan_subset_sole_complete_disagreement_is_sticky_all_rotations() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    let fixture = ProviderFixture::new();
    let table = sole_complete_source(&fixture);
    let variant = sole_variant_source(&fixture);
    for (label, modules) in [
        (
            "variant-middle",
            vec![table.clone(), variant.clone(), table.clone()],
        ),
        (
            "variant-first",
            vec![variant.clone(), table.clone(), table.clone()],
        ),
        (
            "variant-last",
            vec![table.clone(), table.clone(), variant.clone()],
        ),
    ] {
        let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
        let prepared = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, fixture.pins.clone())));
        assert!(
            prepared.subset.is_none(),
            "{label}: a disagreeing view refuses in every rotation"
        );
    }
}

/// An empty finished view disagrees by count with a single-table view:
/// it refuses in every rotation and never corroborates one alone.
#[test]
fn native_semantic_scan_subset_sole_complete_empty_view_disagreement_is_sticky() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    let fixture = ProviderFixture::new();
    let table = sole_complete_source(&fixture);
    let empty = sole_empty_source(&fixture);
    for (label, modules) in [
        (
            "empty-first",
            vec![empty.clone(), table.clone(), table.clone()],
        ),
        (
            "empty-middle",
            vec![table.clone(), empty.clone(), table.clone()],
        ),
        (
            "empty-last",
            vec![table.clone(), table.clone(), empty.clone()],
        ),
        ("empty-then-table", vec![empty.clone(), table.clone()]),
        ("table-then-empty", vec![table.clone(), empty.clone()]),
    ] {
        let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
        let prepared = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, fixture.pins.clone())));
        assert!(
            prepared.subset.is_none(),
            "{label}: an empty view refuses beside a single-table view"
        );
    }
}

/// Healthy twin: agreeing finished/unfinished views still mint in both
/// orders — the finished view proves exactly-one and the unfinished one
/// does not refute it.
#[test]
fn native_semantic_scan_subset_sole_complete_finished_and_unfinished_views_mint() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    let fixture = ProviderFixture::new();
    let finished = sole_complete_source(&fixture);
    let mut unfinished = sole_complete_source(&fixture);
    unfinished.scanned.tables_scan_finished = false;
    for (label, modules) in [
        ("finished-first", vec![finished.clone(), unfinished.clone()]),
        (
            "unfinished-first",
            vec![unfinished.clone(), finished.clone()],
        ),
    ] {
        let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
        let prepared = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, fixture.pins.clone())));
        let subset = prepared.subset.unwrap_or_else(|| {
            panic!("{label}: agreeing finished/unfinished views mint the sole grant")
        });
        assert_eq!(subset.plan().slots.len(), 68);
    }
}

/// Real-seam twin of the exports-only plan test above: export-name
/// agreement alone (no linkage, live return or sole legs) mints nothing
/// through the mint, while the live-return twin mints.
#[test]
fn native_semantic_scan_subset_refuses_exports_only_tables_via_real_seam() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let mut exports_only = fixture.source(["C_SignInit", "C_Sign"]);
    exports_only.scanned.tables[0].live_return = false;
    let symbols: Vec<(String, u64)> = exports_only.scanned.tables[0]
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    exports_only.exports = std::sync::Arc::from(symbols);
    let mut engine = engine_for_test(Vec::new(), vec![exports_only], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared.subset.is_none(),
        "an exports-only table mints nothing through the real seam"
    );
    let live = fixture.source(["C_SignInit", "C_Sign"]);
    let mut engine = engine_for_test(Vec::new(), vec![live], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    let subset = prepared
        .subset
        .expect("the live-return twin mints through the real seam");
    assert_eq!(subset.plan().slots.len(), 2);
}

/// The cross-object twin of the huge-incomplete regression: a
/// cross-object provider can never mint, so it must not consume the
/// 512-slot subset plan either. Created (and so planned) first, its
/// 400 cross-object endpoints (into a third, host object, the
/// libp11-kit shape) left less than the complete provider's 212
/// slots and refused it whole.
#[test]
fn native_semantic_scan_subset_mints_beside_huge_cross_object_provider() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let cross = ProviderFixture::new();
    let complete = ProviderFixture::new();
    let host = ProviderFixture::new();
    let mut good = complete.source(["C_SignInit", "C_Sign"]);
    let mut bad = cross.source(["C_SignInit", "C_Sign"]);
    let host_key = host
        .pins
        .raw_keys_for(host.pins.pinned().next().unwrap().id)[0];
    fn grow(
        module: &mut ReconciledModule,
        key: scopekit_procfs::maps::ObjectKey,
        object_path: Option<String>,
        base: u64,
        tables: usize,
        per_table: u64,
    ) {
        let template = module.scanned.tables[0].clone();
        let names: Vec<&'static str> = template.entries.iter().map(|entry| entry.name).collect();
        let object_path = object_path.unwrap_or_else(|| template.entries[0].object_path.clone());
        module.scanned.tables.clear();
        for t in 0..tables {
            let mut table = template.clone();
            // Full 3.2 layouts (104 decoded slots), as above.
            table.version = (3, 2);
            table.walk = "full";
            table.entries.clear();
            for j in 0..per_table {
                table.entries.push(ScannedEntry {
                    name: names[(j % 2) as usize],
                    object: key,
                    object_path: object_path.clone(),
                    file_offset: base + (t as u64) * per_table + j,
                });
            }
            table.null_entries = pkcs11_module::FUNCTION_LIST_FIELDS
                .iter()
                .map(|field| field.name)
                .cycle()
                .take(104 - per_table as usize)
                .collect();
            module.scanned.tables.push(table);
        }
    }
    let good_key = good.scanned.tables[0].entries[0].object;
    grow(
        &mut bad,
        host_key,
        Some(host.manifest.module_path.clone()),
        host.offsets[0],
        4,
        100,
    );
    grow(&mut good, good_key, None, complete.offsets[0], 2, 80);
    let mut engine = engine_for_test(Vec::new(), Vec::new(), complete.pins.clone());
    engine.seed_scan_input_for_test_multi(vec![bad.scanned, good.scanned]);
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared
            .refusals
            .contains(&SemanticRefusal::IncompleteProvider),
        "the cross-object provider stays a counted refusal: {:?}",
        prepared.refusals
    );
    let subset = prepared
        .subset
        .expect("a complete provider mints beside a huge cross-object one");
    assert_eq!(subset.required().len(), 1, "only the complete provider");
    assert_eq!(subset.plan().slots.len(), 160);
}

/// DEMO-4 regression (fedora diag1-3, 2026-11-05): in a live
/// `--system` capture the creation-time `engine.modules` snapshot
/// stays empty; current scanned tables live in the per-view scan
/// inputs passes maintain. The scan mint must source its modules
/// from those current scan inputs, or it silently mints nothing
/// on every pass.
#[test]
fn native_semantic_scan_subset_mints_from_current_scan_inputs() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let scan = fixture.source(["C_SignInit", "C_Sign"]);
    // Real scan-style pins for the scanned module, exactly as a
    // pass's scan_and_pin retains them (manifest pins bind under a
    // different raw instance and cannot stand in here).
    let (scan_pins, skipped) = crate::discovery::identity::pin_scanned_objects(
        std::process::id(),
        std::slice::from_ref(&scan.scanned),
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
    engine.seed_scan_input_for_test(vec![scan.scanned.clone()], scan_pins);
    let prepared = prepare_scan_attested_subset(&mut engine);
    let subset = prepared
        .subset
        .expect("current scan inputs mint the subset live captures need");
    assert_eq!(subset.required().len(), 1);
    assert_eq!(subset.plan().slots.len(), 2);
}

/// DEMO-4 (fedora cr-late-2): a multi-process browser maps one
/// provider in several views; one view's partial table walk must
/// not poison the provider when another view walked the same
/// tables fully. The scan mint keeps the best entry per object.
#[test]
fn native_semantic_scan_subset_keeps_best_view_per_object() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let full = fixture.source(["C_SignInit", "C_Sign"]);
    let mut partial = full.clone();
    partial.scanned.tables[0].walk = "partial";
    let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
    engine.seed_scan_input_for_test_multi(vec![full.scanned.clone(), partial.scanned.clone()]);
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared.subset.is_some(),
        "a full view of the provider mints despite a partial sibling view: {:?}",
        prepared.refusals
    );
}

#[test]
fn native_semantic_names_never_attest() {
    let fixture = ProviderFixture::new();
    let positive = fixture.subset();
    assert_eq!(positive.required().len(), 1);
    let scan = fixture.source(["C_SignInit", "C_Sign"]);
    let mut engine = engine_for_test(Vec::new(), vec![scan], fixture.pins.clone());
    assert_eq!(engine.plan().slots.len(), 2);
    let prepared = prepare_attested_subset(&mut engine, &[]);
    assert!(
        prepared.subset.is_none(),
        "published scan names are count authority only"
    );
    assert_eq!(prepared.refusals, vec![SemanticRefusal::Unattested]);
}
