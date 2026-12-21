
/// Same-file pin migration above a retired same-key sibling: the
/// active unknown generation migrates to the new pin while its
/// retired unknown generation keeps rendering under the old pin,
/// so the old pin's entry is copied to the new key, not moved —
/// both generations keep the carried and fresh reasons.
#[test]
fn pin_migration_with_retired_sibling_keeps_reasons_on_both_keys() {
    let identity = test_identity(110, "sha-migrate-sibling-reasons");
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        count_only_copy(&module, true)
    };
    let mut plan = scoped_plan(std::slice::from_ref(&worker(110)), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "pin 110 attaches unknown"
    );
    let natural: Vec<&str> = plan.unnamed_reasons_of(&plan.slots[0]);
    assert!(
        !natural.is_empty(),
        "precondition: the unknown row carries a reason"
    );
    plan.object_identities
        .insert(PinnedObjectId(110), identity.clone());
    // Pin 110 exits, then returns before any revival clearance:
    // the unticketed return takes fresh cells and drops the
    // revival memory, so the active generation sits above its
    // retired same-key generation.
    let retired = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(retired)
        .unwrap_or_else(|error| panic!("pin 110 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 68, "pin 110 retires");
    let returned = plan.rebuild_from_sources(
        std::slice::from_ref(&worker(110)),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        returned.reclaimed.is_empty(),
        "no clearance, no reclaim tickets"
    );
    plan.extend_exact(returned)
        .unwrap_or_else(|error| panic!("pin 110 return must not refuse: {error}"));
    assert_eq!(
        plan.slots.len(),
        136,
        "the unticketed return takes fresh cells"
    );
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the first generation stays retired"
    );
    assert!(
        plan.retired_keys.is_empty(),
        "the unticketed return drops the revival memory"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "both generations stay unknown"
    );
    // A second witness proved the same targets unproven another
    // way (extend surgery legitimately unions both tokens onto
    // one key; see mixed_unproven_sources_union_their_reasons).
    let extra = if natural.contains(&UnprovenNames::HeuristicTable.token()) {
        UnprovenNames::SelectionWithoutStandardProof
    } else {
        UnprovenNames::HeuristicTable
    };
    let old_keys: BTreeSet<AttachKey> = plan.slots.iter().map(AttachKey::of).collect();
    assert_eq!(old_keys.len(), 68, "both generations share the old keys");
    for key in &old_keys {
        plan.slot_unnamed_reasons
            .get_mut(key)
            .expect("the unknown row keeps its reason entry")
            .insert(extra);
    }
    // The same file reappears on a new pin with the same offsets:
    // the still-active cells migrate in place, with no retire/new
    // delta, while the retired generation keeps rendering under
    // the old pin.
    let mut rebuilt = scoped_plan(std::slice::from_ref(&worker(111)), AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), 68);
    rebuilt
        .object_identities
        .insert(PinnedObjectId(111), identity.clone());
    let retired_positions: BTreeSet<usize> = plan.retired_slots.iter().copied().collect();
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the same-file migration must not refuse: {error}"));
    assert!(delta.retire.is_empty(), "migration retires nothing");
    assert!(delta.new.is_empty(), "migration allocates nothing");
    assert_eq!(plan.slots.len(), 136);
    assert_eq!(
        plan.retired_slots, retired_positions,
        "the retired generation stays retired"
    );
    for slot in &plan.slots {
        let expected_pin = if retired_positions.contains(&(slot.index as usize)) {
            110
        } else {
            111
        };
        assert_eq!(
            slot.object,
            PinnedObjectId(expected_pin),
            "cell {} stays on its pin",
            slot.index
        );
        assert_eq!(
            slot.names,
            [UNKNOWN_FUNCTION_NAME],
            "cell {} stays unknown",
            slot.index
        );
        let reasons = plan.unnamed_reasons_of(slot);
        assert!(
            reasons.contains(&extra.token()),
            "cell {} keeps the carried reason: {reasons:?}",
            slot.index
        );
        for token in &natural {
            assert!(
                reasons.contains(token),
                "cell {} keeps the proven reason: {reasons:?}",
                slot.index
            );
        }
    }
    assert!(
        plan.slot_unnamed_reasons
            .keys()
            .any(|key| key.object == PinnedObjectId(111)),
        "the returning key carries reasons"
    );
    assert!(
        plan.slot_unnamed_reasons
            .keys()
            .any(|key| key.object == PinnedObjectId(110)),
        "the retired generation keeps its old-pin entries"
    );
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Cross-pin reclaim above a staying retired generation: both
/// generations retire, the same file returns on a new pin, merge
/// tickets the cleared generation, and the reclaim reoccupies it
/// while the forgotten unknown generation keeps rendering under
/// the old pin — so the old pin's entry is copied to the
/// returning key, not moved.
#[test]
fn slot_reclaim_with_staying_retired_generation_keeps_reasons_on_both_keys() {
    let identity = test_identity(120, "sha-reclaim-sibling-reasons");
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        count_only_copy(&module, true)
    };
    let mut plan = scoped_plan(std::slice::from_ref(&worker(120)), AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "pin 120 attaches unknown"
    );
    let natural: Vec<&str> = plan.unnamed_reasons_of(&plan.slots[0]);
    assert!(
        !natural.is_empty(),
        "precondition: the unknown row carries a reason"
    );
    plan.object_identities
        .insert(PinnedObjectId(120), identity.clone());
    // Pin 120 exits, returns unticketed (fresh cells, memory
    // dropped), then exits again: both generations retire with
    // only the second remembered.
    let retired = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(retired)
        .unwrap_or_else(|error| panic!("pin 120 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 68, "pin 120 retires");
    let returned = plan.rebuild_from_sources(
        std::slice::from_ref(&worker(120)),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        returned.reclaimed.is_empty(),
        "no clearance, no reclaim tickets"
    );
    plan.extend_exact(returned)
        .unwrap_or_else(|error| panic!("pin 120 return must not refuse: {error}"));
    assert_eq!(
        plan.slots.len(),
        136,
        "the unticketed return takes fresh cells"
    );
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the first generation stays retired"
    );
    assert!(
        plan.retired_keys.is_empty(),
        "the unticketed return drops the revival memory"
    );
    let retired_again = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(retired_again)
        .unwrap_or_else(|error| panic!("pin 120 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 136, "both generations retire");
    assert_eq!(
        plan.retired_keys.len(),
        68,
        "only the second generation is remembered"
    );
    plan.revivable.clone_from(&plan.retired_keys);
    let staying: BTreeSet<usize> = (0..68usize).collect();
    assert!(
        staying
            .iter()
            .all(|position| plan.retired_slots.contains(position)),
        "the forgotten generation stays retired"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "both generations stay unknown"
    );
    // A second witness proved the same targets unproven another
    // way (extend surgery legitimately unions both tokens onto
    // one key; see mixed_unproven_sources_union_their_reasons).
    let extra = if natural.contains(&UnprovenNames::HeuristicTable.token()) {
        UnprovenNames::SelectionWithoutStandardProof
    } else {
        UnprovenNames::HeuristicTable
    };
    let old_keys: BTreeSet<AttachKey> = plan.slots.iter().map(AttachKey::of).collect();
    assert_eq!(old_keys.len(), 68, "both generations share the old keys");
    for key in &old_keys {
        plan.slot_unnamed_reasons
            .get_mut(key)
            .expect("the unknown row keeps its reason entry")
            .insert(extra);
    }
    // The same file returns on a new pin: merge tickets the
    // cleared generation and the return reoccupies it in place,
    // while the forgotten generation stays retired underneath.
    let returning = worker(121);
    let identities = BTreeMap::from([(PinnedObjectId(121), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the cleared generation"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the unknown return must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta
            .new
            .iter()
            .all(|slot| (68..136usize).contains(&(slot.index as usize))),
        "the return reoccupies the cleared cells, never fresh"
    );
    assert_eq!(plan.slots.len(), 136, "no fresh cell burns");
    assert_eq!(
        plan.retired_slots, staying,
        "exactly the forgotten generation stays retired"
    );
    for slot in &plan.slots {
        let expected_pin = if staying.contains(&(slot.index as usize)) {
            120
        } else {
            121
        };
        assert_eq!(
            slot.object,
            PinnedObjectId(expected_pin),
            "cell {} stays on its pin",
            slot.index
        );
        assert_eq!(
            slot.names,
            [UNKNOWN_FUNCTION_NAME],
            "cell {} stays unknown",
            slot.index
        );
        let reasons = plan.unnamed_reasons_of(slot);
        assert!(
            reasons.contains(&extra.token()),
            "cell {} keeps the carried reason: {reasons:?}",
            slot.index
        );
        for token in &natural {
            assert!(
                reasons.contains(token),
                "cell {} keeps the proven reason: {reasons:?}",
                slot.index
            );
        }
    }
    assert!(
        plan.slot_unnamed_reasons
            .keys()
            .any(|key| key.object == PinnedObjectId(121)),
        "the returning key carries reasons"
    );
    assert!(
        plan.slot_unnamed_reasons
            .keys()
            .any(|key| key.object == PinnedObjectId(120)),
        "the staying generation keeps its old-pin entries"
    );
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// B1: an ambiguous ticketed reclaim must reserve the room later
/// mandatory fresh additions need. The plan holds 2,044 of the 2,112
/// slots with 68 retired semantic cells; the same file returns with a
/// positive identity match under a rival stable module id (so every
/// reclaim would newly merge its cell to ambiguous), and a corroborated
/// 68-endpoint provider is admitted in the same discovery. The 68 fresh
/// indices those reclaims used to take are exactly the room the
/// mandatory provider needs, so the old seen-so-far preference aborts
/// the capture at 2,180 of 2,112. The reclaims reoccupy their retired
/// indices as counted count-only ambiguity instead.
#[test]
fn slot_reclaim_fresh_preference_reserves_mandatory_additions() {
    for (scope, label) in [
        (AdmissionScope::Shared, "shared"),
        (AdmissionScope::Named, "named"),
    ] {
        let filler =
            provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68 - 68, true);
        let mut plan = scoped_plan(&[filler.clone(), sole_complete_module()], scope);
        assert_eq!(
            plan.slots.len(),
            MAX_SLOTS as usize - 68,
            "{label}: 1,976 live + 68 retired"
        );
        plan.object_identities
            .insert(PinnedObjectId(42), test_identity(42, "sha-b1-order"));
        let rebuilt =
            plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        assert_eq!(
            plan.retired_slots.len(),
            68,
            "{label}: the generation retires"
        );
        plan.revivable.clone_from(&plan.retired_keys);

        let mut returning = sole_complete_module();
        returning.object = PinnedObjectId(90);
        returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
        let corroborated = provider_with_tables(91, "/opt/corroborated.so", 1, 68, true);
        let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-b1-order"))]);
        let mut rebuilt = plan.rebuild_from_sources_with_identities(
            &[filler, returning, corroborated],
            &[],
            &identities,
        );
        assert_eq!(
            rebuilt.reclaimed.len(),
            68,
            "{label}: merge tickets the semantic cells"
        );
        // The returning pin resolves to a different stable module id, so
        // every reclaim would newly merge its retired cell to ambiguous.
        let returning_id = ModuleId(
            rebuilt
                .modules
                .iter()
                .chain(plan.modules.iter())
                .map(|module| module.id.0)
                .max()
                .unwrap_or(0)
                + 1,
        );
        for module in &mut rebuilt.modules {
            if module.object == PinnedObjectId(90) {
                module.id = returning_id;
            }
        }
        for slot in &mut rebuilt.slots {
            if slot.object == PinnedObjectId(90) {
                slot.module_ids = vec![returning_id];
            }
        }
        let retired: Vec<usize> = plan.retired_slots.iter().copied().collect();
        let delta = plan
            .extend_exact_with_stable_module_ids(rebuilt)
            .unwrap_or_else(|error| {
                panic!("{label}: a counted ambiguity must not abort the capture: {error}")
            });
        assert_eq!(delta.retire.len(), 0, "{label}: nothing retires");
        assert_eq!(
            delta.new.len(),
            136,
            "{label}: 68 reclaimed + 68 mandatory fresh"
        );
        assert_eq!(
            plan.slots.len(),
            MAX_SLOTS as usize,
            "{label}: the full budget, never more"
        );
        assert_eq!(
            plan.active_slot_count(),
            MAX_SLOTS as usize,
            "{label}: every cell is active"
        );
        assert!(
            plan.retired_slots.is_empty(),
            "{label}: no cell stays retired"
        );
        assert_eq!(
            plan.module_ambiguous, 68,
            "{label}: the rival ownership is counted"
        );
        for position in &retired {
            assert_eq!(
                plan.slots[*position].descriptor_index, 0,
                "{label}: the reclaimed cell is count-only"
            );
            assert!(
                plan.slots[*position].semantic_ambiguous,
                "{label}: the reclaimed cell reports its ambiguity"
            );
            assert_eq!(
                plan.effective_semantics(&plan.slots[*position]),
                SlotSemantics::COUNT_ONLY,
                "{label}: the reclaimed cell is never probed semantically"
            );
        }
        assert_eq!(
            plan.slots
                .iter()
                .filter(|slot| slot.object == PinnedObjectId(91))
                .count(),
            68,
            "{label}: the mandatory provider keeps its 68 fresh cells"
        );
    }
}

/// B1 selection-table variant: a fresh key appended after rival ticketed
/// reclaim keys must keep the only free index. The plan holds 2,111 of
/// 2,112 slots with 68 retired semantic cells, so the selection table's
/// new key is the single mandatory addition and every ambiguous reclaim
/// falls back to its retired index instead of taking that index first.
#[test]
fn selection_table_fresh_key_keeps_room_for_mandatory_addition() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68 - 1, true);
    let mut plan = scoped_plan(
        &[filler.clone(), sole_complete_module()],
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize - 1);
    plan.object_identities.insert(
        PinnedObjectId(42),
        test_identity(42, "sha-b1-selection-order"),
    );
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68, "the generation retires");
    plan.revivable.clone_from(&plan.retired_keys);

    let mut returning = sole_complete_module();
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(
        PinnedObjectId(90),
        test_identity(42, "sha-b1-selection-order"),
    )]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(&[filler, returning], &[], &identities);
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the semantic cells"
    );
    let returning_id = ModuleId(
        rebuilt
            .modules
            .iter()
            .chain(plan.modules.iter())
            .map(|module| module.id.0)
            .max()
            .unwrap_or(0)
            + 1,
    );
    for module in &mut rebuilt.modules {
        if module.object == PinnedObjectId(90) {
            module.id = returning_id;
        }
    }
    for slot in &mut rebuilt.slots {
        if slot.object == PinnedObjectId(90) {
            slot.module_ids = vec![returning_id];
        }
    }
    rebuilt
        .add_selection_table(
            &plan,
            returning_id,
            [selection_target(PinnedObjectId(90), 0x8000, "C_Digest")],
        )
        .expect("the fresh selection key fits the last free index");
    let retired: Vec<usize> = plan.retired_slots.iter().copied().collect();
    let delta = plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap_or_else(|error| panic!("a counted ambiguity must not abort the capture: {error}"));
    assert_eq!(delta.retire.len(), 0, "nothing retires");
    assert_eq!(delta.new.len(), 69, "68 reclaimed + 1 fresh selection key");
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "the full budget");
    assert_eq!(
        plan.active_slot_count(),
        MAX_SLOTS as usize,
        "every cell is active"
    );
    assert!(plan.retired_slots.is_empty(), "no cell stays retired");
    assert_eq!(plan.module_ambiguous, 68, "the rival ownership is counted");
    for position in &retired {
        assert_eq!(
            plan.slots[*position].descriptor_index, 0,
            "the reclaimed cell is count-only"
        );
        assert!(
            plan.slots[*position].semantic_ambiguous,
            "the reclaimed cell reports its ambiguity"
        );
    }
    assert_eq!(
        plan.slot_by_key.get(&AttachKey {
            object: PinnedObjectId(90),
            file_offset: 0x8000,
        }),
        Some(&(MAX_SLOTS as usize - 1)),
        "the mandatory selection key keeps the only free index"
    );
    let fresh: Vec<&Slot> = plan
        .slots
        .iter()
        .filter(|slot| slot.file_offset == 0x8000)
        .collect();
    assert_eq!(fresh.len(), 1, "one fresh selection cell");
    assert_eq!(
        fresh[0].names,
        vec!["C_Digest".to_string()],
        "the selection table's own name"
    );
}

/// Two active pins of one file and a third arrival: only one old index
/// may migrate onto the returning key; the other retires honestly.
/// The old search could point two source keys at the same returning
/// slot, leaving one live slot unreachable from the attach index.
#[test]
fn slot_migration_never_reuses_one_active_index_twice() {
    let first = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut second = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    second.object = PinnedObjectId(83);
    second.entry_objects = vec![vec![PinnedObjectId(83); 68]];
    let mut plan = scoped_plan(&[first, second], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 136, "both pins admit");
    for object in [82, 83] {
        plan.object_identities
            .insert(PinnedObjectId(object), test_identity(82, "sha-active-twin"));
    }
    let mut returning = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(82, "sha-active-twin"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        plan.slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(90))
            .count(),
        68,
        "the returning pin occupies exactly one set of cells"
    );
    assert_eq!(delta.new.len(), 0, "migration allocates no new cell");
    assert_eq!(
        plan.slots.len(),
        136,
        "one generation migrated, one retired"
    );
    assert_eq!(plan.active_slot_count(), 68, "only the migrated generation");
    plan.validate_slot_index()
        .expect("every active cell stays reachable exactly once");
}

/// Extension fallback, reused cells: a same-file new pin that migrates
/// 68 active cells but also lists 40 fresh ones past the lifetime
/// budget keeps its module on the 68 migrated cells and omits only
/// the 40 fresh cells as a counted growth gap. The migrated cells
/// stay owned — no ownerless active cell — and no attribution is lost.
#[test]
fn fallback_keeps_reused_cells_owned_and_omits_only_fresh_growth() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(&[filler, gen1], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-reused-kept"));
    let mut gen2 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 108, true);
    gen2.object = PinnedObjectId(83);
    gen2.entry_objects = vec![vec![PinnedObjectId(83); 108]];
    // Fresh snapshot: 108 slots fit on their own; only the lifetime
    // prior makes the extension overflow by the fresh 40.
    let mut rebuilt = scoped_plan(std::slice::from_ref(&gen2), AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), 108);
    rebuilt
        .object_identities
        .insert(PinnedObjectId(83), test_identity(82, "sha-reused-kept"));
    plan.extend_exact(rebuilt).unwrap_or_else(|error| {
        panic!("a reused-cell module must omit its fresh growth, not abort: {error}")
    });
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "no capacity growth");
    let omission = refusal_of(&plan, "/opt/libsofthsm2.so").expect("a counted gap");
    assert!(
        is_growth_omission(&omission.reason),
        "continuing growth omits, never refuses whole: {}",
        omission.reason
    );
    assert_eq!(
        growth_omitted_count(&omission.reason),
        Some(40),
        "the gap counts the fresh cells only: {}",
        omission.reason
    );
    assert!(
        omission.reason.contains("kept its 68 attached"),
        "the gap names the kept cells: {}",
        omission.reason
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    let module = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(83))
        .expect("the returning module stays admitted")
        .id;
    let migrated: Vec<u32> = plan
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(83))
        .map(|slot| slot.index)
        .collect();
    assert_eq!(migrated.len(), 68, "the 68 cells migrate");
    for index in migrated {
        assert!(plan.is_active(index), "cell {index} stays active");
        assert_eq!(
            plan.slots[index as usize].module_ids,
            [module],
            "no ownerless active cell: {index}"
        );
        assert_eq!(
            plan.module_of_slot(index),
            Some(module),
            "the migrated cell keeps its attribution: {index}"
        );
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Extension fallback, minimal drop: with 100 lifetime slots free and
/// two new 60-endpoint providers past them, the fallback refuses only
/// the last-admitted one and admits the other. Refusing both would
/// drop a provider that fits.
#[test]
fn fallback_refuses_only_the_last_admitted_new_module_when_it_fits() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler.clone(), old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 2012);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 60);
    let a = provider_with_tables(60, "/opt/a.so", 1, 60, true);
    let b = provider_with_tables(61, "/opt/b.so", 1, 60, true);
    // Fresh snapshot: 2,072 slots fit on their own; only the lifetime
    // prior makes the extension overflow by the second provider.
    let rebuilt = scoped_plan(&[filler, a, b], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 2072);
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("one fitting provider must admit, not abort: {error}"));
    assert_eq!(plan.slots.len(), 2072);
    assert_eq!(plan.active_slot_count(), 2012);
    assert_eq!(
        slots_of(&plan, 60),
        60,
        "the first-admitted provider fits and stays"
    );
    assert_eq!(
        slots_of(&plan, 61),
        0,
        "the last-admitted provider is refused"
    );
    assert!(refusal_of(&plan, "/opt/a.so").is_none());
    let refused = refusal_of(&plan, "/opt/b.so").expect("B is a counted refusal");
    let kinds: Vec<RefusalKind> = plan
        .refused_modules_typed()
        .filter(|(object, _, _)| *object == PinnedObjectId(61))
        .map(|(_, _, kind)| kind)
        .collect();
    assert_eq!(kinds, [RefusalKind::CapacityWhole]);
    assert_eq!(
        whole_refusal_needed_count(&refused.reason),
        Some(60),
        "the refusal counts its demand: {}",
        refused.reason
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Extension fallback, existing growth: a provider already admitted
/// on 1,000 endpoints that grows to 1,101 past the lifetime budget
/// keeps its 1,000 attached cells and omits the 101 fresh ones as a
/// counted growth gap. The extension never aborts for a capacity
/// shortfall.
#[test]
fn extension_omits_an_existing_module_s_growth_instead_of_aborting() {
    use crate::discovery::scan::ScannedEntry;

    let others = provider_with_tables(50, "/opt/others.so", 1, 944, true);
    let grown = provider_with_tables(52, "/opt/grown.so", 1, 1000, true);
    let retired = provider_with_tables(53, "/opt/retired.so", 1, 68, true);
    let mut plan = scoped_plan(
        &[others.clone(), grown.clone(), retired],
        AdmissionScope::Named,
    );
    assert_eq!(plan.slots.len(), 2012);
    let rebuilt = plan.rebuild_from_sources(
        &[others.clone(), grown.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68);
    let mut grown_plus = grown;
    let fresh: Vec<ScannedEntry> = (0..101u64)
        .map(|entry| ScannedEntry {
            name: "C_Sign",
            object: grown_plus.scanned.key,
            object_path: grown_plus.scanned.path.clone(),
            file_offset: 1000 * 8 + entry * 8,
        })
        .collect();
    grown_plus.scanned.tables[0].entries.extend(fresh);
    grown_plus.entry_objects = vec![vec![grown_plus.object; 1101]];
    grown_plus.forward_verified = vec![vec![false; 1101]];
    // Fresh snapshot: 2,045 slots fit on their own; only the lifetime
    // prior makes the extension overflow by the fresh growth.
    let rebuilt = scoped_plan(&[others, grown_plus], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 2045);
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("existing growth must omit, never abort: {error}"));
    assert!(delta.new.is_empty(), "no fresh cell attaches: {delta:?}");
    assert_eq!(plan.slots.len(), 2012, "no capacity growth");
    assert_eq!(
        slots_of(&plan, 52),
        1000,
        "the grown module keeps its cells"
    );
    let omission = refusal_of(&plan, "/opt/grown.so").expect("the growth is a counted gap");
    assert!(
        is_growth_omission(&omission.reason),
        "existing growth omits, never refuses whole: {}",
        omission.reason
    );
    assert_eq!(
        growth_omitted_count(&omission.reason),
        Some(101),
        "the gap counts the fresh cells: {}",
        omission.reason
    );
    assert!(
        omission.reason.contains("kept its 1000 attached"),
        "the gap names the kept cells: {}",
        omission.reason
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}
