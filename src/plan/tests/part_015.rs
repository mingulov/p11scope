
/// I2 fallback: once the fresh charge would be refused, the reclaim is
/// applied as count-only and still counts. The cell is never silently
/// lowered while a fresh semantic index was affordable.
#[test]
fn slot_reclaim_new_ambiguity_lowers_to_count_only_at_capacity() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let mut plan = scoped_plan(
        &[filler.clone(), sole_complete_module()],
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    plan.object_identities.insert(
        PinnedObjectId(42),
        test_identity(42, "sha-new-ambiguous-full"),
    );
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = sole_complete_module();
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(
        PinnedObjectId(90),
        test_identity(42, "sha-new-ambiguous-full"),
    )]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(&[filler, returning], &[], &identities);
    assert_eq!(rebuilt.reclaimed.len(), 68);
    // Module 0 is the filler; the returning module gets a rival id.
    let returning_id = ModuleId(2);
    let returning_object = PinnedObjectId(90);
    for module in &mut rebuilt.modules {
        if module.object == returning_object {
            module.id = returning_id;
        }
    }
    for slot in &mut rebuilt.slots {
        if slot.object == returning_object {
            slot.module_ids = vec![returning_id];
        }
    }
    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 0);
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta.new.iter().all(|slot| slot.descriptor_index == 0),
        "the capacity fallback is count-only: {:?}",
        delta
            .new
            .iter()
            .map(|slot| slot.descriptor_index)
            .collect::<Vec<_>>()
    );
    assert_eq!(delta.new[0].index, (MAX_SLOTS as usize - 68) as u32);
    assert_eq!(
        plan.module_ambiguous, 68,
        "the counted cells report the rival owner"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "no capacity growth");
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize);
    for slot in &delta.new {
        assert!(
            !slot.semantic_authorized,
            "a lowered reclaim clears semantic authority: {slot:?}"
        );
        assert!(
            !plan.is_standard_layout_slot(slot.index),
            "a lowered reclaim keeps no standard-layout basis: {slot:?}"
        );
        assert!(
            !plan.slots[slot.index as usize].semantic_authorized,
            "the committed cell clears semantic authority: {slot:?}"
        );
    }
}

/// A count-only copy of a semantic provider: the same exact targets
/// (object, path, offsets) with no semantic authority. `unknown` clears
/// the export witness too, so every presented name is `unknown`; without
/// it the names stay authorized but the unfinished scan keeps the table
/// count-only.
fn count_only_copy(module: &ReconciledModule, unknown: bool) -> ReconciledModule {
    let mut copy = module.clone();
    copy.scanned.tables_scan_finished = false;
    for table in &mut copy.scanned.tables {
        table.live_return = false;
        table.manifest_supported = false;
    }
    if unknown {
        copy.exports = Default::default();
        copy.getter_present = false;
    }
    copy
}

#[test]
fn same_key_count_only_reclaim_requires_unknown_or_a_known_subset() {
    let mut slot = Slot {
        index: 3,
        descriptor_index: 1,
        object: PinnedObjectId(42),
        object_path: "/opt/p.so".into(),
        file_offset: 0x1000,
        names: vec!["C_Sign".into(), "C_Verify".into()],
        aliased: true,
        semantics: crate::kinds::DESCRIPTORS[1],
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(0)],
    };
    slot.semantics = crate::kinds::DESCRIPTORS[slot.descriptor_index as usize];
    let key = AttachKey::of(&slot);
    let facts = RetiredSlotFacts {
        position: 3,
        key,
        slot: &slot,
        identity: None,
    };
    let reclaim = |names: &[&str], descriptor: u32, semantic: bool, key: AttachKey| {
        let names: Vec<String> = names.iter().map(|name| (*name).to_string()).collect();
        let target = ReclaimTarget {
            key,
            path: "/opt/p.so",
            names: &names,
            descriptor_index: descriptor,
            semantic_authorized: semantic,
            identity: None,
        };
        reclaimable(&facts, &target)
    };
    assert!(
        reclaim(&[UNKNOWN_FUNCTION_NAME], 0, false, key),
        "an unlearned count-only return reoccupies its own index"
    );
    assert!(
        reclaim(&["C_Sign"], 0, false, key),
        "a known-name subset reoccupies its own index"
    );
    assert!(
        reclaim(&["C_Sign", "C_Verify"], 0, false, key),
        "the same names as a count-only return reoccupy it"
    );
    assert!(
        !reclaim(&["C_Sign", "C_Verify", "C_InitPIN"], 0, false, key),
        "a name the retired cell never carried fails closed"
    );
    assert!(
        !reclaim(&["C_Finalize"], 0, false, key),
        "a different name fails closed"
    );
    assert!(
        !reclaim(&["C_Sign"], 2, false, key),
        "only a count-only return takes the relaxed shape"
    );
    assert!(
        !reclaim(&["C_Sign"], 0, true, key),
        "an authorized return is not a count-only return"
    );
    let other_key = AttachKey {
        object: PinnedObjectId(43),
        file_offset: 0x1000,
    };
    assert!(
        !reclaim(&[UNKNOWN_FUNCTION_NAME], 0, false, other_key),
        "the relaxed shape is same-key only"
    );
}

/// O2: a same-key count-only return reoccupies its own retired index,
/// keeps the old authorized names (as the kept path does for `unknown`)
/// and attaches count-only on a new link. Before the fix, a retired
/// semantic generation whose names the kept path had restored rejected
/// the returning `unknown` shape and burned 68 fresh slots.
#[test]
fn slot_reclaim_same_key_count_only_return_reoccupies_its_retired_index() {
    for (label, unknown) in [("unknown names", true), ("authorized names", false)] {
        let semantic = sole_complete_module();
        let mut plan = scoped_plan(std::slice::from_ref(&semantic), AdmissionScope::Shared);
        assert_eq!(plan.slots.len(), 68, "{label}");
        assert_eq!(plan.active_slot_count(), 68, "{label}");
        assert!(
            plan.slots
                .iter()
                .any(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
            "{label}: the generation carries semantic authority"
        );
        assert_eq!(plan.standard_layout_slots.len(), 68, "{label}");
        let old_names: Vec<Vec<String>> =
            plan.slots.iter().map(|slot| slot.names.clone()).collect();
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        assert_eq!(plan.retired_slots.len(), 68, "{label}");
        plan.revivable.clone_from(&plan.retired_keys);

        let returning = count_only_copy(&semantic, unknown);
        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(&returning),
            &[],
            &PinnedObjects::empty(),
        );
        assert_eq!(rebuilt.slots.len(), 68, "{label}");
        assert!(
            rebuilt
                .slots
                .iter()
                .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
            "{label}: the rebuilt generation is count-only"
        );
        assert_eq!(
            rebuilt.reclaimed.len(),
            68,
            "{label}: merge tickets the same-key count-only return"
        );
        let delta = plan.extend_exact(rebuilt).unwrap_or_else(|error| {
            panic!("{label}: a same-key count-only reclaim must not refuse: {error}")
        });
        assert!(delta.retire.is_empty(), "{label}");
        assert_eq!(delta.new.len(), 68, "{label}: new links, not replacements");
        assert!(
            delta
                .new
                .iter()
                .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
            "{label}: the reoccupied cells attach count-only"
        );
        assert_eq!(plan.slots.len(), 68, "{label}: no fresh slot was burned");
        assert_eq!(plan.active_slot_count(), 68, "{label}");
        assert!(plan.retired_slots.is_empty(), "{label}");
        for (index, names) in old_names.iter().enumerate() {
            let slot = &plan.slots[index];
            assert_eq!(slot.descriptor_index, 0, "{label}: descriptor 0");
            assert!(!slot.semantic_authorized, "{label}");
            assert!(
                !plan.standard_layout_slots.contains(&(index as u32)),
                "{label}: the count-only cell keeps no standard-layout basis"
            );
            assert_eq!(slot.names, *names, "{label}: the old authorized names stay");
            assert_eq!(
                plan.effective_semantics(slot),
                SlotSemantics::COUNT_ONLY,
                "{label}"
            );
            assert!(!plan.slot_is_module_ambiguous(index as u32), "{label}");
        }
        assert_eq!(
            delta
                .new
                .iter()
                .map(|slot| slot.index)
                .collect::<BTreeSet<_>>(),
            (0..68u32).collect(),
            "{label}: every retired index is reoccupied"
        );
        plan.validate_slot_index().expect("topology stays clean");
    }
}

/// O2 twin: the semantic -> count-only -> retired -> count-only flip
/// cycle reuses one generation instead of burning 68 fresh slots per
/// cycle. Thirty-two cycles stay at 68 slots, no refusal and no abort.
#[test]
fn slot_reclaim_count_only_flip_cycles_reuse_their_generation() {
    let semantic = sole_complete_module();
    let count_only = count_only_copy(&semantic, true);
    let mut plan = scoped_plan(std::slice::from_ref(&semantic), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    let authorized: Vec<Vec<String>> = plan.slots.iter().map(|slot| slot.names.clone()).collect();
    for cycle in 0..32 {
        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(&semantic),
            &[],
            &PinnedObjects::empty(),
        );
        plan.extend_exact(rebuilt)
            .unwrap_or_else(|error| panic!("cycle {cycle} semantic rebuild: {error}"));
        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(&count_only),
            &[],
            &PinnedObjects::empty(),
        );
        plan.extend_exact(rebuilt)
            .unwrap_or_else(|error| panic!("cycle {cycle} count-only rebuild: {error}"));
        assert_eq!(
            plan.slots.len(),
            68,
            "cycle {cycle}: the flip burns no cell"
        );
        assert_eq!(plan.active_slot_count(), 68, "cycle {cycle}");
        assert!(
            plan.slots.iter().all(|slot| slot.descriptor_index == 0),
            "cycle {cycle}: every cell is count-only"
        );

        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt)
            .unwrap_or_else(|error| panic!("cycle {cycle} retire all: {error}"));
        assert_eq!(plan.retired_slots.len(), 68, "cycle {cycle}");
        plan.revivable.clone_from(&plan.retired_keys);

        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(&count_only),
            &[],
            &PinnedObjects::empty(),
        );
        assert_eq!(
            rebuilt.reclaimed.len(),
            68,
            "cycle {cycle}: merge tickets its own retired generation"
        );
        assert!(
            rebuilt.modules_skipped.is_empty(),
            "cycle {cycle}: no counted refusal: {:?}",
            rebuilt.modules_skipped
        );
        plan.extend_exact(rebuilt).unwrap_or_else(|error| {
            panic!("cycle {cycle}: the flipped generation must not abort: {error}")
        });
        assert_eq!(
            plan.slots.len(),
            68,
            "cycle {cycle}: the count-only return reoccupies its own cells"
        );
        assert_eq!(plan.active_slot_count(), 68, "cycle {cycle}");
        assert!(plan.retired_slots.is_empty(), "cycle {cycle}");
        assert!(plan.standard_layout_slots.is_empty(), "cycle {cycle}");
        assert!(
            plan.slots.iter().all(|slot| !slot.semantic_authorized),
            "cycle {cycle}: a count-only reclaim clears semantic authority"
        );
    }
    for (index, names) in authorized.iter().enumerate() {
        assert_eq!(plan.slots[index].names, *names);
        assert_eq!(plan.slots[index].descriptor_index, 0);
        assert!(!plan.slots[index].semantic_authorized);
    }
}

/// Growth omission at true capacity: an extension that would exceed the
/// lifetime budget drops whole overflowing NEW module objects, records
/// them as counted named refusals, and keeps every retire/replace/active
/// cell. Nothing here may reach the engine's fatal capacity branch.
#[test]
fn extend_at_capacity_drops_whole_overflowing_new_modules() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 100, true);
    let mut plan = scoped_plan(std::slice::from_ref(&filler), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize - 100);
    let active_keys: BTreeSet<AttachKey> = plan.slot_by_key.keys().copied().collect();
    let new = provider_with_tables(52, "/opt/new.so", 1, 101, true);
    // The kept subset stays well under the ceiling on both capacities
    // (wide 512, FULL 300): the rebuilt snapshot is valid on its own
    // (613 <= 2,112 wide, 401 <= 512 FULL) and only the prior
    // lifetime allocation makes the extension overflow.
    let kept_endpoints = if cfg!(feature = "wide-detailed-2112") {
        512
    } else {
        300
    };
    let kept = provider_with_tables(51, "/opt/filler.so", 1, kept_endpoints, true);
    let rebuilt = scoped_plan(&[kept, new.clone()], AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), kept_endpoints + 101);
    let added: BTreeSet<AttachKey> = rebuilt
        .slot_by_key
        .keys()
        .filter(|key| !active_keys.contains(key))
        .copied()
        .collect();
    assert_eq!(added.len(), 101);
    let delta = plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap_or_else(|error| {
            panic!("an at-capacity new module must be a counted refusal, not an abort: {error}")
        });
    assert_eq!(
        delta.retire.len(),
        MAX_SLOTS as usize - 100 - kept_endpoints
    );
    assert!(
        delta.new.is_empty(),
        "the overflowing new object is dropped whole"
    );
    assert_eq!(
        plan.slots.len(),
        MAX_SLOTS as usize - 100,
        "capacity is unchanged"
    );
    assert_eq!(
        plan.active_slot_count(),
        kept_endpoints,
        "the kept cells stay active"
    );
    assert_eq!(
        plan.retired_slots.len(),
        MAX_SLOTS as usize - 100 - kept_endpoints,
        "the retired cells stay retired"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.object != PinnedObjectId(52)),
        "the new object owns no cell"
    );
    assert!(
        plan.modules
            .iter()
            .all(|module| module.object != PinnedObjectId(52))
    );
    let refusals: Vec<_> = plan.refused_modules_typed().collect();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let (object, skipped, kind) = refusals[0];
    assert_eq!(object, PinnedObjectId(52));
    assert_eq!(skipped.subject, "/opt/new.so");
    assert_eq!(kind, RefusalKind::CapacityWhole);
    assert_eq!(
        whole_refusal_needed_count(&skipped.reason),
        Some(101),
        "the refusal counts the omitted endpoints: {}",
        skipped.reason
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    assert_eq!(plan.modules_skipped[0].subject, "/opt/new.so");
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Growth-omission twin: an object that reuses cells in place is
/// continuing growth, not a whole refusal. The prior plan sits at
/// MAX_SLOTS (2,044 filler cells + 68 gen1 cells, pin 82,
/// `sha-migrate`); gen2 is the same file at pin 83 with the same 68
/// offsets plus 40 fresh targets, so the extension overflows by exactly
/// the fresh 40. The fallback gives those 40 back as a counted growth
/// gap and keeps gen2's module on the 68 in-place migrations: they
/// stay active, owned and attributed, never ownerless.
#[test]
fn extend_at_capacity_keeps_in_place_migrations_of_an_omitted_module() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(&[filler, gen1], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-migrate"));
    let gen1_offsets: BTreeSet<u64> = (0..68).map(|entry| entry * 8).collect();
    let gen1_positions: Vec<usize> = plan
        .slots
        .iter()
        .enumerate()
        .filter(|(_, slot)| {
            slot.object == PinnedObjectId(82) && gen1_offsets.contains(&slot.file_offset)
        })
        .map(|(position, _)| position)
        .collect();
    assert_eq!(gen1_positions.len(), 68);
    let mut gen2 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 108, true);
    gen2.object = PinnedObjectId(83);
    gen2.entry_objects = vec![vec![PinnedObjectId(83); 108]];
    // The rebuilt snapshot fits on its own (108 <= 2,112): only the
    // capture-lifetime prior allocation makes the extension overflow.
    let mut rebuilt = scoped_plan(std::slice::from_ref(&gen2), AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), 108);
    rebuilt
        .object_identities
        .insert(PinnedObjectId(83), test_identity(82, "sha-migrate"));
    let delta = plan.extend_exact(rebuilt).unwrap_or_else(|error| {
        panic!("the at-capacity drop must not abort the extension: {error}")
    });
    assert_eq!(
        delta.retire.len(),
        MAX_SLOTS as usize - 68,
        "only the filler retires; the 68 in-place gen1 cells do not"
    );
    assert!(
        delta.retire.iter().all(|slot| {
            slot.object_path != "/opt/libsofthsm2.so" || !gen1_offsets.contains(&slot.file_offset)
        }),
        "a migrated gen1 cell retired with the dropped object: {:?}",
        delta
            .retire
            .iter()
            .filter(|slot| slot.object_path == "/opt/libsofthsm2.so")
            .map(|slot| (slot.index, slot.file_offset))
            .collect::<Vec<_>>()
    );
    for position in &gen1_positions {
        assert!(
            plan.is_active(*position as u32),
            "gen1 position {position} must stay active through the omission"
        );
        assert_eq!(plan.slots[*position].object, PinnedObjectId(83));
        assert!(gen1_offsets.contains(&plan.slots[*position].file_offset));
    }
    let refusals: Vec<_> = plan.refused_modules_typed().collect();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let (object, skipped, kind) = refusals[0];
    assert_eq!(object, PinnedObjectId(83));
    assert_eq!(skipped.subject, "/opt/libsofthsm2.so");
    assert_eq!(kind, RefusalKind::GrowthOmission);
    assert_eq!(
        growth_omitted_count(&skipped.reason),
        Some(40),
        "the gap counts the fresh cells only, never the in-place reuses: {}",
        skipped.reason
    );
    assert!(
        skipped.reason.contains("kept its 68 attached"),
        "the gap names the kept cells: {}",
        skipped.reason
    );
    let module = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(83))
        .expect("the continuing module stays admitted")
        .id;
    for position in gen1_positions {
        assert_eq!(
            plan.slots[position].module_ids,
            [module],
            "no ownerless active cell at {position}"
        );
        assert_eq!(
            plan.module_of_slot(position as u32),
            Some(module),
            "the migrated cell keeps its attribution at {position}"
        );
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Exact-shape count-only reclaim keeps its `[unknown]` name: when the
/// retired cell carried no naming witness either, restoring its names
/// over the returning `unknown` must not strip the last name and leave
/// the display label empty.
#[test]
fn slot_reclaim_unknown_only_restore_keeps_the_unnamed_label() {
    let count_only = count_only_copy(&sole_complete_module(), true);
    let mut plan = scoped_plan(std::slice::from_ref(&count_only), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "the count-only generation carries no name witness"
    );
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68);
    plan.revivable.clone_from(&plan.retired_keys);
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&count_only),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(rebuilt.reclaimed.len(), 68);
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 68);
    for slot in &plan.slots {
        assert_eq!(
            slot.names,
            [UNKNOWN_FUNCTION_NAME],
            "the reclaim keeps the transparent unknown rather than emptying names"
        );
        assert_eq!(slot.descriptor_index, 0);
        assert!(!slot.semantic_authorized);
        let label = plan.label_of(slot);
        assert!(
            label.ends_with("(unnamed)"),
            "slot {} must read as an unnamed function, not an empty name: {label:?}",
            slot.index
        );
    }
}

/// Cross-pin count-only reclaim onto a retired unknown row merges
/// the retired row's reasons into the returning key: the retired
/// row proved the target unproven one way, the return proves it
/// another, and the reclaimed slot must read both — never the
/// returning claim alone, and nothing stays under the retired key.
#[test]
fn slot_reclaim_cross_pin_unknown_return_merges_retired_reasons() {
    let identity = test_identity(7, "sha-xpin-unknown-reasons");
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
    let mut plan = scoped_plan(&[], AdmissionScope::Named);
    // Pin 100 arrives unknown count-only and retires.
    let identities = BTreeMap::from([(PinnedObjectId(100), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&worker(100)),
        &[],
        &identities,
    );
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("pin 100 arrival must not refuse: {error}"));
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "pin 100 attaches unknown"
    );
    let natural: Vec<&str> = plan.unnamed_reasons_of(&plan.slots[0]);
    assert!(
        !natural.is_empty(),
        "precondition: the unknown row carries a reason"
    );
    let retired = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(retired)
        .unwrap_or_else(|error| panic!("pin 100 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 68, "pin 100 retires");
    // A second witness proved the same targets unproven another
    // way before they retired (extend surgery legitimately unions
    // both tokens onto one key; see
    // mixed_unproven_sources_union_their_reasons).
    let extra = if natural.contains(&UnprovenNames::HeuristicTable.token()) {
        UnprovenNames::SelectionWithoutStandardProof
    } else {
        UnprovenNames::HeuristicTable
    };
    let retired_keys: Vec<AttachKey> = plan.slots.iter().map(AttachKey::of).collect();
    for key in &retired_keys {
        plan.slot_unnamed_reasons
            .get_mut(key)
            .expect("the retired unknown row keeps its reason entry")
            .insert(extra);
    }
    plan.revivable.clone_from(&plan.retired_keys);
    // The same file returns on a new pin: 68 tickets, and the
    // return reoccupies the retired unknown cells in place.
    let returning = worker(101);
    let identities = BTreeMap::from([(PinnedObjectId(101), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the cross-pin unknown return"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the unknown return must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta.new.iter().all(|slot| (slot.index as usize) < 68),
        "the return reoccupies, never fresh"
    );
    assert_eq!(plan.slots.len(), 68, "no fresh cell burns");
    assert!(plan.retired_slots.is_empty());
    let retired_sample = AttachKey {
        object: PinnedObjectId(100),
        file_offset: 0x1000,
    };
    assert!(
        !plan.slot_unnamed_reasons.contains_key(&retired_sample),
        "nothing stays under the retired key"
    );
    for slot in &plan.slots {
        assert_eq!(
            slot.names,
            [UNKNOWN_FUNCTION_NAME],
            "cell {} stays unknown",
            slot.index
        );
        let reasons = plan.unnamed_reasons_of(slot);
        assert!(
            reasons.contains(&extra.token()),
            "cell {} keeps the retired row's reason: {reasons:?}",
            slot.index
        );
        for token in &natural {
            assert!(
                reasons.contains(token),
                "cell {} keeps the returning claim's reason: {reasons:?}",
                slot.index
            );
        }
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Same-file pin migration carries the superseded key's reasons
/// to the new key: the migrated slot reads the union of what the
/// old pin's row and the returning row proved, not the return
/// alone, and nothing stays under the superseded pin.
#[test]
fn pin_migration_carries_unnamed_reasons_to_the_new_key() {
    let identity = test_identity(82, "sha-migrate-reasons");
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
    let mut plan = scoped_plan(std::slice::from_ref(&worker(82)), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "pin 82 attaches unknown"
    );
    let natural: Vec<&str> = plan.unnamed_reasons_of(&plan.slots[0]);
    assert!(
        !natural.is_empty(),
        "precondition: the unknown row carries a reason"
    );
    plan.object_identities
        .insert(PinnedObjectId(82), identity.clone());
    // A second witness proved the same targets unproven another
    // way (extend surgery legitimately unions both tokens onto
    // one key; see mixed_unproven_sources_union_their_reasons).
    let extra = if natural.contains(&UnprovenNames::HeuristicTable.token()) {
        UnprovenNames::SelectionWithoutStandardProof
    } else {
        UnprovenNames::HeuristicTable
    };
    let old_keys: Vec<AttachKey> = plan.slots.iter().map(AttachKey::of).collect();
    for key in &old_keys {
        plan.slot_unnamed_reasons
            .get_mut(key)
            .expect("the unknown row keeps its reason entry")
            .insert(extra);
    }
    // The same file reappears on a new pin with the same offsets:
    // the still-active cells migrate in place, with no retire/new
    // delta.
    let mut rebuilt = scoped_plan(std::slice::from_ref(&worker(83)), AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), 68);
    rebuilt
        .object_identities
        .insert(PinnedObjectId(83), identity.clone());
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the same-file migration must not refuse: {error}"));
    assert!(delta.retire.is_empty(), "migration retires nothing");
    assert!(delta.new.is_empty(), "migration allocates nothing");
    assert_eq!(plan.slots.len(), 68);
    assert!(
        !plan
            .slot_unnamed_reasons
            .keys()
            .any(|key| key.object == PinnedObjectId(82)),
        "nothing stays under the superseded pin"
    );
    for slot in &plan.slots {
        assert_eq!(
            slot.object,
            PinnedObjectId(83),
            "cell {} migrates to the new pin",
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
            "cell {} keeps the superseded row's reason: {reasons:?}",
            slot.index
        );
        for token in &natural {
            assert!(
                reasons.contains(token),
                "cell {} keeps the returning claim's reason: {reasons:?}",
                slot.index
            );
        }
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}
