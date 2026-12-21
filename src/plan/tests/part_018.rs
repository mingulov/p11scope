
/// m-c companion: the shed keeps the ambiguity mark where the
/// ambiguity survives — on cells the shed leaves co-owned, and on
/// sole-owned cells whose names stay aliased. The companion shares
/// the provider's first 30 cells under the same name; the refused
/// forwarder shares all 60, rival-naming the last 30. The
/// forwarder carries the largest key, so it sheds first and alone.
#[test]
fn fallback_shed_keeps_ambiguity_on_shared_and_aliased_cells() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler, old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 2012, "100 lifetime slots free");
    let provider = provider_with_tables(60, "/opt/p.so", 1, 60, true);
    let mut companion = provider_with_tables(61, "/opt/g.so", 1, 30, true);
    let same: Vec<(&'static str, u32, u64)> =
        (0..30u64).map(|index| ("C_Sign", 60, index * 8)).collect();
    replace_table_targets(&mut companion, 0, &same);
    let mut forwarding = provider_with_tables(62, "/opt/f.so", 2, 50, true);
    let mut targets = same;
    targets.extend((30..60u64).map(|index| ("C_Verify", 60, index * 8)));
    replace_table_targets(&mut forwarding, 1, &targets);
    let rebuilt = scoped_plan(&[provider, companion, forwarding], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 110, "the companion adds no new key");
    let first: Vec<_> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60) && slot.file_offset < 30 * 8)
        .collect();
    let second: Vec<_> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60) && slot.file_offset >= 30 * 8)
        .collect();
    assert_eq!(first.len(), 30);
    assert_eq!(second.len(), 30);
    for slot in &first {
        assert_eq!(
            slot.module_ids.len(),
            3,
            "cell {} is shared three ways",
            slot.index
        );
        assert!(slot.semantic_ambiguous);
        assert!(!slot.aliased);
        assert_eq!(slot.names, ["C_Sign"]);
    }
    for slot in &second {
        assert_eq!(
            slot.module_ids.len(),
            2,
            "cell {} is shared two ways",
            slot.index
        );
        assert!(slot.semantic_ambiguous);
        assert!(slot.aliased, "cell {} names two functions", slot.index);
        let mut names = slot.names.clone();
        names.sort();
        assert_eq!(names, ["C_Sign", "C_Verify"]);
    }
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the surviving providers must admit, not abort: {error}"));
    let kinds: Vec<RefusalKind> = plan
        .refused_modules_typed()
        .filter(|(object, _, _)| *object == PinnedObjectId(62))
        .map(|(_, _, kind)| kind)
        .collect();
    assert_eq!(
        kinds,
        [RefusalKind::CapacityWhole],
        "only the forwarder sheds"
    );
    assert!(
        plan.modules
            .iter()
            .any(|module| module.object == PinnedObjectId(61)),
        "the companion stays admitted"
    );
    let owner_of = |object: u32| {
        plan.modules
            .iter()
            .find(|module| module.object == PinnedObjectId(object))
            .unwrap_or_else(|| panic!("object {object} stays admitted"))
            .id
    };
    let provider_id = owner_of(60);
    let companion_id = owner_of(61);
    for slot in plan
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60) && slot.file_offset < 30 * 8)
    {
        assert_eq!(
            slot.module_ids.iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([&provider_id, &companion_id]),
            "cell {} stays co-owned",
            slot.index
        );
        assert_eq!(plan.module_of_slot(slot.index), None);
        assert!(
            slot.semantic_ambiguous,
            "cell {} keeps the surviving sharing's mark",
            slot.index
        );
    }
    for slot in plan
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60) && slot.file_offset >= 30 * 8)
    {
        assert_eq!(
            slot.module_ids,
            [provider_id],
            "cell {} is sole-owned after the shed",
            slot.index
        );
        assert_eq!(plan.module_of_slot(slot.index), Some(provider_id));
        assert!(slot.aliased, "cell {} names stay merged", slot.index);
        assert!(
            slot.semantic_ambiguous,
            "cell {} keeps the surviving names' mark",
            slot.index
        );
    }
    assert_eq!(
        plan.module_ambiguous, 30,
        "the co-owned half latches ambiguity"
    );
    assert_eq!(plan.active_slot_count(), 60);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Re-admit cost fixture (tier-3 review of port3 fix1): twenty small
/// new providers past 100 free slots — the fallback refuses nineteen
/// whole and admits the first, and every refused victim gets one
/// trial back, each re-running the shed from the pristine snapshot.
/// The trial count is victim-bounded and every trial re-validates, so
/// the pass costs V trials x V shed steps with one reuse assignment
/// each; this fixture's suite time is the cost proof. It prints its
/// extend time under `--nocapture` for the record.
#[test]
fn fallback_with_many_whole_refused_victims_admits_only_what_fits() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler, old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 2012, "100 lifetime slots free");
    let providers: Vec<ReconciledModule> = (0..20u32)
        .map(|index| {
            provider_with_tables(
                60 + index,
                &format!("/opt/victim{index:02}.so"),
                1,
                60,
                true,
            )
        })
        .collect();
    // Fresh snapshot: 1,200 slots fit on their own; the extension
    // overflows by 1,100 past the lifetime prior.
    let rebuilt = scoped_plan(&providers, AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 1200);
    let start = std::time::Instant::now();
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("one fitting provider must admit, not abort: {error}"));
    eprintln!(
        "re-admit fixture: 19 refused victims re-tried in {:?}",
        start.elapsed()
    );
    assert_eq!(
        slots_of(&plan, 60),
        60,
        "the first-admitted provider fits and stays"
    );
    for index in 1..20u32 {
        assert_eq!(
            slots_of(&plan, 60 + index),
            0,
            "victim {index} stays refused"
        );
        let kinds: Vec<RefusalKind> = plan
            .refused_modules_typed()
            .filter(|(object, _, _)| *object == PinnedObjectId(60 + index))
            .map(|(_, _, kind)| kind)
            .collect();
        assert_eq!(kinds, [RefusalKind::CapacityWhole], "victim {index}");
    }
    assert_eq!(plan.modules_skipped.len(), 19);
    assert_eq!(plan.active_slot_count(), 60);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// I-C (tier-3 review of port3 fix1): a count-only return reoccupies
/// another pin's retired semantic cells of the same file. The
/// cross-pin forward flip is lossless — extend keeps the old
/// authorized names, stays count-only and attaches a new link — so
/// with room it tickets and reoccupies instead of burning fresh
/// cells. Exact names and a positive file identity match on both
/// sides, like every cross-pin reclaim.
#[test]
fn cross_pin_count_only_return_reoccupies_a_retired_semantic_cell_with_room() {
    let identity = test_identity(7, "sha-xpin-forward");
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        module
    };
    let mut plan = scoped_plan(&[], AdmissionScope::Named);
    // Pin 100 arrives semantic and retires.
    let identities = BTreeMap::from([(PinnedObjectId(100), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&worker(100)),
        &[],
        &identities,
    );
    assert!(rebuilt.reclaimed.is_empty(), "the first pin is fresh");
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("pin 100 arrival must not refuse: {error}"));
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "pin 100 attaches semantic"
    );
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("pin 100 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 68, "pin 100");
    plan.revivable.clone_from(&plan.retired_keys);
    // A new pin of the same file returns count-only: 68 tickets, and
    // the return reoccupies the retired semantic cells in place.
    let returning = count_only_copy(&worker(101), false);
    let identities = BTreeMap::from([(PinnedObjectId(101), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the cross-pin forward flip"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the forward flip must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta.new.iter().all(|slot| (slot.index as usize) < 68),
        "the return reoccupies, never fresh: {:?}",
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>()
    );
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
        "the flip attaches count-only"
    );
    assert_eq!(plan.slots.len(), 68, "no fresh cell burns");
    assert!(plan.retired_slots.is_empty());
    assert!(
        plan.modules_skipped.is_empty(),
        "no refusal: {:?}",
        plan.modules_skipped
    );
    let module = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(101))
        .expect("the returning pin stays admitted")
        .id;
    for slot in &plan.slots {
        assert_eq!(slot.names.len(), 1, "cell {} keeps one name", slot.index);
        assert_ne!(
            slot.names[0], UNKNOWN_FUNCTION_NAME,
            "cell {} keeps its authorized name",
            slot.index
        );
        assert_eq!(
            plan.module_of_slot(slot.index),
            Some(module),
            "cell {} stays sole-owned",
            slot.index
        );
    }
    assert_eq!(plan.module_ambiguous, 0);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// M-1 (tier-3 review of port3 fix1): a reclaimed cell that merges
/// ambiguous is marked semantic-ambiguous even when it reoccupies
/// count-only. The kept path marks such cells; the reclaim path
/// forced count-only before the ambiguity check ran, so the mark
/// never landed.
#[test]
fn ambiguous_count_only_reclaim_marks_semantic_ambiguity() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let mut plan = scoped_plan(
        &[
            filler.clone(),
            count_only_copy(&sole_complete_module(), false),
        ],
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    plan.object_identities
        .insert(PinnedObjectId(42), test_identity(42, "sha-amb-count-only"));
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = count_only_copy(&sole_complete_module(), false);
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities =
        BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-amb-count-only"))]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(&[filler, returning], &[], &identities);
    assert_eq!(rebuilt.reclaimed.len(), 68);
    // Module 0 is the filler; the returning module gets a rival id,
    // like the semantic twin: the merge would otherwise donate the
    // historical id and no ambiguity would arise.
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
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
        "the reclaim reoccupies count-only"
    );
    assert_eq!(
        plan.module_ambiguous, 68,
        "the rival owner latches ambiguity"
    );
    for slot in &delta.new {
        assert!(
            slot.semantic_ambiguous,
            "a newly ambiguous reclaim is marked: {slot:?}"
        );
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// A failed replacement forgets only its own retired position: the
/// key's other-shape generation elsewhere stays revivable.
#[test]
fn forget_retired_key_keeps_the_key_s_other_generation() {
    let (descriptor, ambiguous) = crate::kinds::descriptor_index(&["C_Sign".to_string()]);
    assert!(
        !ambiguous && descriptor != 0,
        "the twin needs a semantic descriptor"
    );
    let slot = |index: u32, semantic: bool| Slot {
        index,
        descriptor_index: if semantic { descriptor } else { 0 },
        object: PinnedObjectId(43),
        object_path: "/opt/forget.so".into(),
        file_offset: u64::from(index) * 8,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[if semantic { descriptor } else { 0 } as usize],
        semantic_authorized: semantic,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(0)],
    };
    let mut plan = AttachPlan::from_slots(vec![slot(0, true), slot(1, false)]);
    plan.deactivate(0);
    plan.deactivate(1);
    let key0 = AttachKey::of(&plan.slots[0]);
    let key1 = AttachKey::of(&plan.slots[1]);
    // The two-generation shape a flip-flopping key holds: semantic
    // at 0, count-only at 1.
    let mut both = RetiredPositions::at(true, 0);
    both.set(false, 1);
    plan.retired_keys.insert(key0, both);
    plan.revivable.insert(key0, both);
    plan.retired_keys.remove(&key1);
    plan.forget_retired_key(0);
    assert_eq!(
        plan.retired_keys.get(&key0),
        Some(&RetiredPositions::at(false, 1)),
        "forgetting one position keeps the other generation"
    );
    assert_eq!(
        plan.revivable.get(&key0),
        Some(&RetiredPositions::at(false, 1)),
        "revivable keeps the other generation too"
    );
}

/// I-C at capacity (tier-3 review of port3 fix1): with the lifetime
/// budget full, a new pin's count-only return reoccupies its file's
/// retired semantic cells instead of refusing the module whole.
#[test]
fn cross_pin_count_only_return_reoccupies_at_capacity_instead_of_refusing() {
    let identity = test_identity(7, "sha-xpin-forward-full");
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        module
    };
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let mut plan = scoped_plan(&[filler.clone(), worker(100)], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    plan.object_identities
        .insert(PinnedObjectId(100), identity.clone());
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68);
    plan.revivable.clone_from(&plan.retired_keys);
    let returning = count_only_copy(&worker(101), false);
    let identities = BTreeMap::from([(PinnedObjectId(101), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(&[filler, returning], &[], &identities);
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the cross-pin forward flip"
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "the ticketed return is admitted: {:?}",
        rebuilt.modules_skipped
    );
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the at-capacity flip must not refuse: {error}"));
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    assert!(plan.retired_slots.is_empty());
    assert!(
        plan.modules_skipped.is_empty(),
        "no refusal and no lowering: {:?}",
        plan.modules_skipped
    );
    assert_eq!(
        plan.slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(101))
            .filter(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized)
            .count(),
        68,
        "the return reoccupies count-only"
    );
    assert_eq!(plan.module_ambiguous, 0);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Extension fallback, refusal quality: the fallback refusal of a
/// heuristic provider at capacity uses the shared capacity reason —
/// reserve clause, counter hint, counted demand — and drops the
/// module's own skips, surfaces and ordinals with its slots, like a
/// merge-time refusal. Survivors keep theirs.
#[test]
fn fallback_refusal_names_hints_and_drops_module_evidence() {
    use crate::discovery::scan::Skipped;

    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1400, true);
    let retired = provider_with_tables(53, "/opt/retired.so", 1, 650, true);
    let mut plan =
        scoped_plan_with_counter_hint(&[filler.clone(), retired], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 2050);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 650);
    let mut a = provider_with_tables(60, "/opt/a.so", 1, 60, false);
    a.scanned.tables[0].unpinned = vec![Skipped {
        subject: "C_A".into(),
        reason: "holder-a exited".into(),
    }];
    let mut b = provider_with_tables(61, "/opt/b.so", 1, 60, false);
    b.scanned.tables[0].unpinned = vec![Skipped {
        subject: "C_B".into(),
        reason: "holder-b exited".into(),
    }];
    // Fresh snapshot with the counter hint: 1,520 slots fit on their
    // own; only the lifetime prior makes the extension overflow.
    let rebuilt = scoped_plan_with_counter_hint(&[filler, a, b], AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), 1520);
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("one fitting provider must admit, not abort: {error}"));
    assert_eq!(slots_of(&plan, 60), 60, "the survivor keeps its cells");
    assert_eq!(slots_of(&plan, 61), 0, "the refused module owns no cell");
    let refused = refusal_of(&plan, "/opt/b.so").expect("B is a counted refusal");
    assert!(
        refused
            .reason
            .contains("reserved for providers with a corroborated function table"),
        "the refusal names the reserve: {}",
        refused.reason
    );
    assert!(
        refused.reason.contains("--counter-mode counts"),
        "the refusal names the counter remedy: {}",
        refused.reason
    );
    assert_eq!(
        whole_refusal_needed_count(&refused.reason),
        Some(60),
        "the refusal counts its demand: {}",
        refused.reason
    );
    // Tier-3 review of port3: refusal holders count kept and reused
    // cells only — the surviving provider's 60 fresh cells hold no
    // room yet, so the holder clause names the 1,400 kept filler
    // cells and nothing else.
    assert!(
        refused.reason.contains("held by /opt/filler.so 1400"),
        "the refusal names what holds the room: {}",
        refused.reason
    );
    assert!(
        !refused.reason.contains("/opt/a.so"),
        "holders count kept cells only, never fresh demand: {}",
        refused.reason
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    assert!(
        plan.skipped
            .iter()
            .any(|skip| skip.reason == "holder-a exited"),
        "the survivor keeps its skips: {:?}",
        plan.skipped
    );
    assert!(
        !plan
            .skipped
            .iter()
            .any(|skip| skip.reason == "holder-b exited"),
        "the refused module drops its skips: {:?}",
        plan.skipped
    );
    assert!(
        plan.surfaces
            .iter()
            .any(|surface| surface.source.starts_with("/opt/a.so table ")),
        "the survivor keeps its surfaces: {:?}",
        plan.surfaces
    );
    assert!(
        !plan
            .surfaces
            .iter()
            .any(|surface| surface.source.starts_with("/opt/b.so table ")),
        "the refused module drops its surfaces: {:?}",
        plan.surfaces
    );
    assert!(
        plan.slot_ordinals
            .keys()
            .any(|key| key.object == PinnedObjectId(60)),
        "the survivor keeps its ordinals"
    );
    assert!(
        !plan
            .slot_ordinals
            .keys()
            .any(|key| key.object == PinnedObjectId(61)),
        "the refused module drops its ordinals"
    );
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Extension fallback, visibility: when the fallback fires, its gap
/// record says so and names what merge charged against what the
/// extension needs, so a merge/extend disagreement reads as a
/// diagnosed fallback instead of an ordinary whole refusal.
#[test]
fn extension_fallback_marks_its_gaps_with_merge_and_extend_charges() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler.clone(), old], AdmissionScope::Named);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    let a = provider_with_tables(60, "/opt/a.so", 1, 60, true);
    let b = provider_with_tables(61, "/opt/b.so", 1, 60, true);
    // Fresh snapshot: 2,072 slots fit on their own; only the lifetime
    // prior makes the extension overflow by the second provider.
    let rebuilt = scoped_plan(&[filler, a, b], AdmissionScope::Named);
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("one fitting provider must admit, not abort: {error}"));
    let refused = refusal_of(&plan, "/opt/b.so").expect("B is a counted refusal");
    assert!(
        refused.reason.contains("extend fallback fired"),
        "the gap says the fallback fired: {}",
        refused.reason
    );
    assert!(
        refused
            .reason
            .contains("merge charged 120 additions in a 2072-slot snapshot"),
        "the gap names the merge charge: {}",
        refused.reason
    );
    assert!(
        refused
            .reason
            .contains("extend needs 120 additions in 2132 of 2112 lifetime slots"),
        "the gap names the extend need: {}",
        refused.reason
    );
}

/// Property-style matrix over the reclaim disagreements that used to
/// surface at capacity: retired shape (heuristic count-only or semantic),
/// returning shape (heuristic same-key or semantic cross-ID), a second
/// claimant (none, the same targets, or a corroborated provider with its
/// own fresh demand), a rival stable module id, and room (none or one
/// standard table). For every case, merge's charge and the extension's
/// allocation must agree: `extend_exact_with_stable_module_ids` is Ok, no
/// slot is lost, and no linked descriptor is lowered without a replace or
/// a new attach.
#[test]
fn merge_charge_and_extension_agree_across_reclaim_scenarios() {
    let heuristic = |object: u32, path: &'static str| {
        let mut module = provider_with_tables(object, path, 1, 68, false);
        let targets: Vec<(&'static str, u32, u64)> = (0..68u64)
            .map(|index| ("C_Sign", object, 0x1000 + index * 8))
            .collect();
        replace_table_targets(&mut module, 0, &targets);
        module
    };
    for semantic in [false, true] {
        for co_claim in ["none", "same", "own"] {
            for rival_module in [false, true] {
                for room in [0usize, 68] {
                    let filler = provider_with_tables(
                        51,
                        "/opt/filler.so",
                        1,
                        MAX_SLOTS as usize - 68 - room,
                        true,
                    );
                    // One 68-target generation retires.
                    let mut plan = if semantic {
                        scoped_plan(
                            &[filler.clone(), sole_complete_module()],
                            AdmissionScope::Shared,
                        )
                    } else {
                        let mut retired = provider_with_tables(42, "/opt/obj69.so", 1, 68, false);
                        let targets: Vec<(&'static str, u32, u64)> = (0..68u64)
                            .map(|index| ("C_Sign", 69, 0x1000 + index * 8))
                            .collect();
                        replace_table_targets(&mut retired, 0, &targets);
                        scoped_plan(&[filler.clone(), retired], AdmissionScope::Named)
                    };
                    plan.object_identities
                        .insert(PinnedObjectId(42), test_identity(42, "sha-matrix"));
                    let rebuilt = plan.rebuild_from_sources(
                        std::slice::from_ref(&filler),
                        &[],
                        &PinnedObjects::empty(),
                    );
                    plan.extend_exact(rebuilt).unwrap();
                    plan.revivable.clone_from(&plan.retired_keys);
                    let (returning_object, returning) = if semantic {
                        let mut returning = sole_complete_module();
                        returning.object = PinnedObjectId(90);
                        returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
                        (90, returning)
                    } else {
                        (69, heuristic(69, "/opt/obj69.so"))
                    };
                    let mut modules = vec![filler.clone(), returning.clone()];
                    match co_claim {
                        "same" => {
                            let target_object = if semantic { 90 } else { 69 };
                            let mut forward =
                                provider_with_tables(91, "/opt/forward.so", 1, 68, false);
                            let targets: Vec<(&'static str, u32, u64)> = (0..68u64)
                                .map(|index| ("C_Sign", target_object, 0x1000 + index * 8))
                                .collect();
                            replace_table_targets(&mut forward, 0, &targets);
                            modules.push(forward);
                        }
                        // Corroborated: a heuristic co-claimant is
                        // refused by the Shared reserve at this budget,
                        // so its fresh demand could never race a rival
                        // reclaim for the free room.
                        "own" => {
                            modules.push(provider_with_tables(91, "/opt/forward.so", 1, 68, true))
                        }
                        _ => {}
                    }
                    let identities = if semantic {
                        BTreeMap::from([(
                            PinnedObjectId(returning_object),
                            test_identity(42, "sha-matrix"),
                        )])
                    } else {
                        BTreeMap::new()
                    };
                    let mut rebuilt =
                        plan.rebuild_from_sources_with_identities(&modules, &[], &identities);
                    if rival_module {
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
                            if module.object == PinnedObjectId(returning_object) {
                                module.id = returning_id;
                            }
                        }
                        for slot in &mut rebuilt.slots {
                            if slot.object == PinnedObjectId(returning_object) {
                                slot.module_ids = vec![returning_id];
                            }
                        }
                    }
                    let before: Vec<u32> = plan
                        .slots
                        .iter()
                        .map(|slot| slot.descriptor_index)
                        .collect();
                    let skipped_before = rebuilt.modules_skipped.clone();
                    let refused_before = rebuilt.refused_module_objects.clone();
                    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap_or_else(
                            |error| {
                                panic!(
                                    "semantic {semantic}, co_claim {co_claim}, rival {rival_module}, room {room}: {error}"
                                )
                            },
                        );
                    plan.validate_slot_index()
                        .expect("rebuilt topology is clean");
                    assert!(
                        plan.slots.len() <= MAX_SLOTS as usize,
                        "semantic {semantic}, co_claim {co_claim}: capacity grew"
                    );
                    assert_eq!(
                        plan.modules_skipped, skipped_before,
                        "semantic {semantic}, co_claim {co_claim}, rival {rival_module}, room {room}: \
                             extend adds no refusal"
                    );
                    assert_eq!(
                        plan.refused_module_objects, refused_before,
                        "semantic {semantic}, co_claim {co_claim}, rival {rival_module}, room {room}: \
                             extend adds no typed refusal"
                    );
                    for (index, old) in before.iter().enumerate() {
                        if *old != 0 && plan.slots[index].descriptor_index == 0 {
                            assert!(
                                delta
                                    .replace
                                    .iter()
                                    .chain(&delta.new)
                                    .any(|slot| slot.index as usize == index),
                                "semantic {semantic}, co_claim {co_claim}, rival {rival_module}, room {room}: \
                                     slot {index} was lowered without a replace or fresh attach"
                            );
                        }
                    }
                }
            }
        }
    }
}
