
/// Extension fallback, re-admission (tier-3 review of port3): with 100
/// lifetime slots free, an existing module growing by 101 past them and
/// a new 50-endpoint module, shedding the new module whole first and
/// then the whole growth over-refuses (151 shed where 101 suffice).
/// Once the plan fits, the fallback re-admits whole-refused victims in
/// admission order: the 50-endpoint module fits beside the omitted
/// growth, so it stays admitted and only the growth gap is recorded.
#[test]
fn fallback_readmits_a_whole_refused_module_once_the_plan_fits() {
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
    let new = provider_with_tables(60, "/opt/new.so", 1, 50, true);
    // Fresh snapshot: 2,095 slots fit on their own; only the lifetime
    // prior makes the extension overflow.
    let rebuilt = scoped_plan(&[others, grown_plus, new], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 2095);
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("a fitting module must admit, not abort: {error}"));
    assert_eq!(
        slots_of(&plan, 60),
        50,
        "the whole-refused module is re-admitted once the plan fits"
    );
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
        refusal_of(&plan, "/opt/new.so").is_none(),
        "the re-admitted module carries no refusal: {:?}",
        plan.modules_skipped
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    assert_eq!(plan.slots.len(), 2062, "only the fitting demand attaches");
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Reclaim flip, both orders (tier-3 review of port3, option (b)): a
/// key remembers one count-only and one semantic retired generation,
/// and an exact-shape return reoccupies its own generation first — so
/// semantic legs stay semantic while the key never holds more than two
/// generations (136 slots). The first count-only leg forward-flips onto
/// the retired semantic cells; the first semantic leg back takes fresh
/// cells while the budget has room, and every later leg reoccupies its
/// exact retired generation instead of burning fresh slots.
#[test]
fn alternating_semantic_and_count_only_returns_reuse_two_generations() {
    let semantic = sole_complete_module();
    let count_only = count_only_copy(&semantic, false);
    let mut plan = scoped_plan(std::slice::from_ref(&semantic), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    let legs = [
        &count_only,
        &semantic,
        &count_only,
        &semantic,
        &count_only,
        &semantic,
    ];
    for (cycle, returning) in legs.into_iter().enumerate() {
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        plan.revivable.clone_from(&plan.retired_keys);
        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(returning),
            &[],
            &PinnedObjects::empty(),
        );
        assert_eq!(
            rebuilt.reclaimed.len(),
            68,
            "cycle {cycle}: merge tickets the return"
        );
        let delta = plan.extend_exact(rebuilt).unwrap_or_else(|error| {
            panic!("cycle {cycle}: a same-key return must not refuse: {error}")
        });
        assert_eq!(delta.new.len(), 68, "cycle {cycle}: new links attach");
        let returning_semantic = cycle % 2 == 1;
        if cycle == 0 {
            assert!(
                delta.new.iter().all(|slot| (slot.index as usize) < 68),
                "cycle {cycle}: the first count-only leg forward-flips onto the retired semantic cells"
            );
            assert!(
                delta
                    .new
                    .iter()
                    .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
                "cycle {cycle}: a count-only return stays count-only"
            );
            assert_eq!(
                plan.slots.len(),
                68,
                "cycle {cycle}: the forward flip burns no fresh slot"
            );
        } else if cycle == 1 {
            assert!(
                delta.new.iter().all(|slot| (slot.index as usize) >= 68),
                "cycle {cycle}: the first semantic leg back takes fresh cells while the budget has room"
            );
            assert!(
                delta
                    .new
                    .iter()
                    .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
                "cycle {cycle}: a semantic return with room stays semantic"
            );
            assert_eq!(
                plan.slots.len(),
                136,
                "cycle {cycle}: the second generation lands"
            );
        } else {
            assert!(
                delta.new.iter().all(|slot| (slot.index as usize) < 136),
                "cycle {cycle}: reoccupied, never fresh"
            );
            if returning_semantic {
                assert!(
                    delta
                        .new
                        .iter()
                        .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
                    "cycle {cycle}: a semantic return onto its exact retired generation stays semantic"
                );
            } else {
                assert!(
                    delta
                        .new
                        .iter()
                        .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
                    "cycle {cycle}: a count-only return onto its exact retired generation stays count-only"
                );
            }
            assert_eq!(
                plan.slots.len(),
                136,
                "cycle {cycle}: bounded at two generations"
            );
        }
        assert_eq!(plan.active_slot_count(), 68, "cycle {cycle}");
        assert!(
            plan.modules_skipped.is_empty(),
            "cycle {cycle}: no refusal and no lowering with room: {:?}",
            plan.modules_skipped
        );
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Reclaim across workers (tier-3 review of port3, option (b)): the
/// first of 32 sequential same-file workers is downgraded to
/// count-only while active by a transient co-claimant and then
/// retired; the next semantic worker takes fresh cells while the
/// budget has room, and every later one reoccupies that exact
/// semantic generation — so all 32 stay semantic within 136 slots
/// (two generations) and nothing refuses.
#[test]
fn thirty_two_sequential_workers_stay_bounded_without_refusal() {
    let identity = test_identity(7, "sha-thirty-two-workers");
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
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
    for nurse in 0..32u32 {
        let pin = 100 + nurse;
        let generation = worker(pin);
        // Arrive semantic.
        let identities = BTreeMap::from([(PinnedObjectId(pin), identity.clone())]);
        let rebuilt = plan.rebuild_from_sources_with_identities(
            std::slice::from_ref(&generation),
            &[],
            &identities,
        );
        if nurse == 0 {
            assert!(rebuilt.reclaimed.is_empty(), "the first worker is fresh");
        } else {
            assert_eq!(
                rebuilt.reclaimed.len(),
                68,
                "worker {nurse}: merge tickets the return"
            );
        }
        let delta = plan
            .extend_exact(rebuilt)
            .unwrap_or_else(|error| panic!("worker {nurse} arrival must not refuse: {error}"));
        assert_eq!(delta.new.len(), 68, "worker {nurse}");
        if nurse != 0 {
            assert!(
                delta
                    .new
                    .iter()
                    .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
                "worker {nurse}: a semantic return with room stays semantic"
            );
            if nurse == 1 {
                assert!(
                    delta.new.iter().all(|slot| (slot.index as usize) >= 68),
                    "worker {nurse}: the first return past the count-only generation takes fresh cells"
                );
            } else {
                assert!(
                    delta.new.iter().all(|slot| (slot.index as usize) < 136),
                    "worker {nurse}: later returns reoccupy the semantic generation"
                );
            }
        }
        assert!(
            plan.modules_skipped.is_empty(),
            "worker {nurse}: no refusal: {:?}",
            plan.modules_skipped
        );
        assert!(
            plan.slots.len() <= 136,
            "worker {nurse}: bounded, got {}",
            plan.slots.len()
        );
        if nurse == 0 {
            // Downgraded to count-only while active: a transient rival
            // co-claims every target with the same names, so the shared
            // slots go count-only and ambiguous, and the kept path
            // replaces instead of carrying the semantic descriptors.
            let targets: Vec<(&'static str, u32, u64)> = names
                .iter()
                .enumerate()
                .map(|(index, name)| (*name, pin, 0x1000 + index as u64 * 8))
                .collect();
            let mut forward = provider_with_tables(200, "/opt/forward.so", 1, 68, false);
            replace_table_targets(&mut forward, 0, &targets);
            for entry in &mut forward.scanned.tables[0].entries {
                entry.object_path = generation.scanned.path.clone();
            }
            let downgraded = count_only_copy(&generation, true);
            let rebuilt =
                plan.rebuild_from_sources(&[downgraded, forward], &[], &PinnedObjects::empty());
            let delta = plan.extend_exact(rebuilt).unwrap_or_else(|error| {
                panic!("worker {nurse} downgrade must not refuse: {error}")
            });
            assert_eq!(
                delta.replace.len(),
                68,
                "the active semantic generation lowers"
            );
            assert!(
                plan.slots.iter().all(|slot| slot.descriptor_index == 0),
                "worker {nurse}: every cell is count-only"
            );
        }
        // Exit.
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt)
            .unwrap_or_else(|error| panic!("worker {nurse} exit must not refuse: {error}"));
        assert_eq!(
            plan.retired_slots.len(),
            if nurse == 0 { 68 } else { 136 },
            "worker {nurse}: the retired generations stay retired"
        );
        plan.revivable.clone_from(&plan.retired_keys);
    }
    assert_eq!(
        plan.slots.len(),
        136,
        "two generations: the retired count-only first worker and the rotating semantic one"
    );
    assert_eq!(plan.retired_slots.len(), 136);
    assert_eq!(plan.active_slot_count(), 0);
    assert!(plan.modules_skipped.is_empty());
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// RV-ST6 (tier-3 review of port3): a provider that first attaches
/// count-only (export names known, scan unfinished) and retires, then
/// returns fully semantic with room to spare, attaches semantic on
/// fresh cells — it never downgrades onto its own retired count-only
/// generation. Only true capacity may lower a semantic return.
#[test]
fn count_only_first_semantic_return_with_room_stays_semantic() {
    let semantic = sole_complete_module();
    let count_only = count_only_copy(&semantic, false);
    let mut plan = scoped_plan(std::slice::from_ref(&count_only), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
        "the first generation attaches count-only"
    );
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68);
    plan.revivable.clone_from(&plan.retired_keys);
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&semantic),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the reverse flip"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("a same-key return must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68, "new links attach");
    assert!(
        delta.new.iter().all(|slot| (slot.index as usize) >= 68),
        "the semantic return takes fresh cells, never its retired count-only ones: {:?}",
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>()
    );
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
        "the return stays semantic"
    );
    assert_eq!(plan.slots.len(), 136);
    assert_eq!(plan.active_slot_count(), 68);
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the count-only generation stays retired"
    );
    assert!(
        plan.modules_skipped.is_empty(),
        "no refusal and no lowering with room: {:?}",
        plan.modules_skipped
    );
    assert_eq!(
        plan.slots
            .iter()
            .filter(|slot| plan.is_active(slot.index) && !slot.semantic_authorized)
            .count(),
        0,
        "no active cell is left unverified"
    );
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// At-capacity reverse flip (tier-3 review of port3): with the
/// lifetime budget full and no exact-shape retired generation, a
/// returning semantic provider reoccupies its retired count-only
/// cells instead of refusing — and the lowering is recorded as one
/// counted capacity lowering. The reoccupied cells stay count-only
/// and unauthorized, so they still count as semantically unverified
/// slots; the record is the counted gap, never a refusal.
#[test]
fn semantic_return_at_capacity_reoccupies_count_only_with_a_counted_lowering() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let count_only = count_only_copy(&sole_complete_module(), false);
    let mut plan = scoped_plan(&[filler.clone(), count_only], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68);
    plan.revivable.clone_from(&plan.retired_keys);
    let semantic = sole_complete_module();
    let rebuilt = plan.rebuild_from_sources(&[filler, semantic], &[], &PinnedObjects::empty());
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the reverse flip"
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "the ticketed return is admitted: {:?}",
        rebuilt.modules_skipped
    );
    let retired: Vec<usize> = plan.retired_slots.iter().copied().collect();
    let unverified = plan.semantic_unverified_slot_count();
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the at-capacity flip must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68, "new links attach");
    assert!(
        delta
            .new
            .iter()
            .all(|slot| retired.contains(&(slot.index as usize))),
        "the return reoccupies its retired cells, never fresh ones"
    );
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
        "at capacity the flip attaches count-only"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    assert!(plan.retired_slots.is_empty());
    assert_eq!(plan.modules_skipped.len(), 1, "one counted lowering");
    let record = &plan.modules_skipped[0];
    assert_eq!(record.subject, "/opt/p11.so");
    assert!(
        is_capacity_lowering(&record.reason),
        "the record names the capacity lowering: {}",
        record.reason
    );
    assert!(
        record.reason.contains("68 semantic endpoints"),
        "the record counts the lowered cells: {}",
        record.reason
    );
    assert!(
        is_partial_coverage(&record.reason),
        "partial coverage, never a whole refusal: {}",
        record.reason
    );
    let kinds: Vec<RefusalKind> = plan
        .refused_modules_typed()
        .map(|(_, _, kind)| kind)
        .collect();
    assert_eq!(kinds, [RefusalKind::CapacityLowering]);
    assert_eq!(whole_refusal_needed_count(&record.reason), None);
    assert!(!is_growth_omission(&record.reason));
    assert_eq!(
        plan.semantic_unverified_slot_count(),
        unverified,
        "the lowered cells stay semantically unverified: counted, never refused"
    );
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Cross-ID reverse flip without latched ambiguity (tier-3 review of
/// port3, option (b)): the first of three same-file workers attaches
/// count-only and retires; the next semantic worker takes fresh cells
/// while the budget has room, and the third reoccupies that exact
/// semantic generation. No co-claimant is involved, so no aggregate
/// owner latches ambiguous anywhere — the flip-flop is pinned purely.
#[test]
fn cross_id_semantic_return_with_room_stays_semantic_without_ambiguity() {
    let identity = test_identity(7, "sha-cross-id-flip");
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
    // Worker 0 arrives count-only and retires.
    let first = count_only_copy(&worker(100), false);
    let identities = BTreeMap::from([(PinnedObjectId(100), identity.clone())]);
    let rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&first), &[], &identities);
    assert!(rebuilt.reclaimed.is_empty(), "the first worker is fresh");
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("worker 0 arrival must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68, "worker 0");
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
        "worker 0 attaches count-only"
    );
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("worker 0 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 68, "worker 0");
    plan.revivable.clone_from(&plan.retired_keys);
    // Worker 1 returns semantic with room: fresh cells, still semantic.
    let identities = BTreeMap::from([(PinnedObjectId(101), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&worker(101)),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "worker 1: merge tickets the cross-ID reverse flip"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("worker 1 arrival must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68, "worker 1");
    assert!(
        delta.new.iter().all(|slot| (slot.index as usize) >= 68),
        "worker 1 takes fresh cells: {:?}",
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>()
    );
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
        "worker 1 stays semantic"
    );
    assert_eq!(plan.slots.len(), 136, "worker 1");
    assert!(
        plan.modules_skipped.is_empty(),
        "worker 1: no refusal: {:?}",
        plan.modules_skipped
    );
    // Worker 1 retires; worker 2 reoccupies its exact semantic generation.
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("worker 1 exit must not refuse: {error}"));
    plan.revivable.clone_from(&plan.retired_keys);
    let identities = BTreeMap::from([(PinnedObjectId(102), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&worker(102)),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "worker 2: merge tickets the cross-ID exact return"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("worker 2 arrival must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68, "worker 2");
    assert!(
        delta.new.iter().all(|slot| (slot.index as usize) < 136),
        "worker 2 reoccupies the semantic generation: {:?}",
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>()
    );
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
        "worker 2 stays semantic"
    );
    assert_eq!(plan.slots.len(), 136, "worker 2");
    assert!(
        plan.modules_skipped.is_empty(),
        "worker 2: no refusal: {:?}",
        plan.modules_skipped
    );
    assert!(
        plan.aggregate_owners
            .iter()
            .all(|owner| !matches!(owner, AggregateOwner::Ambiguous)),
        "no cell latches ambiguous: {:?}",
        plan.aggregate_owners
    );
    for slot in &plan.slots {
        assert!(
            !slot.semantic_ambiguous,
            "slot {} reports no ambiguity",
            slot.index
        );
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// I-B (tier-3 review of port3 fix1, rv1 m2): after a fallback whole
/// refusal, a surviving sole-owner cell reads sole-owned again. The
/// provider's 60 cells are shared with a forwarder in the snapshot;
/// the extension needs 110 cells with 100 free, so the fallback
/// refuses the forwarder whole and strips its ids — and must
/// recompute the survivors' owners from their remaining module ids
/// instead of copying the shared-cell ambiguity forward.
#[test]
fn fallback_shed_recomputes_surviving_owners_after_a_whole_refusal() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler, old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 2012, "100 lifetime slots free");
    let provider = provider_with_tables(60, "/opt/p.so", 1, 60, true);
    let mut forwarding = provider_with_tables(61, "/opt/f.so", 2, 50, true);
    let targets: Vec<(&'static str, u32, u64)> =
        (0..60u64).map(|index| ("C_Sign", 60, index * 8)).collect();
    replace_table_targets(&mut forwarding, 1, &targets);
    // Fresh snapshot: 110 slots fit on their own; only the lifetime
    // prior makes the 110-addition extension overflow by 10.
    let rebuilt = scoped_plan(&[provider, forwarding], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 110);
    assert!(
        rebuilt
            .slots
            .iter()
            .filter(|slot| slot.module_ids.len() == 2)
            .count()
            == 60,
        "the provider cells are shared with the forwarder"
    );
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the surviving provider must admit, not abort: {error}"));
    let refused = refusal_of(&plan, "/opt/f.so").expect("F is a counted refusal");
    let kinds: Vec<RefusalKind> = plan
        .refused_modules_typed()
        .filter(|(object, _, _)| *object == PinnedObjectId(61))
        .map(|(_, _, kind)| kind)
        .collect();
    assert_eq!(kinds, [RefusalKind::CapacityWhole]);
    assert_eq!(
        whole_refusal_needed_count(&refused.reason),
        Some(110),
        "the refusal counts the forwarder demand: {}",
        refused.reason
    );
    assert_eq!(
        slots_of(&plan, 60),
        60,
        "the surviving provider keeps its cells"
    );
    let module = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(60))
        .expect("the surviving provider stays admitted")
        .id;
    for slot in plan
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60))
    {
        assert_eq!(
            slot.module_ids,
            [module],
            "cell {} is sole-owned after the shed",
            slot.index
        );
        assert_eq!(
            plan.module_of_slot(slot.index),
            Some(module),
            "cell {} reads sole-owned, not ambiguous",
            slot.index
        );
    }
    assert_eq!(
        plan.module_ambiguous, 0,
        "no surviving cell latches ambiguity"
    );
    assert_eq!(plan.active_slot_count(), 60);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// m-c (tier-3 review of port3 fix2): after a fallback whole
/// refusal, a surviving sole-owner cell with unaliased names sheds
/// the ambiguity the shed removed with the co-owner. The shared
/// snapshot cells carry the mark (unauthorized scan tables, so
/// every reader refuses on authorization first — the stale mark is
/// unobservable there); the shed clears it alongside the owner
/// recompute instead of leaving it stale.
#[test]
fn fallback_shed_clears_ambiguity_on_single_owner_unaliased_cells() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler, old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 2012, "100 lifetime slots free");
    let provider = provider_with_tables(60, "/opt/p.so", 1, 60, true);
    let mut forwarding = provider_with_tables(61, "/opt/f.so", 2, 50, true);
    let targets: Vec<(&'static str, u32, u64)> =
        (0..60u64).map(|index| ("C_Sign", 60, index * 8)).collect();
    replace_table_targets(&mut forwarding, 1, &targets);
    let rebuilt = scoped_plan(&[provider, forwarding], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 110);
    let shared: Vec<_> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.module_ids.len() == 2)
        .collect();
    assert_eq!(
        shared.len(),
        60,
        "the provider cells are shared with the forwarder"
    );
    for slot in &shared {
        assert!(
            slot.semantic_ambiguous,
            "cell {} carries the shared mark",
            slot.index
        );
        assert!(!slot.aliased, "cell {} names one function", slot.index);
        assert_eq!(slot.names, ["C_Sign"]);
    }
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the surviving provider must admit, not abort: {error}"));
    let kinds: Vec<RefusalKind> = plan
        .refused_modules_typed()
        .filter(|(object, _, _)| *object == PinnedObjectId(61))
        .map(|(_, _, kind)| kind)
        .collect();
    assert_eq!(kinds, [RefusalKind::CapacityWhole]);
    let module = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(60))
        .expect("the surviving provider stays admitted")
        .id;
    let survivors: Vec<_> = plan
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60))
        .collect();
    assert_eq!(
        survivors.len(),
        60,
        "the surviving provider keeps its cells"
    );
    for slot in &survivors {
        assert_eq!(
            slot.module_ids,
            [module],
            "cell {} is sole-owned after the shed",
            slot.index
        );
        assert_eq!(
            plan.module_of_slot(slot.index),
            Some(module),
            "cell {} reads sole-owned, not ambiguous",
            slot.index
        );
        assert!(!slot.aliased, "cell {} names one function", slot.index);
        assert!(
            !slot.semantic_ambiguous,
            "cell {} sheds the removed sharing's mark",
            slot.index
        );
    }
    assert_eq!(
        plan.module_ambiguous, 0,
        "no surviving cell latches ambiguity"
    );
    assert_eq!(plan.active_slot_count(), 60);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}
