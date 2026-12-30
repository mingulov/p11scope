
#[test]
fn counter_consumption_refuses_invalid_extents_without_mutation() {
    for policy in [AdmissionPolicy::detailed(), inventory_policy(8)] {
        let mut plan =
            AttachPlan::from_slots_with_policy(counter_history_plan(2).slots, policy).unwrap();
        let before = plan.clone();
        assert_eq!(
            plan.consume_counter_extent(0, 2),
            Err(CounterHistoryError::Policy)
        );
        assert_eq!(plan, before);
    }

    let initial = counter_history_plan(2);
    for (first, end, expected) in [
        (0, 0, CounterHistoryError::Extent),
        (0, 1, CounterHistoryError::Extent),
        (0, 3, CounterHistoryError::Extent),
        (1, 2, CounterHistoryError::Frontier),
        (0, u32::MAX, CounterHistoryError::Extent),
    ] {
        let mut plan = initial.clone();
        assert_eq!(plan.consume_counter_extent(first, end), Err(expected));
        assert_eq!(
            plan, initial,
            "refused extent [{first},{end}) mutates nothing"
        );
    }
    let mut sparse = initial.clone();
    sparse.slots[1].index = 7;
    let mut inactive = initial.clone();
    inactive.deactivate(1);
    for mut plan in [sparse, inactive] {
        let before = plan.clone();
        assert_eq!(
            plan.consume_counter_extent(0, 2),
            Err(CounterHistoryError::Topology)
        );
        assert_eq!(plan, before);
    }

    let mut history = initial;
    history.consume_counter_extent(0, 2).unwrap();
    let before = history.clone();
    assert_eq!(
        history.consume_counter_extent(0, 2),
        Err(CounterHistoryError::Frontier)
    );
    assert_eq!(
        history, before,
        "consumption cannot replay or refund an extent"
    );

    // Make an otherwise consistent short plan: only its consumed floor is wrong.
    let mut truncated = history.clone();
    truncated.slots.truncate(1);
    truncated.aggregate_owners.truncate(1);
    truncated.slot_by_key.retain(|_, position| *position < 1);
    assert!(truncated.validate_slot_index().is_err());
    let mut changed_policy = history;
    changed_policy.admission_policy = AdmissionPolicy::detailed();
    assert!(changed_policy.validate_slot_index().is_err());
}

#[test]
fn counter_consumption_preserves_inactive_published_positions() {
    let mut history = counter_history_plan(2);
    history.consume_counter_extent(0, 2).unwrap();
    let consumed = history.clone();
    assert_eq!(
        consumed.counter_consumed_end(),
        2,
        "clone retains consumption"
    );
    let before = history.clone();
    assert!(
        history
            .attested_subset(&BTreeSet::from([PinnedObjectId(7)]), &BTreeSet::new())
            .is_err(),
        "a consumed plan cannot become a fresh renumbered subset"
    );
    assert_eq!(history, before);

    let delta = history.extend_exact(counter_history_plan(3)).unwrap();
    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, 2);
    assert_eq!(history.counter_consumed_end(), 2);
    assert_eq!(history.slots[..2], consumed.slots);
    history.consume_counter_extent(2, 3).unwrap();

    // Publication belongs to the directory. A consumed row may already
    // be published; inactivity cannot erase its original identity/owner.
    let old = history.slots[1].clone();
    history.deactivate(1);
    let mapping = history.excise_unlinked_tail_cells(0, &BTreeSet::from([1]));
    assert_eq!(mapping, [0, 1, 2]);
    assert_eq!(history.slots[1], old);
    assert_eq!(history.module_of_slot(1), Some(ModuleId(0)));
    assert_eq!(history.active_module_of_slot(1), None);
    assert!(!history.is_active(1));
    assert_eq!(history.counter_consumed_end(), 3);
    assert_eq!(consumed.counter_consumed_end(), 2, "clone is independent");
    assert!(history.validate_slot_index().is_ok());
}

#[test]
fn unconsumed_policies_preserve_tail_cleanup() {
    for policy in [
        AdmissionPolicy::detailed(),
        inventory_policy(8),
        counters_policy(8),
    ] {
        let fixture = counter_history_plan(3);
        let mut initial = AttachPlan::from_slots_with_policy(fixture.slots, policy).unwrap();
        initial.modules = fixture.modules;
        assert_eq!(initial.counter_consumed_end(), 0);

        let mut withdrawn = initial.clone();
        withdrawn.deactivate(1);
        withdrawn.deactivate(2);
        withdrawn.withdraw_unlinked_additions(1);
        assert_eq!(withdrawn.slots, initial.slots[..1]);
        assert_eq!(withdrawn.counter_consumed_end(), 0);
        assert!(withdrawn.validate_slot_index().is_ok());

        let mut compacted = initial.clone();
        compacted.deactivate(1);
        assert_eq!(
            compacted.excise_unlinked_tail_cells(1, &BTreeSet::from([0, 1, 99])),
            [0, u32::MAX, 1]
        );
        assert_eq!(compacted.slots[0], initial.slots[0]);
        assert_eq!(compacted.slots[1].index, 1);
        assert_eq!(
            AttachKey::of(&compacted.slots[1]),
            AttachKey::of(&initial.slots[2])
        );
        assert_eq!(compacted.counter_consumed_end(), 0);
        assert!(compacted.validate_slot_index().is_ok());

        let mut active_tail = initial.clone();
        active_tail.deactivate(1);
        let before = active_tail.clone();
        active_tail.withdraw_unlinked_additions(1);
        assert_eq!(
            active_tail, before,
            "active tail cells still prevent withdrawal"
        );

        let subset = initial
            .attested_subset(&BTreeSet::from([PinnedObjectId(7)]), &BTreeSet::new())
            .unwrap();
        assert_eq!(subset.slots, initial.slots);
        assert_eq!(subset.counter_consumed_end(), 0);
    }
    let default = AttachPlan::from_slots(counter_history_plan(1).slots);
    assert_eq!(default.admission_policy(), AdmissionPolicy::detailed());
    assert_eq!(default.counter_consumed_end(), 0);
}

#[test]
fn counters_admits_a_complete_union_and_refuses_a_module_whole() {
    let sources: Vec<_> = (0..3)
        .map(|index| {
            scanned_with(
                ObjectKey {
                    device: TEST_OBJECT.device,
                    inode: TEST_OBJECT.inode + index,
                },
                &format!("/opt/counter-{index}.so"),
                (0..4).map(|n| n * 8),
            )
        })
        .collect();
    let plan = build_from_test_sources_with_policy(&sources, &[], counters_policy(12));
    assert_eq!(plan.slots.len(), 12);
    assert!(plan.modules_skipped.is_empty());
    assert_eq!(plan.admission_policy(), counters_policy(12));
    assert!(plan.slots.iter().all(|slot| slot.descriptor_index == 0
        && slot.semantics == SlotSemantics::COUNT_ONLY
        && !slot.semantic_authorized));
    assert!(plan.validate_slot_index().is_ok());

    let refused = build_from_test_sources_with_policy(&sources, &[], counters_policy(4));
    assert_eq!(refused.slots.len(), 4);
    assert_eq!(refused.modules_skipped.len(), 2);
    assert!(
        refused
            .slots
            .iter()
            .all(|slot| slot.object == refused.slots[0].object)
    );
    assert!(
        refused
            .modules_skipped
            .iter()
            .all(|skip| skip.reason.contains("counter endpoints"))
    );
    let none = build_from_test_sources_with_policy(&sources[..1], &[], counters_policy(3));
    assert!(
        none.slots.is_empty(),
        "a refused provider leaves no partial union"
    );
    assert!(none.modules.is_empty());
    assert_eq!(none.modules_skipped.len(), 1);

    let all_tables = build_from_test_sources_with_policy(
        &[scanned_with_heuristic_tables(64)],
        &[],
        counters_policy(64),
    );
    assert_eq!(all_tables.slots.len(), 64);
    assert_eq!(all_tables.uncorroborated_candidates, 0);
    let past_legacy_slots = build_from_test_sources_with_policy(
        &[scanned_with(
            TEST_OBJECT,
            "/opt/counter-large.so",
            (0..513).map(|index| index * 8),
        )],
        &[],
        counters_policy(513),
    );
    assert_eq!(past_legacy_slots.slots.len(), 513);
    assert_eq!(past_legacy_slots.slots[512].index, 512);
    assert!(past_legacy_slots.modules_skipped.is_empty());

    let rebuilt = refused.rebuild_from_sources(&sources, &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.admission_policy(), counters_policy(4));
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let error = AttachPlan::from_slots_with_policy(
        vec![exact_slot(
            0,
            PinnedObjectId(7),
            0x10,
            descriptor,
            vec![ModuleId(0)],
        )],
        counters_policy(1),
    )
    .unwrap_err();
    assert!(
        error.contains("counter") && error.contains("count-only"),
        "{error}"
    );

    // These are the existing runtime factories. An absent explicit
    // counter admission request keeps their previous policy selection.
    let detailed = build_from_reconciled_modules(&sources);
    assert_eq!(detailed.admission_policy(), AdmissionPolicy::detailed());
    let inventory = build_from_test_sources_with_policy(&sources, &[], inventory_policy(12));
    assert_eq!(inventory.admission_policy(), inventory_policy(12));
    assert_eq!(inventory.slots.len(), 12);
}

#[test]
fn counter_growth_preserves_allocated_positions_and_refuses_whole_module() {
    let aliased = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Verify", 0x10)]);
    let mut other_inode = manifest_with(vec![resolved("C_Sign", 0x10)]);
    assert_eq!(
        aliased.provenance_objects[0].identity.sha256,
        other_inode.provenance_objects[0].identity.sha256
    );
    other_inode.provenance_objects[0].inode = 99;
    let initial =
        build_from_test_sources_with_policy(&[], &[aliased, other_inode], counters_policy(3));
    assert_eq!(
        initial.slots.len(),
        2,
        "equal bytes do not merge different physical objects"
    );
    assert_eq!(
        initial
            .slots
            .iter()
            .map(AttachKey::of)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            AttachKey {
                object: PinnedObjectId(42),
                file_offset: 0x10
            },
            AttachKey {
                object: PinnedObjectId(99),
                file_offset: 0x10
            },
        ])
    );
    let alias = initial
        .slots
        .iter()
        .find(|slot| slot.object == PinnedObjectId(42))
        .unwrap();
    assert_eq!(alias.names, ["C_Sign", "C_Verify"]);
    assert!(alias.aliased);
    let prefix: Vec<_> = initial
        .slots
        .iter()
        .map(|slot| (slot.index, AttachKey::of(slot)))
        .collect();
    let mut plan = initial.clone();
    let surviving = counters_plan(vec![initial.slots[0].clone()], initial.modules.clone(), 3);
    let retired = plan.extend_exact(surviving).unwrap();
    assert_eq!(retired.retire.len(), 1);
    assert_eq!(retired.retire[0].index, 1);
    assert!(!plan.is_active(1));
    let appended = plan.extend_exact(initial.clone()).unwrap();
    assert_eq!(appended.new.len(), 1);
    assert_eq!(appended.new[0].index, 2);
    assert_eq!(AttachKey::of(&appended.new[0]), prefix[1].1);
    assert!(!plan.is_active(1));
    assert!(plan.is_active(2));
    assert_eq!(
        plan.slots[..2]
            .iter()
            .map(|slot| (slot.index, AttachKey::of(slot)))
            .collect::<Vec<_>>(),
        prefix
    );

    let mut one_more = initial.slots.clone();
    one_more.push(exact_slot(
        2,
        initial.slots[0].object,
        0x1000,
        0,
        initial.slots[0].module_ids.clone(),
    ));
    let candidate = counters_plan(one_more, initial.modules.clone(), 3);
    let before = plan.clone();
    let error = plan.extend_exact(candidate).unwrap_err();
    assert!(error.contains("counter endpoints"), "{error}");
    assert_eq!(plan, before, "retired IDs cannot fund a partial extension");
    for policy in [
        counters_policy(4),
        AdmissionPolicy::detailed(),
        inventory_policy(3),
    ] {
        let mut mismatch =
            AttachPlan::from_slots_with_policy(initial.slots.clone(), policy).unwrap();
        mismatch.modules = initial.modules.clone();
        let error = plan.extend_exact(mismatch).unwrap_err();
        assert!(error.contains("admission policy"), "{error}");
        assert_eq!(plan, before, "policy/budget mismatch must precede mutation");
    }
}

#[test]
fn selection_table_capacity_refusal_names_the_counters_resource() {
    let object = PinnedObjectId(7);
    let allocated = counters_plan(
        vec![exact_slot(0, object, 0x10, 0, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
        2,
    );
    let mut rebuilt = counters_plan(vec![], allocated.modules.clone(), 2);
    rebuilt
        .add_selection_table(
            &allocated,
            ModuleId(0),
            [selection_target(object, 0x20, "C_Encrypt")],
        )
        .unwrap();
    assert_eq!(rebuilt.slots.len(), 1);
    assert_eq!(rebuilt.slots[0].descriptor_index, 0);
    assert_eq!(rebuilt.slots[0].semantics, SlotSemantics::COUNT_ONLY);
    assert!(!rebuilt.slots[0].semantic_authorized);
    let before = rebuilt.clone();
    let error = rebuilt
        .add_selection_table(
            &allocated,
            ModuleId(0),
            [selection_target(object, 0x30, "C_Decrypt")],
        )
        .unwrap_err();
    assert!(
        error.contains("selection table needs 1 more of the 2 counter endpoints"),
        "{error}"
    );
    assert_eq!(rebuilt, before, "a refused table leaves no prefix");
}

#[test]
fn inventory_admits_all_sixty_four_heuristic_tables_while_detailed_admits_published_only() {
    let scanned = provider_with_tables(92, "/opt/heuristic.so", 64, 103, false);
    let other = provider_with_tables(93, "/opt/other.so", 1, 68, false);

    // Route A: Detailed admits only published tables (none here), so
    // the layer takes no slots beside the provider; Inventory admits
    // whole under its complete-union rule.
    let detailed = build_from_reconciled_modules(&[scanned.clone(), other]);
    assert_eq!(detailed.admission_policy(), AdmissionPolicy::detailed());
    assert_eq!(slots_of(&detailed, 93), 68, "provider admitted first");
    assert_eq!(slots_of(&detailed, 92), 0, "published-only takes no slots");
    assert_eq!(detailed.modules_skipped.len(), 1);
    assert!(
        is_closure_awaiting_publication(&detailed.modules_skipped[0].reason),
        "{:?}",
        detailed.modules_skipped[0]
    );

    let inventory = build_from_test_sources_with_policy(
        std::slice::from_ref(&scanned),
        &[],
        inventory_policy(64 * 103),
    );
    assert_eq!(inventory.slots.len(), 64 * 103);
    assert_eq!(inventory.uncorroborated_candidates, 0);
    assert!(inventory.slots.iter().all(|slot| slot.descriptor_index == 0
        && slot.semantics == SlotSemantics::COUNT_ONLY
        && !slot.semantic_authorized));
    assert!(
        inventory
            .slots
            .iter()
            .any(|slot| slot.file_offset == (64 * 103 - 1) * 8),
        "the endpoint in the last heuristic table is admitted"
    );
}

#[test]
fn inventory_checked_constructor_rejects_invalid_indices_and_duplicate_targets() {
    let object = PinnedObjectId(7);
    let non_dense = vec![exact_slot(1, object, 0x10, 0, vec![ModuleId(0)])];
    assert!(AttachPlan::from_slots_with_policy(non_dense, inventory_policy(2)).is_err());

    let duplicate = vec![
        exact_slot(0, object, 0x10, 0, vec![ModuleId(0)]),
        exact_slot(1, object, 0x10, 0, vec![ModuleId(0)]),
    ];
    assert!(AttachPlan::from_slots_with_policy(duplicate, inventory_policy(2)).is_err());
}

#[test]
fn inventory_multi_provider_rebuild_crosses_512_without_duplicate_view_allocations() {
    let sources: Vec<_> = (0..9)
        .map(|index| {
            let key = ObjectKey {
                device: TEST_OBJECT.device,
                inode: TEST_OBJECT.inode + index,
            };
            scanned_with(
                key,
                &format!("/opt/provider-{index}.so"),
                (0..64).map(|n| n * 8),
            )
        })
        .collect();
    let policy = inventory_policy(576);
    let mut plan = build_from_test_sources_with_policy(&sources[..8], &[], policy);
    assert_eq!(plan.slots.len(), 512);

    let mut duplicate_views = sources.clone();
    for source in &sources {
        let mut another_view = source.clone();
        another_view.scanned.view = ProcessViewId::for_test(1);
        duplicate_views.push(another_view);
    }
    let rebuilt = plan.rebuild_from_sources(&duplicate_views, &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.slots.len(), 576);
    assert!(rebuilt.modules_skipped.is_empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 64);
    assert_eq!(plan.slots.len(), 576);
    assert!(plan.is_active(575));
    assert!(delta.retire.is_empty());

    let refused = build_from_test_sources_with_policy(&sources, &[], inventory_policy(575));
    assert_eq!(
        refused.slots.len(),
        512,
        "the ninth provider is refused whole"
    );
    assert_eq!(refused.modules_skipped.len(), 1);
    assert!(
        refused
            .slots
            .iter()
            .all(|slot| slot.object != sources[8].object)
    );

    let mut expanded = sources.clone();
    expanded[8] = scanned_with(
        sources[8].scanned.key,
        "/opt/provider-8.so",
        (0..65).map(|n| n * 8),
    );
    let rebuilt = plan.rebuild_from_sources(&expanded, &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert_eq!(rebuilt.modules_skipped[0].subject, "/opt/provider-8.so");
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 1 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    // The over-budget provider was already admitted: it keeps its 64
    // endpoints and leaves no new prefix (G-03).
    assert_eq!(
        rebuilt.slots.len(),
        576,
        "an over-budget admitted provider keeps its endpoints and adds no prefix"
    );
    assert!(
        rebuilt
            .slots
            .iter()
            .all(|slot| slot.object != sources[8].object || slot.file_offset < 64 * 8),
        "no endpoint of the growth is admitted"
    );
    assert_eq!(
        plan.slots.len(),
        576,
        "building a snapshot does not mutate allocations"
    );
    // A capacity refusal is neither an unload nor quiescence evidence:
    // applying the refused snapshot retires no old probe and allocates
    // nothing.
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.active_slot_count(), 576);
}

#[test]
fn inventory_selection_overlaps_and_deduplicates_beyond_512() {
    let object = PinnedObjectId(7);
    let slots = (0..513)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![ModuleId(0)]))
        .collect();
    let mut allocated = inventory_plan(slots, vec![exact_module(0, object)], 514);
    let mut selection = allocated.clone();
    selection
        .add_selection_table(
            &allocated,
            ModuleId(0),
            [
                selection_target(object, 0, "C_Sign"),
                selection_target(object, 0x10000, "C_Encrypt"),
                selection_target(object, 0x10000, "C_Decrypt"),
            ],
        )
        .unwrap();
    assert_eq!(selection.slots.len(), 514);
    let delta = allocated.extend_exact(selection).unwrap();
    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, 513);
    assert_eq!(delta.new[0].names, ["C_Decrypt", "C_Encrypt"]);
    assert!(delta.new[0].aliased);
    assert_eq!(delta.new[0].semantics, SlotSemantics::COUNT_ONLY);
}

#[test]
fn inventory_unequal_budgets_reject_extension_and_selection_without_mutation() {
    let object = PinnedObjectId(7);
    let slots = vec![exact_slot(0, object, 0x10, 0, vec![ModuleId(0)])];
    let mut accepted = inventory_plan(slots.clone(), vec![exact_module(0, object)], 513);
    let unequal = inventory_plan(slots, vec![exact_module(0, object)], 514);
    let before = accepted.clone();
    assert!(accepted.extend_exact(unequal.clone()).is_err());
    assert_eq!(accepted, before);
    assert!(
        accepted
            .add_selection_table(
                &unequal,
                ModuleId(0),
                [selection_target(object, 0x20, "C_Encrypt")],
            )
            .is_err()
    );
    assert_eq!(accepted, before);
}

#[test]
fn inventory_admission_rejects_slot_count_overflow() {
    let policy = inventory_policy(1);

    assert!(policy.checked_required(usize::MAX, 1).is_err());
}

#[test]
fn inventory_unions_published_heuristic_forwarded_aliased_and_distinct_equal_bytes() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let mut scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    scanned.scanned.tables[0].live_return = true;
    let forwarded_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 77,
    };
    scanned.scanned.tables[0].entries.push(ScannedEntry {
        name: "C_Encrypt",
        object: forwarded_key,
        object_path: "/opt/forwarded.so".into(),
        file_offset: 0x20,
    });
    scanned.entry_objects[0].push(PinnedObjectId(77));
    scanned.forward_verified[0].push(false);
    scanned.scanned.tables.push(ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Decrypt",
            object: TEST_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x30,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x9000,
        file_offset: Some(0x1000),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    });
    scanned.entry_objects.push(vec![scanned.object]);
    scanned.forward_verified.push(vec![false]);

    let aliased = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Verify", 0x10)]);
    let mut equal_bytes_other_object = manifest_with(vec![resolved("C_Sign", 0x10)]);
    equal_bytes_other_object.provenance_objects[0].inode = 99;

    let plan = build_from_test_sources_with_policy(
        &[scanned],
        &[aliased, equal_bytes_other_object],
        inventory_policy(4),
    );
    let keys: BTreeSet<_> = plan.slots.iter().map(AttachKey::of).collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            AttachKey {
                object: PinnedObjectId(42),
                file_offset: 0x10,
            },
            AttachKey {
                object: PinnedObjectId(42),
                file_offset: 0x30,
            },
            AttachKey {
                object: PinnedObjectId(77),
                file_offset: 0x20,
            },
            AttachKey {
                object: PinnedObjectId(99),
                file_offset: 0x10,
            },
        ])
    );
    let alias = plan
        .slots
        .iter()
        .find(|slot| slot.object == PinnedObjectId(42) && slot.file_offset == 0x10)
        .unwrap();
    assert_eq!(alias.names, ["C_Sign", "C_Verify"]);
    assert!(alias.aliased);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantics == SlotSemantics::COUNT_ONLY)
    );
}

#[test]
fn inventory_initial_admission_is_exact_at_budget_and_refuses_one_over_whole() {
    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0, 8, 16]);
    let exact = build_from_test_sources_with_policy(
        std::slice::from_ref(&scanned),
        &[],
        inventory_policy(3),
    );
    assert_eq!(exact.slots.len(), 3);
    assert!(exact.modules_skipped.is_empty());

    let over = build_from_test_sources_with_policy(&[scanned], &[], inventory_policy(2));
    assert!(over.slots.is_empty(), "a refused module leaves no prefix");
    assert!(over.modules.is_empty());
    assert_eq!(over.modules_skipped.len(), 1);
    assert!(over.modules_skipped[0].reason.contains("only 2"));
}

#[test]
fn inventory_budget_is_carried_through_bootstrap_rebuild_selection_and_extension() {
    let object = PinnedObjectId(7);
    let mut bootstrap = inventory_plan(vec![], vec![exact_module(0, object)], 1);
    bootstrap
        .add_provisional_getter(ProvisionalGetter {
            name: "C_GetFunctionList",
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap();
    assert!(
        bootstrap
            .add_provisional_getter(ProvisionalGetter {
                name: "C_GetFunctionList",
                module: ModuleId(0),
                object,
                object_path: "/opt/p11.so".into(),
                file_offset: 0x20,
            })
            .is_err()
    );

    let mut committed = inventory_plan(
        vec![exact_slot(0, object, 0x10, 0, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
        3,
    );
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(object.0),
    };
    let rebuilt = committed.rebuild_from_sources(
        &[scanned_with(key, "/opt/p11.so", [0x10, 0x20, 0x30])],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(rebuilt.admission_policy(), inventory_policy(3));
    let delta = committed.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 2);
    assert_eq!(committed.slots.len(), 3);

    let mut selection = committed.clone();
    let before = selection.clone();
    assert!(
        selection
            .add_selection_table(
                &committed,
                ModuleId(0),
                [selection_target(object, 0x40, "C_Encrypt")],
            )
            .is_err()
    );
    assert_eq!(selection, before, "selection refusal is atomic");

    let detailed = exact_plan(
        vec![exact_slot(0, object, 0x10, 0, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let before = committed.clone();
    assert!(committed.extend_exact(detailed).is_err());
    assert_eq!(committed, before, "mode policy cannot change in extension");
}

#[test]
fn inventory_retirement_never_reuses_ids_or_refunds_lifetime_budget() {
    let object = PinnedObjectId(7);
    let slots = vec![
        exact_slot(0, object, 0x10, 0, vec![ModuleId(0)]),
        exact_slot(1, object, 0x20, 0, vec![ModuleId(0)]),
    ];
    let mut plan = inventory_plan(slots, vec![exact_module(0, object)], 3);
    let surviving = inventory_plan(
        vec![exact_slot(0, object, 0x10, 0, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
        3,
    );
    plan.extend_exact(surviving).unwrap();
    assert!(!plan.is_active(1));

    let reappeared = inventory_plan(
        vec![
            exact_slot(0, object, 0x10, 0, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, 0, vec![ModuleId(0)]),
        ],
        vec![exact_module(0, object)],
        3,
    );
    let delta = plan.extend_exact(reappeared).unwrap();
    assert_eq!(delta.new[0].index, 2);
    assert!(!plan.is_active(1));

    let one_more = inventory_plan(
        vec![
            exact_slot(0, object, 0x10, 0, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, 0, vec![ModuleId(0)]),
            exact_slot(2, object, 0x30, 0, vec![ModuleId(0)]),
        ],
        vec![exact_module(0, object)],
        3,
    );
    let before = plan.clone();
    assert!(plan.extend_exact(one_more).is_err());
    assert_eq!(plan, before, "retirement does not refund an endpoint id");
}

/// A provider object publishing `tables` distinct function tables of
/// `entries` endpoints each, every endpoint inside the object itself.
/// `live_return` corroborates every table (a live `C_GetFunctionList`
/// return), which makes the module a corroborated provider.
fn provider_with_tables(
    inode: u32,
    path: &str,
    tables: usize,
    entries: usize,
    live_return: bool,
) -> ReconciledModule {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let key = scanned_key(PinnedObjectId(inode));
    let mut module = scanned_with(key, path, []);
    let object = module.object;
    module.scanned.tables = (0..tables)
        .map(|table| ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: (0..entries)
                .map(|entry| ScannedEntry {
                    name: "C_Sign",
                    object: key,
                    object_path: path.into(),
                    file_offset: ((table * entries + entry) * 8) as u64,
                })
                .collect(),
            null_entries: vec![],
            unpinned: vec![],
            address: 0x10_0000 + table as u64 * 0x1000,
            file_offset: Some(table as u64 * 0x1000),
            live_return,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    module.entry_objects = vec![vec![object; entries]; tables];
    module.forward_verified = vec![vec![false; entries]; tables];
    module
}

fn test_identity(ino: u64, sha: &str) -> TargetObject {
    TargetObject {
        dev: (8, 1),
        ino,
        identity: crate::discovery::identity::KernelFileIdentity::scripted(8, 1, ino),
        sha256: Some(sha.into()),
    }
}

fn scoped_plan(modules: &[ReconciledModule], scope: AdmissionScope) -> AttachPlan {
    build_from_sources_scoped(modules, &[], &PinnedObjects::empty(), false, scope, false)
}

fn scoped_plan_with_counter_hint(
    modules: &[ReconciledModule],
    scope: AdmissionScope,
) -> AttachPlan {
    build_from_sources_scoped(modules, &[], &PinnedObjects::empty(), false, scope, true)
}

fn slots_of(plan: &AttachPlan, inode: u32) -> usize {
    plan.slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(inode))
        .count()
}

fn refusal_of<'a>(plan: &'a AttachPlan, path: &str) -> Option<&'a Skipped> {
    plan.modules_skipped
        .iter()
        .find(|skipped| skipped.subject == path)
}

/// Named-closure prefix width in tables: reserve-capped leading
/// templates, at most the per-object table cap.
fn named_closure_prefix_tables() -> usize {
    ((MAX_SLOTS as usize - shared_scope_reserve(MAX_SLOTS as usize)) / 103)
        .min(MAX_TABLES_PER_OBJECT)
}

fn replace_table_targets(
    module: &mut ReconciledModule,
    table: usize,
    targets: &[(&'static str, u32, u64)],
) {
    module.scanned.tables[table].entries = targets
        .iter()
        .map(
            |&(name, object, file_offset)| crate::discovery::scan::ScannedEntry {
                name,
                object: scanned_key(PinnedObjectId(object)),
                object_path: if PinnedObjectId(object) == module.object {
                    module.scanned.path.clone()
                } else {
                    format!("/opt/obj{object}.so")
                },
                file_offset,
            },
        )
        .collect();
    module.entry_objects[table] = targets
        .iter()
        .map(|&(_, object, _)| PinnedObjectId(object))
        .collect();
    module.forward_verified[table] = vec![false; targets.len()];
}
