
#[test]
fn provisional_get_function_list_refuses_capacity() {
    let object = PinnedObjectId(7);
    let slots = (0..MAX_SLOTS)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![ModuleId(0)]))
        .collect();
    let mut plan = exact_plan(slots, vec![exact_module(0, object)]);

    let error = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10000,
        })
        .unwrap_err();

    assert!(error.contains(&MAX_SLOTS.to_string()), "{error}");
    assert!(plan.provisional_get_function_list.is_empty());
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
}

#[test]
fn provisional_index_validation_rejects_stale_retired_and_mismatched_entries() {
    let object = PinnedObjectId(7);
    let key = AttachKey {
        object,
        file_offset: 0x10,
    };

    let mut stale = provisional_plan(object);
    stale.provisional_get_function_list.insert(key, object);
    assert!(stale.validate_slot_index().is_err());

    let mut retired = provisional_plan(object);
    let seeded = retired
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();
    retired.deactivate(seeded.index);
    retired.provisional_get_function_list.insert(key, object);
    assert!(retired.validate_slot_index().is_err());

    let mut mismatched = provisional_plan(object);
    mismatched
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap();
    mismatched
        .provisional_get_function_list
        .insert(key, PinnedObjectId(8));
    assert!(mismatched.validate_slot_index().is_err());

    let mut unowned = provisional_plan(object);
    unowned
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap();
    unowned.aggregate_owners[0] = AggregateOwner::Unowned;
    assert!(unowned.validate_slot_index().is_err());

    let mut wrong_owner = exact_plan(
        vec![],
        vec![exact_module(0, object), exact_module(1, PinnedObjectId(8))],
    );
    wrong_owner
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap();
    wrong_owner.aggregate_owners[0] = AggregateOwner::Sole(ModuleId(1));
    assert!(wrong_owner.validate_slot_index().is_err());
}

fn discovered_for_capacity(
    object: PinnedObjectId,
    path: &'static str,
    targets: impl IntoIterator<Item = (PinnedObjectId, u64)>,
) -> Discovered<'static> {
    let targets: Vec<_> = targets
        .into_iter()
        .map(|(object, file_offset)| Target {
            name: "C_Sign",
            object,
            object_path: "/proc/self/fd/target",
            file_offset,
            fork_safe: false,
            semantic_authorized: true,
            standard_layout_evidence: None,
            reproven_unfinished: false,
            name_authorized: true,
            unproven: None,
            table: None,
            ordinal: None,
            aliases: Vec::new(),
        })
        .collect();
    Discovered {
        object,
        key: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: u64::from(object.0),
        },
        path,
        module_named: false,
        source: "manifest",
        tables: vec![],
        interfaces: 0,
        surfaces: vec![],
        entries_seen: targets.len(),
        targets,
        skipped: vec![],
        table_notes: Vec::new(),
        scan_evidence: None,
    }
}

#[test]
fn extend_exact_keeps_initial_slots_and_indices_unchanged() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let initial = plan.clone();

    let delta = plan.extend_exact(initial.clone()).unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan, initial);
}

#[test]
fn retired_slot_keeps_its_aggregate_owner() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let frozen = plan.slots[0].clone();

    plan.extend_exact(exact_plan(vec![], vec![])).unwrap();

    assert!(!plan.is_active(0));
    assert_eq!(plan.active_module_of_slot(0), None);
    assert_eq!(plan.module_of_slot(0), Some(ModuleId(0)));
    assert_eq!(plan.slots[0], frozen);
}

#[test]
fn retiring_an_unpinned_target_keeps_latched_ambiguity_on_a_new_cell() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![
            exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, descriptor, vec![ModuleId(0), ModuleId(1)]),
        ],
        vec![exact_module(0, object)],
    );
    assert_eq!(plan.module_ambiguous, 1);

    // Nothing is pinned any more and no cell was accepted before this
    // candidate, so slot 0 loses its sole owner and slot 1 stays ambiguous.
    let retired = plan.retire_unpinned_targets(&PinnedObjects::empty(), 0);

    assert_eq!(retired.len(), 2);
    assert_eq!(plan.slots.len(), 2, "allocated cells are never given back");
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(plan.module_of_slot(1), None);
    assert!(plan.slot_is_module_ambiguous(1), "ambiguity stays sticky");
    assert_eq!(plan.module_ambiguous, 1);
    assert!(plan.modules.is_empty());
}

#[test]
fn a_new_active_owner_makes_the_aggregate_owner_permanently_ambiguous() {
    let first = PinnedObjectId(1);
    let second = PinnedObjectId(2);
    let target = PinnedObjectId(3);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, first)],
    );

    let delta = plan
        .extend_exact(exact_plan(
            vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(0)])],
            vec![exact_module(0, second)],
        ))
        .unwrap();

    assert_eq!(plan.active_module_of_slot(0), Some(ModuleId(1)));
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(plan.module_ambiguous, 1);
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert_eq!(delta.replace.len(), 1);

    plan.extend_exact(exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, second)],
    ))
    .unwrap();
    assert_eq!(plan.module_of_slot(0), None, "ambiguity is sticky");
}

#[test]
fn engine_assigned_module_id_survives_a_new_pinned_object() {
    let first = PinnedObjectId(1);
    let reloaded = PinnedObjectId(2);
    let target = PinnedObjectId(3);
    let stable = ModuleId(7);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![stable])],
        vec![exact_module(stable.0, first)],
    );

    let delta = plan
        .extend_exact_with_stable_module_ids(exact_plan(
            vec![exact_slot(0, target, 0x10, descriptor, vec![stable])],
            vec![exact_module(stable.0, reloaded)],
        ))
        .unwrap();

    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_module_of_slot(0), Some(stable));
    assert_eq!(plan.module_of_slot(0), Some(stable));
    assert_eq!(plan.modules[0].id, stable);
}

#[test]
fn an_unowned_aggregate_cell_cannot_be_retroactively_attributed() {
    let module = PinnedObjectId(1);
    let target = PinnedObjectId(2);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut unowned = exact_slot(0, target, 0x10, descriptor, vec![]);
    unowned.descriptor_index = 0;
    unowned.semantics = SlotSemantics::COUNT_ONLY;
    unowned.semantic_authorized = false;
    let mut plan = exact_plan(vec![unowned], vec![]);

    plan.extend_exact_with_stable_module_ids(exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(7)])],
        vec![exact_module(7, module)],
    ))
    .unwrap();

    assert_eq!(plan.module_of_slot(0), None);
    assert!(!plan.slot_is_module_ambiguous(0));
    assert_eq!(plan.slots[0].descriptor_index, 0);
}

#[test]
fn extend_exact_allocates_one_monotonic_slot_for_a_new_exact_target() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let rebuilt = exact_plan(
        vec![
            exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, descriptor, vec![ModuleId(0)]),
        ],
        vec![exact_module(0, object)],
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, 1);
    assert_eq!(
        p11scope_ebpf_common::attach_cookie(delta.new[0].index, delta.new[0].descriptor_index),
        (u64::from(descriptor) << 32) | 1
    );
    assert!(plan.is_active(1));
}

#[test]
fn extend_exact_merges_existing_metadata_without_another_attachment() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let mut rebuilt = plan.clone();
    rebuilt.slots[0].object_path = "/new/metadata-only-path.so".into();

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.slots[0].object_path, "/new/metadata-only-path.so");
}

#[test]
fn extend_exact_merges_agreeing_alias_metadata_without_changing_the_cookie() {
    let object = PinnedObjectId(1);
    let set_pin = crate::kinds::function_id("C_SetPIN").unwrap() + 1;
    let init_pin = crate::kinds::function_id("C_InitPIN").unwrap() + 1;
    let mut initial = exact_slot(0, object, 0x10, set_pin, vec![ModuleId(0)]);
    initial.names = vec!["C_SetPIN".into()];
    let mut plan = exact_plan(vec![initial], vec![exact_module(0, object)]);
    let mut rebuilt = exact_slot(0, object, 0x10, init_pin, vec![ModuleId(0)]);
    rebuilt.names = vec!["C_InitPIN".into(), "C_SetPIN".into()];
    rebuilt.aliased = true;

    let delta = plan
        .extend_exact(exact_plan(vec![rebuilt], vec![exact_module(0, object)]))
        .unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.slots[0].descriptor_index, set_pin);
    assert_eq!(plan.slots[0].names, ["C_InitPIN", "C_SetPIN"]);
}

#[test]
fn extend_exact_keeps_frozen_count_only_when_one_shared_owner_survives() {
    let first = PinnedObjectId(1);
    let surviving = PinnedObjectId(2);
    let target = PinnedObjectId(3);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut shared = exact_slot(0, target, 0x10, 0, vec![ModuleId(0), ModuleId(1)]);
    shared.names.push("C_SignRecover".into());
    shared.aliased = true;
    let mut plan = exact_plan(
        vec![shared],
        vec![exact_module(0, first), exact_module(1, surviving)],
    );
    let rebuilt = exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(1)])],
        vec![exact_module(1, surviving)],
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty());
    assert!(
        delta.replace.is_empty(),
        "the frozen cookie is not replaced"
    );
    assert!(delta.retire.is_empty());
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert_eq!(plan.slots[0].semantics, SlotSemantics::COUNT_ONLY);
    assert_eq!(plan.slots[0].module_ids, [ModuleId(1)]);
    assert_eq!(plan.slots[0].names, ["C_Sign", "C_SignRecover"]);
    assert!(plan.slots[0].aliased);
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(plan.module_ambiguous, 1);
}

#[test]
fn refused_shared_candidate_latches_only_the_current_exact_slot() {
    let first = PinnedObjectId(1);
    let second = PinnedObjectId(2);
    let target = PinnedObjectId(3);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, first)],
    );
    let original_slots = plan.slots.clone();
    let mut shared = exact_slot(0, target, 0x10, 0, vec![ModuleId(0), ModuleId(1)]);
    shared.semantic_ambiguous = true;
    let mut candidate = plan.clone();
    let delta = candidate
        .extend_exact(exact_plan(
            vec![shared],
            vec![exact_module(0, first), exact_module(1, second)],
        ))
        .unwrap();
    assert_eq!(delta.replace.len(), 1);

    assert!(plan.latch_ambiguity_from(&candidate));

    assert_eq!(plan.slots, original_slots, "candidate topology stays local");
    assert_eq!(plan.slots[0].descriptor_index, descriptor);
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(plan.module_ambiguous, 1);
    assert!(
        !plan.latch_ambiguity_from(&candidate),
        "the capture-lifetime loss fact is idempotent"
    );

    let sole_owner = exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, first)],
    );
    plan.extend_exact(sole_owner.clone()).unwrap();
    assert_eq!(plan.slots[0].descriptor_index, descriptor);
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(
        plan.effective_semantics(&plan.slots[0]),
        SlotSemantics::COUNT_ONLY
    );
    plan.extend_exact(sole_owner).unwrap();

    plan.extend_exact(candidate).unwrap();
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(plan.module_ambiguous, 1);
}

/// Named heuristic growth after retirement stays under the Detailed
/// reserve: with retired churn, allocated slots already exceed the open
/// ceiling, so heuristic fresh endpoints refuse honestly (protecting a
/// later exact table), instead of fitting one more prefix.
#[test]
fn extend_exact_refuses_heuristic_growth_after_retirement_under_reserve() {
    let old = PinnedObjectId(10);
    let old_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(old.0),
    };
    let mut plan = exact_plan(
        (0..MAX_SLOTS - 1)
            .map(|index| exact_slot(index, old, u64::from(index) * 8, 0, vec![ModuleId(0)]))
            .collect(),
        vec![exact_module(0, old)],
    );
    plan.extend_exact(exact_plan(
        (0..MAX_SLOTS - 12)
            .map(|index| exact_slot(index, old, u64::from(index) * 8, 0, vec![ModuleId(0)]))
            .collect(),
        vec![exact_module(0, old)],
    ))
    .unwrap();

    let crossing = PinnedObjectId(11);
    let later = PinnedObjectId(12);
    let pinned = PinnedObjects::empty();
    let rebuilt = plan.rebuild_from_sources(
        &[
            scanned_with(
                old_key,
                "/opt/old.so",
                (0..MAX_SLOTS - 12).map(|index| u64::from(index) * 8),
            ),
            scanned_with(
                ObjectKey {
                    device: Device { major: 8, minor: 1 },
                    inode: u64::from(crossing.0),
                },
                "/opt/crossing.so",
                [0x1000, 0x1008, 0x1010],
            ),
            scanned_with(
                ObjectKey {
                    device: Device { major: 8, minor: 1 },
                    inode: u64::from(later.0),
                },
                "/opt/later.so",
                [0x2000],
            ),
        ],
        &[],
        &pinned,
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert_eq!(delta.new.len(), 0);
    assert!(plan.slots.iter().all(|slot| slot.object != crossing));
    assert!(plan.slots.iter().all(|slot| slot.object != later));
    assert_eq!(
        plan.modules
            .iter()
            .map(|module| module.id)
            .collect::<Vec<_>>(),
        [ModuleId(0)]
    );
    assert_eq!(plan.modules_skipped.len(), 2);
    assert_eq!(plan.modules_skipped[0].subject, "/opt/crossing.so");
    assert_eq!(plan.modules_skipped[1].subject, "/opt/later.so");
}

/// Omission details with no holders and no remedies, for shape tests.
fn plain_omission(
    omitted: usize,
    capacity: usize,
    in_use: usize,
    retired: usize,
    kept: usize,
) -> GrowthOmission<'static> {
    GrowthOmission {
        omitted,
        capacity,
        in_use,
        retired,
        kept,
        policy: AdmissionPolicy::detailed(),
        holders: &[],
        provider_remedies: false,
        counter_hint: false,
    }
}

/// The omission record reads right in the singular and the plural, and
/// keeps the prefix `is_growth_omission` and its consumers key on.
#[test]
fn growth_omission_reason_counts_endpoints_in_singular_and_plural() {
    assert_eq!(
        growth_omission_reason(&plain_omission(1, 512, 512, 0, 1)),
        "admitted module needs 1 more; only 512 attach slots are available; 512 are in use \
             (512 active, 0 retired) - 1 endpoint not attached; kept its 1 attached endpoint"
    );
    assert_eq!(
        growth_omission_reason(&plain_omission(2, 512, 511, 11, 500)),
        "admitted module needs 2 more; only 512 attach slots are available; 511 are in use \
             (500 active, 11 retired) - 2 endpoints not attached; kept its 500 attached endpoints"
    );
    // A provider omission names what holds the room and the remedies.
    let named = growth_omission_reason(&GrowthOmission {
        omitted: 104,
        capacity: 512,
        in_use: 447,
        retired: 0,
        kept: 1,
        policy: AdmissionPolicy::detailed(),
        holders: &[("/usr/lib/libp11-kit.so.0", 309)],
        provider_remedies: true,
        counter_hint: false,
    });
    assert!(
        named.contains("held by /usr/lib/libp11-kit.so.0 309"),
        "{named}"
    );
    assert!(named.contains("--exclude-module"), "{named}");
    assert!(is_growth_omission(&growth_omission_reason(
        &plain_omission(1, 512, 512, 0, 1)
    )));
    let whole = "module needs 2 more; only 512 attach slots are available; 511 are in use - \
                     refusing to attach a prefix";
    assert!(!is_growth_omission(whole));
    // The omitted count round-trips through the record the engine ranks.
    for omitted in [1, 2, 511, 2_113] {
        assert_eq!(
            growth_omitted_count(&growth_omission_reason(&plain_omission(
                omitted, 512, 511, 3, 7
            ))),
            Some(omitted)
        );
    }
    assert_eq!(growth_omitted_count(whole), None);
    assert_eq!(whole_refusal_needed_count(whole), Some(2));
    assert_eq!(
        whole_refusal_needed_count(&growth_omission_reason(&plain_omission(2, 512, 511, 3, 7))),
        None
    );
    assert_eq!(
        growth_omitted_count("admitted module needs many more;"),
        None
    );
}

/// The key a `scanned_with` fixture pins to `object`.
fn scanned_key(object: PinnedObjectId) -> ObjectKey {
    ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(object.0),
    }
}

/// A provider already admitted on `admitted` count-only endpoints (the
/// shape a scan-derived plan has) at offsets `0, 8, …`, and the rebuilt
/// scan of it after it grew: a grown provider still exports every
/// function it had, so the scan lists every admitted offset plus
/// `growth` new ones past them.
fn grown_provider(
    object: PinnedObjectId,
    path: &str,
    admitted: u32,
    growth: u32,
) -> (AttachPlan, ReconciledModule) {
    let plan = exact_plan(
        (0..admitted)
            .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![ModuleId(0)]))
            .collect(),
        vec![exact_module(0, object)],
    );
    let grown = scanned_with(
        scanned_key(object),
        path,
        (0..admitted + growth).map(|index| u64::from(index) * 8),
    );
    (plan, grown)
}

/// Inventory admission in a shared scope keeps the GT-5 reserve: an
/// uncorroborated provider may take at most 3072 of the 4096 Inventory
/// endpoints (the inventory catalog's lowering shape); a named scope has
/// no reserve.
#[test]
fn inventory_shared_scope_keeps_the_uncorroborated_reserve() {
    let policy =
        AdmissionPolicy::Inventory(crate::capacity::InventoryBudget::new(4096, 4096 * 8).unwrap());
    let lower = |endpoints: u64, scope: AdmissionScope| {
        build_from_sources_for_policy_scoped(
            &[scanned_with(
                scanned_key(PinnedObjectId(7)),
                "/opt/heuristic.so",
                (0..endpoints).map(|index| index * 8),
            )],
            &[],
            &PinnedObjects::empty(),
            policy,
            scope,
        )
    };
    assert_eq!(shared_scope_reserve(4096), 1024);
    let fits = lower(3072, AdmissionScope::Shared);
    assert_eq!(fits.refused_modules().count(), 0);
    assert_eq!(fits.slots.len(), 3072);
    let over = lower(3073, AdmissionScope::Shared);
    assert_eq!(over.refused_modules().count(), 1);
    assert!(over.slots.is_empty());
    let named = lower(3073, AdmissionScope::Named);
    assert_eq!(named.refused_modules().count(), 0);
    assert_eq!(named.slots.len(), 3073);
}

/// G-03 (owner decision 2026-09-23): an admitted provider that grows past
/// capacity keeps every endpoint it had and only its growth is refused,
/// explicitly; a later provider that fits still takes the remaining slot.
/// Growth is modelled faithfully: the rebuilt scan lists every admitted
/// offset plus the two new ones, over the count-only endpoints a
/// scan-derived plan carries.
#[test]
fn capacity_rejection_keeps_a_grown_providers_endpoints_and_admits_a_later_module() {
    let existing = PinnedObjectId(10);
    let later = PinnedObjectId(12);
    let (mut plan, grown) = grown_provider(existing, "/opt/existing-crossing.so", MAX_SLOTS - 1, 2);
    let pinned = PinnedObjects::empty();
    let rebuilt = plan.rebuild_from_sources(
        &[
            grown,
            scanned_with(scanned_key(later), "/opt/later-fitting.so", [0x2000]),
        ],
        &[],
        &pinned,
    );

    assert_eq!(
        rebuilt
            .modules
            .iter()
            .map(|module| module.object)
            .collect::<Vec<_>>(),
        [existing, later],
        "the grown provider stays admitted beside the later one"
    );
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert_eq!(omission.subject, "/opt/existing-crossing.so");
    assert!(
        omission.reason.starts_with("admitted module needs 2 more;"),
        "{omission:?}"
    );
    assert!(
        omission
            .reason
            .contains(&format!("only {MAX_SLOTS} attach slots are available")),
        "{omission:?}"
    );
    assert!(
        omission.reason.contains(&format!(
            "2 endpoints not attached; kept its {} attached endpoints",
            MAX_SLOTS - 1
        )),
        "{omission:?}"
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} admitted endpoints retired",
        delta.retire.len()
    );
    assert!(delta.replace.is_empty());
    assert!((0..MAX_SLOTS - 1).all(|slot| plan.is_active(slot)));
    assert!(
        plan.slots[..MAX_SLOTS as usize - 1]
            .iter()
            .all(|slot| slot.object == existing && slot.module_ids == [ModuleId(0)])
    );
    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, MAX_SLOTS - 1);
    assert_eq!(delta.new[0].object, later);
    assert!(plan.is_active(MAX_SLOTS - 1));
    assert_eq!(
        plan.active_slot_count(),
        MAX_SLOTS as usize,
        "kept endpoints stay in the active set"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.object != existing || slot.file_offset < u64::from(MAX_SLOTS - 1) * 8),
        "no prefix of the growth is attached"
    );
    assert_eq!(
        plan.refused_modules()
            .map(|(object, _)| object)
            .collect::<Vec<_>>(),
        [existing]
    );
}

/// G-03 with no slot left at all: the grown provider keeps every
/// endpoint, its growth is refused and reported, and nothing else in the
/// plan changes.
#[test]
fn a_grown_provider_with_no_slot_left_keeps_its_endpoints_and_nothing_else_changes() {
    let existing = PinnedObjectId(10);
    // The scan names the object the way `exact_slot` does, so the kept
    // endpoints' metadata is byte-for-byte what the plan already holds.
    let (mut plan, grown) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS, 2);
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources(&[grown], &[], &PinnedObjects::empty());

    assert_eq!(
        rebuilt.slots.len(),
        MAX_SLOTS as usize,
        "every admitted endpoint and no growth"
    );
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert_eq!(omission.subject, "/proc/self/fd/10");
    assert!(
        omission.reason.starts_with("admitted module needs 2 more;"),
        "{omission:?}"
    );
    assert!(
        omission.reason.contains(&format!(
            "{MAX_SLOTS} are in use ({MAX_SLOTS} active, 0 retired) - 2 endpoints not \
                 attached; kept its {MAX_SLOTS} attached endpoints"
        )),
        "M5: the holder list excludes the omitted module itself: {omission:?}"
    );
    assert!(
        omission.reason.contains("--exclude-module"),
        "omissions name the remedy: {omission:?}"
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.slots, before.slots, "no endpoint changed");
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize);
    assert!((0..MAX_SLOTS).all(|slot| plan.module_of_slot(slot) == Some(ModuleId(0))));
    assert_eq!(plan.module_ambiguous, 0);
    assert_eq!(
        plan.modules
            .iter()
            .map(|module| (module.id, module.object))
            .collect::<Vec<_>>(),
        [(ModuleId(0), existing)]
    );
}

/// G-03, retry: the same grown sources applied again allocate nothing,
/// retire nothing, and leave exactly one omission record — a refused
/// growth is a fixed point, neither a capacity sink nor a growing list.
#[test]
fn reapplying_a_refused_growth_allocates_nothing_and_keeps_one_omission() {
    let existing = PinnedObjectId(10);
    let later = PinnedObjectId(12);
    let (mut plan, grown) = grown_provider(existing, "/opt/existing-crossing.so", MAX_SLOTS - 1, 2);
    let sources = [
        grown,
        scanned_with(scanned_key(later), "/opt/later-fitting.so", [0x2000]),
    ];
    let pinned = PinnedObjects::empty();

    let first = plan.rebuild_from_sources(&sources, &[], &pinned);
    let delta = plan.extend_exact(first).unwrap();
    assert!(delta.retire.is_empty(), "{} retired", delta.retire.len());
    assert_eq!(delta.new.len(), 1, "only the later provider is allocated");
    let settled = plan.clone();

    let second = plan.rebuild_from_sources(&sources, &[], &pinned);
    let delta = plan.extend_exact(second).unwrap();

    assert!(
        delta.new.is_empty(),
        "the refused growth burned {} slots",
        delta.new.len()
    );
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.slots, settled.slots);
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize);
    assert_eq!(plan.modules_skipped.len(), 1);
    assert_eq!(plan.modules_skipped[0].subject, "/opt/existing-crossing.so");
    assert!(
        plan.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 2 more;"),
        "{:?}",
        plan.modules_skipped[0]
    );
    assert_eq!(plan.refused_modules().count(), 1);
}

/// The growth the owner named: an admitted provider builds a second
/// function table — published, as a live `C_GetFunctionList` return is —
/// that no longer fits. Its first table stays attached; the new table
/// stays visible as evidence and its endpoints are counted as omitted,
/// never spilled.
#[test]
fn a_provider_that_builds_a_second_table_past_capacity_keeps_its_first_table() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let (mut plan, mut grown) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS - 4, 0);
    let key = scanned_key(existing);
    grown.scanned.tables.push(ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: (0..8u64)
            .map(|index| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: 0x10000 + index * 8,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address: 0x9000,
        file_offset: Some(0x9000),
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    });
    grown.entry_objects.push(vec![existing; 8]);
    grown.forward_verified.push(vec![false; 8]);
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources(&[grown], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.slots.len(), MAX_SLOTS as usize - 4);
    assert_eq!(
        rebuilt.modules[0].tables.len(),
        2,
        "the refused table is still reported as discovered"
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "a published table is omitted, never spilled"
    );
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 8 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.slots, before.slots);
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 4);
}
