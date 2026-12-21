
/// Cross-ID reclaim fails closed without a positive file identity match
/// on both sides: a path and offset match alone never reuses a retired
/// cell, and a missing identity on either side keeps it retired.
#[test]
fn slot_reclaim_requires_positive_file_identity() {
    for (old_identity, new_identity, label) in [
        (
            Some(test_identity(82, "sha-old")),
            Some(test_identity(82, "sha-new")),
            "different digest",
        ),
        (
            Some(test_identity(82, "sha-old")),
            None,
            "missing new identity",
        ),
        (
            None,
            Some(test_identity(82, "sha-old")),
            "missing old identity",
        ),
    ] {
        let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
        let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
        if let Some(identity) = old_identity {
            plan.object_identities.insert(PinnedObjectId(82), identity);
        }
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        plan.revivable.clone_from(&plan.retired_keys);
        let mut returning = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
        returning.object = PinnedObjectId(90);
        returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
        let identities: BTreeMap<_, _> = new_identity
            .map(|identity| (PinnedObjectId(90), identity))
            .into_iter()
            .collect();
        let rebuilt = plan.rebuild_from_sources_with_identities(
            std::slice::from_ref(&returning),
            &[],
            &identities,
        );
        assert!(
            rebuilt.reclaimed.is_empty(),
            "{label}: no ticket without a positive match"
        );
        let delta = plan.extend_exact(rebuilt).unwrap();
        assert!(
            delta.new.iter().all(|slot| slot.index >= 68),
            "{label}: a fresh index, never the retired one"
        );
        assert_eq!(plan.slots.len(), 136, "{label}: fresh slots beside retired");
        assert!(
            plan.retired_slots.contains(&0),
            "{label}: retired cell kept"
        );
    }
}

/// Reclaim restores a cell whose owner was cleared (a candidate that
/// was never accepted): the returning sole owner claims it again, so
/// its counts are attributable instead of `module_unresolved`.
#[test]
fn slot_reclaim_restores_a_cleared_cell_owner() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-owner"));
    plan.aggregate_owners.fill(AggregateOwner::Unowned);
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(82, "sha-owner"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        plan.module_of_slot(0),
        Some(plan.modules[0].id),
        "the reclaimed cell has its returning module as sole owner"
    );
    assert_eq!(plan.module_ambiguous, 0);
    assert!(
        plan.slots
            .iter()
            .all(|slot| plan.module_of_slot(slot.index).is_some()),
        "no reclaimed cell stays unresolved"
    );
}

/// Merge's reclaim accounting uses the same names/descriptor gate as
/// extend: a heuristic generation (unknown, count-only) retired
/// revivable is not reclaimed by a corroborated table of the same file,
/// and a same-shape generation is.
#[test]
fn slot_reclaim_merge_requires_matching_names_and_descriptor() {
    let heuristic = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, false);
    let mut plan = scoped_plan(std::slice::from_ref(&heuristic), AdmissionScope::Shared);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-names"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut corroborated = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    corroborated.object = PinnedObjectId(90);
    corroborated.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(82, "sha-names"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&corroborated),
        &[],
        &identities,
    );
    assert!(
        rebuilt.reclaimed.is_empty(),
        "changed names/descriptor must be charged fresh at merge"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        delta.new.iter().all(|slot| slot.index >= 68),
        "different evidence never reoccupies the retired indices"
    );
    // A same-shape generation of the same file does ride free.
    let mut same = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, false);
    same.object = PinnedObjectId(91);
    same.entry_objects = vec![vec![PinnedObjectId(91); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(91), test_identity(82, "sha-names"))]);
    let rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&same), &[], &identities);
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "the same count-only shape reclaims its cells"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        delta.new.iter().all(|slot| slot.index < 68 + 68),
        "the count-only generation reoccupies retired indices"
    );
}

/// Semantic cross-ID reclaim keeps one module identity: a same-file
/// new pin reoccupies retired semantic cells under the historical
/// module id (positive identity donation), so no cell turns ambiguous
/// and no PARTIAL is latched. The semantic table is a real one (sole
/// complete, export-agreeing), so merge itself issues the tickets.
#[test]
fn slot_reclaim_semantic_same_file_keeps_module_id() {
    let gen1 = sole_complete_module();
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68, "gen1 admits");
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the admitted generation is semantic"
    );
    plan.object_identities
        .insert(PinnedObjectId(42), test_identity(42, "sha-semantic-cross"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = sole_complete_module();
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities =
        BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-semantic-cross"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the real semantic cells itself: {:?}",
        rebuilt.reclaimed
    );
    assert!(
        rebuilt
            .slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the returning semantic table keeps its layout proof"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>(),
        (0..68).collect::<Vec<_>>(),
        "retired semantic indices reoccupied"
    );
    assert_eq!(plan.slots.len(), 68, "no fresh semantic slots");
    assert_eq!(plan.module_ambiguous, 0, "one module owns the cells");
    assert!(plan.retired_slots.is_empty(), "nothing stays retired");
}

/// A target two groups both name builds a shared, count-only slot
/// (descriptor 0) however semantic either table's evidence is. Merge's
/// reclaim prediction must use that shape so the charged count matches
/// what building and extension actually produce, including at MAX_SLOTS.
#[test]
fn slot_reclaim_predicts_cross_group_targets_as_count_only() {
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(names.len(), 68);
    // A full budget with 68 retired cells of one same-file generation,
    // then that generation's new pin (A, semantic) plus a forwarding
    // table (B) naming the very same targets.
    let scenario = || {
        let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
        let mut plan = scoped_plan(
            &[filler.clone(), sole_complete_module()],
            AdmissionScope::Shared,
        );
        assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "the budget is full");
        assert!(
            plan.slots
                .iter()
                .filter(|slot| slot.object == PinnedObjectId(42))
                .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
            "the retired generation starts semantic"
        );
        plan.object_identities
            .insert(PinnedObjectId(42), test_identity(42, "sha-shared-target"));
        let rebuilt =
            plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
        let delta = plan.extend_exact(rebuilt).unwrap();
        assert_eq!(delta.retire.len(), 68, "the generation retires");
        assert_eq!(plan.retired_slots.len(), 68);
        plan.revivable.clone_from(&plan.retired_keys);

        let mut returning = sole_complete_module();
        returning.object = PinnedObjectId(90);
        returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
        let targets: Vec<(&'static str, u32, u64)> = names
            .iter()
            .enumerate()
            .map(|(index, name)| (*name, 90, 0x1000 + index as u64 * 8))
            .collect();
        let mut forwarding = provider_with_tables(91, "/opt/forward.so", 1, 68, false);
        replace_table_targets(&mut forwarding, 0, &targets);
        let identities =
            BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-shared-target"))]);
        let rebuilt = plan.rebuild_from_sources_with_identities(
            &[filler, returning, forwarding],
            &[],
            &identities,
        );
        (plan, rebuilt)
    };

    // The shared target builds count-only, so a semantic retired cell
    // cannot be reused, and the returning group's solo shape is semantic:
    // no admission subset guarantees the shared shape. At MAX_SLOTS the
    // honest outcome is a refusal whose charge matches the build, never an
    // extension that has to allocate an uncharged fresh slot.
    let (mut plan, rebuilt) = scenario();
    assert!(
        rebuilt.reclaimed.is_empty(),
        "a shared slot never reclaims a semantic cell: {:?}",
        rebuilt.reclaimed
    );
    assert_eq!(
        rebuilt.modules_skipped.len(),
        2,
        "both groups are refused at the full budget: {:?}",
        rebuilt.modules_skipped
    );
    assert!(
        plan.extend_exact(rebuilt).is_ok(),
        "merge charge and build agree"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "capacity never grows");
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the semantic cells stay retired"
    );
    assert_eq!(
        plan.active_slot_count(),
        MAX_SLOTS as usize - 68,
        "only the filler stays active"
    );

    // A shared target whose every claimant builds it count-only on its own
    // does ride free: prediction and build agree whatever subset admits,
    // so two heuristic groups reoccupy the retired count-only cells even
    // at MAX_SLOTS.
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let shared_targets: Vec<(&'static str, u32, u64)> = (0..68u64)
        .map(|index| ("C_Sign", 42, 0x1000 + index * 8))
        .collect();
    let mut gen1 = provider_with_tables(42, "/opt/obj90.so", 1, 68, false);
    replace_table_targets(&mut gen1, 0, &shared_targets);
    // Named: the full budget is already taken by a corroborated filler, so
    // the heuristic generations only fit while their reclaim is free.
    let mut plan = scoped_plan(&[filler.clone(), gen1], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "the budget is full");
    plan.object_identities.insert(
        PinnedObjectId(42),
        test_identity(42, "sha-shared-count-only"),
    );
    assert!(
        plan.slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(42))
            .all(|slot| !slot.semantic_authorized && slot.descriptor_index == 0),
        "the retired heuristic generation is count-only"
    );
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 68, "the generation retires");
    plan.revivable.clone_from(&plan.retired_keys);
    let targets: Vec<(&'static str, u32, u64)> = (0..68u64)
        .map(|index| ("C_Sign", 90, 0x1000 + index * 8))
        .collect();
    let mut returning = provider_with_tables(90, "/opt/obj90.so", 1, 68, false);
    replace_table_targets(&mut returning, 0, &targets);
    let mut forwarding = provider_with_tables(91, "/opt/forward.so", 1, 68, false);
    replace_table_targets(&mut forwarding, 0, &targets);
    let identities = BTreeMap::from([(
        PinnedObjectId(90),
        test_identity(42, "sha-shared-count-only"),
    )]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        &[filler, returning, forwarding],
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "shared count-only targets reclaim count-only cells: {:?}",
        rebuilt.reclaimed
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 68, "the retired indices are reoccupied");
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.index as usize >= MAX_SLOTS as usize - 68),
        "every reclaimed index is a retired one"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "no capacity growth");
    assert_eq!(
        plan.active_slot_count(),
        MAX_SLOTS as usize,
        "every cell is active"
    );
    assert!(plan.retired_slots.is_empty(), "nothing stays retired");
}

/// C1: a same-file pin whose engine-stable ModuleId changed must not
/// silently lower a linked semantic cell to count-only. Migration that
/// would newly merge the owners to ambiguous is refused, so the old
/// cell retires and the returning target takes a fresh index that keeps
/// its descriptor; every plan-side downgrade of a linked cell would
/// otherwise need a kernel link replace.
#[test]
fn slot_migration_new_ambiguity_never_downgrades_without_replace() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-semantic"));
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    for slot in &mut plan.slots {
        slot.descriptor_index = descriptor;
        slot.semantics = semantics;
        slot.semantic_authorized = true;
    }
    let mut gen2 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    gen2.object = PinnedObjectId(83);
    gen2.entry_objects = vec![vec![PinnedObjectId(83); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(83), test_identity(82, "sha-semantic"))]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&gen2), &[], &identities);
    for slot in &mut rebuilt.slots {
        slot.descriptor_index = descriptor;
        slot.semantics = semantics;
        slot.semantic_authorized = true;
    }
    // Engine path: the new pin resolves to a different stable module id
    // (for example another mount id in its PinnedTimingKey).
    let old_id = plan.modules[0].id;
    let new_id = ModuleId(old_id.0 + 7);
    for module in &mut rebuilt.modules {
        module.id = new_id;
    }
    for slot in &mut rebuilt.slots {
        slot.module_ids = vec![new_id];
    }
    let before: Vec<u32> = plan
        .slots
        .iter()
        .map(|slot| slot.descriptor_index)
        .collect();
    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap();
    let downgraded = plan
        .slots
        .iter()
        .zip(&before)
        .filter(|(slot, old)| slot.descriptor_index == 0 && **old != 0)
        .count();
    assert_eq!(
        delta.replace.len(),
        downgraded,
        "every plan-side descriptor downgrade of a linked cell needs a replace"
    );
    assert_eq!(
        downgraded, 0,
        "a new stable ModuleId must not lower linked semantic cells"
    );
    assert_eq!(delta.retire.len(), 68, "the old pin's cells retire");
    assert_eq!(delta.new.len(), 68, "the new pin gets fresh cells");
    assert!(
        delta.new.iter().all(|slot| slot.descriptor_index != 0),
        "the fresh cells keep the semantic descriptor: {:?}",
        delta
            .new
            .iter()
            .map(|slot| slot.descriptor_index)
            .collect::<Vec<_>>()
    );
    assert_eq!(plan.module_ambiguous, 0, "the owners never merge to rival");
    assert_eq!(
        plan.slots.len(),
        136,
        "one retired and one fresh generation"
    );
}

/// Two sole owners across retired/fresh generations never fold into one
/// row: provider A's retired calls and provider B's fresh calls for the
/// same backend target stay two rows with their own owners and counts.
#[test]
fn manifest_cross_owner_generations_stay_apart_in_the_fold() {
    fn object_identity(tag: &str) -> ObjectIdentity {
        ObjectIdentity {
            kind: IdentityKind::GnuBuildId,
            value: Some(tag.into()),
            sha256: Some(tag.repeat(32)),
            reusable: true,
            note: None,
        }
    }
    fn forwarding_manifest(provider_path: &str, provider_inode: u64, tag: &str) -> Manifest {
        let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .map(|field| field.name)
            .collect();
        assert_eq!(names.len(), 68);
        Manifest {
            schema: SCHEMA.to_string(),
            module_path: provider_path.into(),
            objects: vec![
                ObjectRecord {
                    id: 0,
                    path: provider_path.into(),
                    identity: object_identity(tag),
                },
                ObjectRecord {
                    id: 1,
                    path: "/opt/backend.so".into(),
                    identity: object_identity("backend"),
                },
            ],
            provenance_objects: vec![
                ProvenanceObject {
                    path: provider_path.into(),
                    device_major: 8,
                    device_minor: 1,
                    inode: provider_inode,
                    identity: object_identity(tag),
                },
                ProvenanceObject {
                    path: "/opt/backend.so".into(),
                    device_major: 8,
                    device_minor: 1,
                    inode: 69,
                    identity: object_identity("backend"),
                },
            ],
            interface_list: Acquisition::Absent,
            surfaces: vec![SurfaceRecord {
                source: SurfaceSource::LegacyFunctionList,
                acquisition: Acquisition::Ok,
                version: None,
                walk: WalkOutcome::Full,
                functions: names
                    .iter()
                    .enumerate()
                    .map(|(index, name)| FunctionRecord {
                        name: (*name).into(),
                        resolution: Resolution::Resolved {
                            object: 1,
                            file_offset: 0x1000 + index as u64 * 8,
                        },
                    })
                    .collect(),
            }],
            vendor_interfaces: vec![],
            alias_groups: vec![],
            selection_evidence: SelectionEvidence::default(),
            getters: Vec::new(),
        }
    }

    let target = PinnedObjectId(69);
    let identity = test_identity(69, "sha-backend");
    let manifest_a = forwarding_manifest("/opt/provider-a.so", 42, "pa");
    let mut plan = build_from_test_sources(&[], std::slice::from_ref(&manifest_a));
    assert_eq!(
        plan.slots.len(),
        68,
        "provider A publishes the backend target"
    );
    assert!(
        plan.slots.iter().all(|slot| {
            slot.object == target
                && slot.module_ids.len() == 1
                && slot.semantic_authorized
                && slot.descriptor_index != 0
        }),
        "provider A sole-owns semantic target cells: {:?}",
        plan.slots
    );
    let owner_a = plan.slots[0].module_ids[0];
    assert_eq!(
        plan.modules
            .iter()
            .find(|module| module.id == owner_a)
            .map(|module| module.object),
        Some(PinnedObjectId(42))
    );
    plan.object_identities.insert(target, identity.clone());
    let retired = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(retired).unwrap();
    assert_eq!(delta.retire.len(), 68, "provider A's generation retires");
    plan.revivable.clone_from(&plan.retired_keys);

    let manifest_b = forwarding_manifest("/opt/provider-b.so", 43, "pb");
    let identities = BTreeMap::from([(target, identity)]);
    let owned = plan.active_keys_by_owner();
    let mut rebuilt = build_from_sources_with(
        &[],
        std::slice::from_ref(&manifest_b),
        &[],
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        Some(&identities),
        ExistingAllocation {
            slots: plan.slots.len(),
            active: &plan.slot_by_key,
            revivable: &plan.revivable,
            retired_keys: &plan.retired_keys,
            retired_slots: &plan.retired_slots,
            prior_slots: &plan.slots,
            prior_identities: &plan.object_identities,
            owned: &owned,
            first_plan: Some(&plan.first_plan_objects),
            first_plan_had_provider: plan.first_plan_had_provider,
        },
        false,
        plan.admission_policy,
        plan.admission_scope,
        false,
    );
    rebuilt
        .object_identities
        .extend(identities.iter().map(|(id, facts)| (*id, facts.clone())));
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "the return is reclaim-eligible"
    );
    let owner_b = ModuleId(owner_a.0 + 7);
    for module in &mut rebuilt.modules {
        module.id = owner_b;
    }
    for slot in &mut rebuilt.slots {
        slot.module_ids = vec![owner_b];
    }
    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 68, "the rival owner takes fresh cells");
    assert_eq!(plan.slots.len(), 136, "retired plus fresh generations");
    assert_eq!(plan.module_ambiguous, 0);
    assert_eq!(plan.module_of_slot(0), Some(owner_a));
    assert_eq!(plan.module_of_slot(68), Some(owner_b));

    // The production legacy projection builds both rows, so the fold
    // faces exactly the attribution the plan computed for each cell.
    let retired = crate::metrics::slot_report(
        &plan,
        &plan.slots[0],
        SlotStats {
            entered: 3,
            returned: 3,
            ..SlotStats::ZERO
        },
        BTreeMap::new(),
        0,
    );
    let fresh = crate::metrics::slot_report(
        &plan,
        &plan.slots[68],
        SlotStats {
            entered: 5,
            returned: 5,
            ..SlotStats::ZERO
        },
        BTreeMap::new(),
        0,
    );
    assert_eq!(retired.module, Some(owner_a));
    assert_eq!(fresh.module, Some(owner_b));
    let merged = crate::metrics::merge_slot_reports(vec![retired, fresh]);
    assert_eq!(
        merged.len(),
        2,
        "provider A's 3 calls and provider B's 5 calls folded into one row: {merged:?}"
    );
    assert_eq!(merged[0].module, Some(owner_a));
    assert_eq!(merged[0].calls, 3);
    assert_eq!(merged[1].module, Some(owner_b));
    assert_eq!(merged[1].calls, 5);
}

/// I1: a shared-target ticket may ride free only when the built shape
/// cannot depend on whether the co-claimant is admitted. Here the
/// retired cells are count-only, the returning provider is semantic and
/// the co-claimant is refused at capacity. Charging the shared shape
/// would put 68 uncharged semantic slots in the candidate and make
/// `extend_exact` fail; the honest outcome is a counted whole refusal.
#[test]
fn slot_reclaim_shared_target_coclaimant_refusal_never_breaks_extend() {
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let mut plan = scoped_plan(
        &[filler.clone(), sole_complete_module()],
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    for slot in &mut plan.slots {
        if slot.object == PinnedObjectId(42) {
            slot.descriptor_index = 0;
            slot.semantics = SlotSemantics::COUNT_ONLY;
            slot.semantic_authorized = false;
        }
    }
    plan.object_identities
        .insert(PinnedObjectId(42), test_identity(42, "sha-shared-target"));
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = sole_complete_module();
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let targets: Vec<(&'static str, u32, u64)> = names
        .iter()
        .enumerate()
        .map(|(index, name)| (*name, 90, 0x1000 + index as u64 * 8))
        .collect();
    // Co-claimant whose leading table is its own fresh demand: it cannot
    // fit the full budget, so it is refused and never joins the slot.
    let mut forwarding = provider_with_tables(91, "/opt/forward.so", 2, 68, false);
    replace_table_targets(&mut forwarding, 1, &targets);
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-shared-target"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        &[filler, returning, forwarding],
        &[],
        &identities,
    );
    let tickets = rebuilt.reclaimed.clone();
    let result = plan.extend_exact(rebuilt);
    assert!(
        result.is_ok(),
        "merge charge and build must agree at capacity: {result:?}"
    );
    assert!(
        tickets.is_empty(),
        "a shared shape whose co-claimant can be refused never rides free: {tickets:?}"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "capacity never grows");
    assert_eq!(
        plan.active_slot_count(),
        MAX_SLOTS as usize - 68,
        "the returning generation is a counted refusal, not a slot"
    );
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the count-only cells stay retired"
    );
}

/// B1: a selection table that renames a ticketed reclaim key changes the
/// slot shape after merge charged it free, so the table must charge that
/// key fresh and be refused here as the counted gap when the budget is
/// full. The refusal is atomic: the ticket survives and the extension
/// still reoccupies the retired cells instead of failing at capacity.
#[test]
fn selection_table_rename_charges_a_reclaim_ticket_before_extend() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let mut old = provider_with_tables(42, "/opt/ticketed.so", 1, 68, false);
    let old_targets: Vec<(&'static str, u32, u64)> = (0..68u64)
        .map(|index| ("C_Sign", 42, 0x1000 + index * 8))
        .collect();
    replace_table_targets(&mut old, 0, &old_targets);
    let mut plan = scoped_plan(&[filler.clone(), old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "the budget is full");
    plan.object_identities.insert(
        PinnedObjectId(42),
        test_identity(42, "sha-ticketed-selection"),
    );
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68, "the generation retired");
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = provider_with_tables(42, "/opt/ticketed.so", 1, 68, false);
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let returning_targets: Vec<(&'static str, u32, u64)> = (0..68u64)
        .map(|index| ("C_Sign", 90, 0x1000 + index * 8))
        .collect();
    replace_table_targets(&mut returning, 0, &returning_targets);
    let identities = BTreeMap::from([(
        PinnedObjectId(90),
        test_identity(42, "sha-ticketed-selection"),
    )]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(&[filler, returning], &[], &identities);
    let key = AttachKey {
        object: PinnedObjectId(90),
        file_offset: 0x1000,
    };
    assert_eq!(rebuilt.reclaimed.len(), 68, "the returning pin reclaims");
    assert_eq!(
        rebuilt.reclaimed.get(&key),
        Some(&(MAX_SLOTS as usize - 68))
    );
    let module = rebuilt
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(90))
        .map(|module| module.id)
        .expect("the returning provider is admitted");
    let error = rebuilt
        .add_selection_table(
            &plan,
            module,
            [selection_target(
                PinnedObjectId(90),
                0x1000,
                "C_VerifyUpdate",
            )],
        )
        .expect_err("the renamed key is charged fresh and cannot fit the full budget");
    assert!(
        error.contains("2113 allocated slots") && error.contains("2112"),
        "the refusal charges the rename: {error}"
    );
    assert_eq!(
        rebuilt.reclaimed.get(&key),
        Some(&(MAX_SLOTS as usize - 68)),
        "a refused table leaves the reclaim ticket in place"
    );
    let delta = plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap_or_else(|error| {
            panic!("a counted selection refusal must not break extend: {error}")
        });
    assert_eq!(delta.retire.len(), 0);
    assert_eq!(delta.new.len(), 68, "the retired indices are reoccupied");
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.index as usize >= MAX_SLOTS as usize - 68),
        "every returning target reuses a retired index"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "capacity never grows");
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize);
    assert!(plan.retired_slots.is_empty(), "nothing stays retired");
}

/// I2: a reclaim that would newly make a semantic cell ambiguous prefers
/// a fresh index that keeps the descriptor while the budget allows it.
/// The retired cells stay retired; nothing is lowered silently.
#[test]
fn slot_reclaim_new_ambiguity_prefers_a_fresh_semantic_index() {
    let mut plan = scoped_plan(
        std::slice::from_ref(&sole_complete_module()),
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), 68);
    plan.object_identities
        .insert(PinnedObjectId(42), test_identity(42, "sha-new-ambiguous"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = sole_complete_module();
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-new-ambiguous"))]);
    let mut rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the retired semantic cells"
    );
    // A different stable module id makes the returning owner a rival.
    let new_id = ModuleId(1);
    for module in &mut rebuilt.modules {
        module.id = new_id;
    }
    for slot in &mut rebuilt.slots {
        slot.module_ids = vec![new_id];
    }
    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 0, "the retired cells are not reused");
    assert_eq!(delta.replace.len(), 0, "no linked cell is lowered");
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta.new.iter().all(|slot| slot.descriptor_index != 0),
        "the fresh cells keep their semantic descriptors: {:?}",
        delta
            .new
            .iter()
            .map(|slot| slot.descriptor_index)
            .collect::<Vec<_>>()
    );
    assert_eq!(plan.module_ambiguous, 0, "fresh cells keep one owner");
    assert_eq!(plan.slots.len(), 136, "the retired generation stays");
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the old semantic cells are untouched"
    );
}
