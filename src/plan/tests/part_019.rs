
/// Property-style audit of the merge/selection/extension seam over small
/// pseudo-random scenarios (fixed seed): retired count-only or semantic
/// cells, an identity-matching or failing returning pin, an optional
/// same-file co-claimant, an optional rival stable module id, a full or
/// partly free budget, and a random ordered subset of selection tables
/// renaming ticketed, returning, kept or fresh keys. Every admission and
/// every counted refusal must still leave an extension that allocates
/// exactly what validation charged: `extend_exact_with_stable_module_ids`
/// is Ok, capacity never grows, refused tables leave the reclaim tickets
/// intact, and no linked descriptor is lowered without a replace or a
/// new attach.
#[test]
fn selection_tables_and_reclaims_never_leave_uncharged_additions() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |bound: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((state >> 33) as usize) % bound
    };
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    for scenario in 0..32 {
        let semantic = next(2) == 1;
        let room = if next(2) == 1 { 68 } else { 0 };
        let count = if semantic {
            68
        } else {
            [1usize, 4, 68][next(3)]
        };
        let identity_ok = next(2) == 1;
        let rival = next(2) == 1;
        let co_claim = next(2) == 1;
        let label = format!(
            "scenario {scenario} (semantic {semantic}, room {room}, count {count}, \
                 identity {identity_ok}, rival {rival}, co_claim {co_claim})"
        );

        let filler = provider_with_tables(
            51,
            "/opt/filler.so",
            1,
            MAX_SLOTS as usize - count - room,
            true,
        );
        let old = if semantic {
            sole_complete_module()
        } else {
            let mut old = provider_with_tables(42, "/opt/retired.so", 1, count, false);
            let targets: Vec<(&'static str, u32, u64)> = (0..count as u64)
                .map(|index| ("C_Sign", 42, 0x1000 + index * 8))
                .collect();
            replace_table_targets(&mut old, 0, &targets);
            old
        };
        let mut plan = scoped_plan(&[filler.clone(), old], AdmissionScope::Named);
        assert_eq!(
            plan.slots.len(),
            MAX_SLOTS as usize - room,
            "{label}: the plan fills all but the chosen room"
        );
        plan.object_identities
            .insert(PinnedObjectId(42), test_identity(42, "sha-audit"));
        let rebuilt =
            plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        assert_eq!(plan.retired_slots.len(), count, "{label}: retired");
        plan.revivable.clone_from(&plan.retired_keys);

        let returning = if semantic {
            let mut returning = sole_complete_module();
            returning.object = PinnedObjectId(90);
            returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
            returning
        } else {
            let mut returning = provider_with_tables(42, "/opt/retired.so", 1, count, false);
            returning.object = PinnedObjectId(90);
            returning.entry_objects = vec![vec![PinnedObjectId(90); count]];
            let targets: Vec<(&'static str, u32, u64)> = (0..count as u64)
                .map(|index| ("C_Sign", 90, 0x1000 + index * 8))
                .collect();
            replace_table_targets(&mut returning, 0, &targets);
            returning
        };
        let mut modules = vec![filler, returning];
        if co_claim {
            let mut forward = provider_with_tables(91, "/opt/forward.so", 1, count, false);
            let targets: Vec<(&'static str, u32, u64)> = if semantic {
                names
                    .iter()
                    .enumerate()
                    .map(|(index, name)| (*name, 90, 0x1000 + index as u64 * 8))
                    .collect()
            } else {
                (0..count as u64)
                    .map(|index| ("C_Sign", 90, 0x1000 + index * 8))
                    .collect()
            };
            replace_table_targets(&mut forward, 0, &targets);
            let path = if semantic {
                "/opt/p11.so"
            } else {
                "/opt/retired.so"
            };
            for entry in &mut forward.scanned.tables[0].entries {
                entry.object_path = path.into();
            }
            modules.push(forward);
        }
        let identities = if identity_ok {
            BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-audit"))])
        } else {
            BTreeMap::new()
        };
        let mut rebuilt = plan.rebuild_from_sources_with_identities(&modules, &[], &identities);
        if rival {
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
        }

        let module_for = |object: PinnedObjectId| {
            rebuilt
                .modules
                .iter()
                .find(|module| module.object == object)
                .map(|module| module.id)
        };
        let returning_module = module_for(PinnedObjectId(90));
        let filler_module = module_for(PinnedObjectId(51));
        let ticketed: Vec<AttachKey> = rebuilt.reclaimed.keys().copied().collect();
        let returning_keys: Vec<AttachKey> = rebuilt
            .slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(90) && rebuilt.is_active(slot.index))
            .map(AttachKey::of)
            .collect();
        let mut candidates: Vec<(ModuleId, Vec<SelectionTableTarget>)> = Vec::new();
        if let (Some(module), Some(key)) = (returning_module, ticketed.first()) {
            candidates.push((
                module,
                vec![selection_target(
                    key.object,
                    key.file_offset,
                    "C_VerifyUpdate",
                )],
            ));
        }
        if let (Some(module), Some(key)) = (
            returning_module,
            ticketed.get(1).or_else(|| returning_keys.first()),
        ) {
            candidates.push((
                module,
                vec![selection_target(key.object, key.file_offset, "C_Encrypt")],
            ));
        }
        if let Some(module) = returning_module {
            let offset = 0x8000 + count as u64 * 8;
            candidates.push((
                module,
                vec![selection_target(PinnedObjectId(90), offset, "C_Digest")],
            ));
        }
        if let (Some(module), Some(slot)) = (
            filler_module,
            rebuilt
                .slots
                .iter()
                .find(|slot| slot.object == PinnedObjectId(51)),
        ) {
            let offset = slot.file_offset;
            candidates.push((
                module,
                vec![selection_target(PinnedObjectId(51), offset, "C_DigestKey")],
            ));
        }
        if let (Some(module), Some(key)) = (returning_module, returning_keys.first()) {
            candidates.push((
                module,
                vec![
                    selection_target(key.object, key.file_offset, "C_Decrypt"),
                    selection_target(key.object, key.file_offset, "C_Digest"),
                ],
            ));
        }
        let mut operations: Vec<(ModuleId, Vec<SelectionTableTarget>)> =
            candidates.into_iter().filter(|_| next(2) == 0).collect();
        for index in (1..operations.len()).rev() {
            operations.swap(index, next(index + 1));
        }
        for (module, targets) in operations {
            let tickets = rebuilt.reclaimed.clone();
            let touched: Vec<AttachKey> = targets
                .iter()
                .map(|target| AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .collect();
            match rebuilt.add_selection_table(&plan, module, targets) {
                Ok(()) => {
                    for key in touched {
                        if tickets.contains_key(&key) {
                            assert!(
                                !rebuilt.reclaimed.contains_key(&key),
                                "{label}: an admitted rename drops its reclaim ticket"
                            );
                        }
                    }
                }
                Err(_) => assert_eq!(
                    rebuilt.reclaimed, tickets,
                    "{label}: a refused selection table leaves the tickets intact"
                ),
            }
        }

        let before: Vec<u32> = plan
            .slots
            .iter()
            .map(|slot| slot.descriptor_index)
            .collect();
        let skipped_before = rebuilt.modules_skipped.clone();
        let refused_before = rebuilt.refused_module_objects.clone();
        let delta = plan
            .extend_exact_with_stable_module_ids(rebuilt)
            .unwrap_or_else(|error| {
                panic!("{label}: a refusal must never leave an uncharged addition: {error}")
            });
        plan.validate_slot_index()
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert!(
            plan.slots.len() <= MAX_SLOTS as usize,
            "{label}: capacity grew"
        );
        assert_eq!(
            plan.modules_skipped, skipped_before,
            "{label}: extend adds no refusal"
        );
        assert_eq!(
            plan.refused_module_objects, refused_before,
            "{label}: extend adds no typed refusal"
        );
        for (index, old) in before.iter().enumerate() {
            if *old != 0 && plan.slots[index].descriptor_index == 0 {
                assert!(
                    delta
                        .replace
                        .iter()
                        .chain(&delta.new)
                        .any(|slot| slot.index as usize == index),
                    "{label}: slot {index} was lowered without a replace or fresh attach"
                );
            }
        }
    }
}

/// Partial function-level admission keeps reclaimable targets: when a
/// corroborated provider fits neither whole nor as a table prefix, its
/// count-only/lifecycle reclaimable endpoints ride free and the fresh
/// ones are the only partial gap. Dropping them from the fallback would
/// refuse the provider whole with no record of what could have attached.
#[test]
fn partial_reclaim_fallback_keeps_reclaimable_targets() {
    let fill = provider_with_tables(201, "/opt/fill.so", 1, MAX_SLOTS as usize - 68, true);
    let mut old = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut old_targets: Vec<(&'static str, u32, u64)> = (0..60)
        .map(|index| ("C_Initialize", 82, index * 8))
        .collect();
    old_targets.extend((0..8).map(|index| ("C_Sign", 82, 480 + index * 8)));
    replace_table_targets(&mut old, 0, &old_targets);
    let plan = build_from_sources_for_policy_scoped(
        &[fill, old],
        &[],
        &PinnedObjects::empty(),
        AdmissionPolicy::detailed(),
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "budget is full");
    let mut plan = plan;
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-partial"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    returning.object = PinnedObjectId(90);
    let mut targets: Vec<(&'static str, u32, u64)> = (0..60)
        .map(|index| ("C_Initialize", 90, index * 8))
        .collect();
    targets.extend((0..8).map(|index| ("C_Sign", 90, 0x10000 + index * 8)));
    replace_table_targets(&mut returning, 0, &targets);
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(82, "sha-partial"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(rebuilt.reclaimed.len(), 60, "lifecycle endpoints ride free");
    assert!(
        rebuilt
            .modules_skipped
            .iter()
            .any(|skipped| skipped.reason.contains("(provider_partial)")),
        "the provider is admitted partially, not refused whole: {:?}",
        rebuilt.modules_skipped
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        delta.new.len(),
        60,
        "only the free lifecycle endpoints attach"
    );
    assert_eq!(
        plan.slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(90))
            .count(),
        60
    );
}

/// Same-target revival: a provider that leaves and returns while its
/// retired slots are cleared reoccupies its old indices — the slot
/// count does not grow, so churn stops burning the lifetime budget.
/// The retired keys are remembered at retirement (no manual setup).
#[test]
fn revived_target_keeps_its_slot_index() {
    let provider = provider_with_tables(91, "/opt/churn-pkcs11.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 68, "absence retires every target");
    assert_eq!(
        plan.retired_keys.len(),
        68,
        "retirement remembers every retired key"
    );
    // The engine cleared every retired slot (links gone, counts final).
    plan.revivable.clone_from(&plan.retired_keys);
    let rebuilt = plan.rebuild_from_sources(&[provider], &[], &PinnedObjects::empty());
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "revival costs no new slot: {:?}",
        rebuilt.modules_skipped
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.slots.len(), 68, "no fresh slot minted");
    assert!(plan.retired_slots.is_empty(), "nothing stays retired");
    assert!(
        plan.retired_keys.is_empty(),
        "revived keys leave the memory"
    );
    assert!(plan.revivable.is_empty(), "revival consumes its clearance");
    let revived: Vec<u32> = delta.new.iter().map(|slot| slot.index).collect();
    assert_eq!(
        revived,
        (0..68).collect::<Vec<_>>(),
        "delta.new reoccupies the old indices"
    );
}

/// Revival needs the same names: a reappearance whose rebuilt slots
/// carry changed names takes fresh slots, never the retired indices
/// — counts from a different function must not continue. (Scan slots
/// without authorized names all read `unknown`, so the change is
/// applied to the rebuilt slots directly, as changed evidence
/// would produce.)
#[test]
fn revival_refused_when_names_change() {
    let module = provider_with_tables(92, "/opt/renamed-pkcs11.so", 1, 4, false);
    let mut plan = scoped_plan(std::slice::from_ref(&module), AdmissionScope::Shared);
    let retired_names = plan.slots[0].names.clone();
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    for slot in &mut rebuilt.slots {
        slot.names = vec!["C_Encrypt".into()];
    }
    assert_ne!(
        rebuilt.slots[0].names, retired_names,
        "the rebuilt names changed"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.slots.len(), 8, "renamed targets take fresh slots");
    assert!(
        delta.new.iter().all(|slot| slot.index >= 4),
        "no retired index is reoccupied"
    );
}

/// Revival needs engine clearance: a retired target that reappears
/// without it takes a fresh slot — an unfinalized retired slot is
/// never reclaimed, even when the budget has room.
#[test]
fn unfinalized_retired_slot_is_never_reused() {
    let provider = provider_with_tables(93, "/opt/return-pkcs11.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Shared);
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert!(plan.revivable.is_empty(), "no clearance without the engine");
    let rebuilt = plan.rebuild_from_sources(&[provider], &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.slots.len(), 136, "fresh slots beside the retired ones");
    assert!(
        delta.new.iter().all(|slot| slot.index >= 68),
        "no retired index is reoccupied"
    );
}

/// Counters publish by position, so retired slots never revive there:
/// under a tight budget the reappearance is refused (charged fresh),
/// and under room it takes fresh indices.
#[test]
fn counters_policy_never_revives_retired_slots() {
    for (budget, refused) in [(100usize, true), (200usize, false)] {
        let policy =
            AdmissionPolicy::counters(crate::capacity::CounterBudget::new(budget as u64).unwrap());
        let provider = provider_with_tables(94, "/opt/counter-pkcs11.so", 1, 68, true);
        let first = build_from_sources_for_policy(
            std::slice::from_ref(&provider),
            &[],
            &PinnedObjects::empty(),
            policy,
        );
        assert_eq!(first.slots.len(), 68);
        let mut plan = first;
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        plan.revivable.clone_from(&plan.retired_keys);
        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(&provider),
            &[],
            &PinnedObjects::empty(),
        );
        if refused {
            assert_eq!(
                slots_of(&rebuilt, 94),
                0,
                "a tight counter budget charges the reappearance fresh"
            );
            assert!(
                !rebuilt.modules_skipped.is_empty(),
                "and refuses it honestly"
            );
        } else {
            let delta = plan.extend_exact(rebuilt).unwrap();
            assert_eq!(plan.slots.len(), 136, "fresh slots beside the retired ones");
            assert!(
                delta.new.iter().all(|slot| slot.index >= 68),
                "no retired index is reoccupied under Counters"
            );
        }
    }
}

/// Plan-level retirement remembers the key: `deactivate` records the
/// retired position beside the key it drops from the attach index.
#[test]
fn deactivate_remembers_the_retired_key() {
    let provider = provider_with_tables(95, "/opt/gone-pkcs11.so", 1, 2, true);
    let mut plan = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Shared);
    plan.deactivate(1);
    assert_eq!(plan.retired_keys.len(), 1);
    let key = AttachKey::of(&plan.slots[1]);
    assert_eq!(
        plan.retired_keys.get(&key),
        Some(&RetiredPositions::at(
            plan.slots[1].descriptor_index != 0,
            1
        )),
        "the retired generation is remembered under its own shape"
    );
    assert!(!plan.slot_by_key.contains_key(&key));
}

/// Tail withdrawal keeps the revival memory consistent: withdrawn
/// cells leave it, surviving cells keep their positions, and excised
/// cells remap theirs.
#[test]
fn tail_withdrawal_keeps_revival_bookkeeping_consistent() {
    let provider = provider_with_tables(96, "/opt/tail-pkcs11.so", 1, 4, true);
    let mut plan = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Shared);
    plan.deactivate(1);
    plan.deactivate(3);
    let key_of = |plan: &AttachPlan, position: usize| AttachKey::of(&plan.slots[position]);
    let key1 = key_of(&plan, 1);
    let key3 = key_of(&plan, 3);
    let sem1 = plan.slots[1].descriptor_index != 0;
    let sem3 = plan.slots[3].descriptor_index != 0;
    plan.revivable.insert(key1, RetiredPositions::at(sem1, 1));
    plan.revivable.insert(key3, RetiredPositions::at(sem3, 3));
    // A wholly inactive tail is withdrawn with its memories.
    plan.withdraw_unlinked_additions(3);
    assert_eq!(plan.slots.len(), 3);
    assert!(
        !plan.retired_keys.contains_key(&key3),
        "withdrawn cells leave memory"
    );
    assert!(
        !plan.revivable.contains_key(&key3),
        "withdrawn cells leave revivable"
    );
    assert_eq!(
        plan.retired_keys.get(&key1),
        Some(&RetiredPositions::at(sem1, 1)),
        "survivors stay"
    );
    assert_eq!(
        plan.revivable.get(&key1),
        Some(&RetiredPositions::at(sem1, 1)),
        "survivors stay revivable"
    );
    // Excising an inactive tail cell remaps the survivors after it.
    plan.deactivate(2);
    let key2 = key_of(&plan, 2);
    let sem2 = plan.slots[2].descriptor_index != 0;
    plan.revivable.insert(key2, RetiredPositions::at(sem2, 2));
    let map = plan.excise_unlinked_tail_cells(1, &BTreeSet::from([1]));
    assert_eq!(map[1], u32::MAX, "the excised cell is gone");
    assert_eq!(plan.slots.len(), 2);
    assert_eq!(
        plan.retired_keys.get(&key2),
        Some(&RetiredPositions::at(sem2, 1)),
        "remapped down"
    );
    assert_eq!(
        plan.revivable.get(&key2),
        Some(&RetiredPositions::at(sem2, 1)),
        "remapped down"
    );
    assert!(
        !plan.retired_keys.contains_key(&key1),
        "excised leaves memory"
    );
}

/// The partial-admission contract: lifecycle first, operation families
/// and object operations next, everything else last.
#[test]
fn partial_admission_ranks_lifecycle_operations_and_rest() {
    use crate::kinds::{Family, Importance, importance};
    for name in [
        "C_Initialize",
        "C_Finalize",
        "C_GetSlotList",
        "C_Login",
        "C_LoginUser",
        "C_GenerateRandom",
    ] {
        assert_eq!(importance(name), Some(Importance::Lifecycle), "{name}");
    }
    for name in [
        "C_GenerateKey",
        "C_CreateObject",
        "C_EncapsulateKey",
        "C_DecapsulateKey",
        "C_SessionCancel",
    ] {
        assert_eq!(importance(name), Some(Importance::Single), "{name}");
    }
    for name in [
        "C_GetInfo",
        "C_CancelFunction",
        "C_CopyObject",
        "C_AsyncJoin",
    ] {
        assert_eq!(importance(name), Some(Importance::Other), "{name}");
    }
    for (name, family) in [
        ("C_SignInit", Family::Sign),
        ("C_Sign", Family::Sign),
        ("C_VerifyFinal", Family::Verify),
        ("C_Encrypt", Family::Encrypt),
        ("C_DecryptUpdate", Family::Decrypt),
        ("C_DigestKey", Family::Digest),
        ("C_FindObjectsFinal", Family::Find),
        ("C_EncryptMessageNext", Family::MessageEncrypt),
        ("C_MessageSignInit", Family::MessageSign),
        ("C_VerifySignatureUpdate", Family::VerifySignature),
    ] {
        assert_eq!(
            importance(name),
            Some(Importance::Operation(family)),
            "{name}"
        );
    }
}

/// A single-table provider with real function names at 8-byte
/// intervals, for tier twins. Heuristic (tiers resolve by ordinal).
fn named_table_provider(inode: u32, path: &str, names: &[&'static str]) -> ReconciledModule {
    let mut module = provider_with_tables(inode, path, 1, names.len(), false);
    let targets: Vec<(&'static str, u32, u64)> = names
        .iter()
        .enumerate()
        .map(|(entry, name)| (*name, inode, (entry * 8) as u64))
        .collect();
    replace_table_targets(&mut module, 0, &targets);
    module
}

/// Function-level partial admission: a 68-entry heuristic provider
/// with 40 slots free under its ceiling attaches its 40 most
/// important endpoints — never refused whole — with a named
/// `(provider_partial)` gap.
#[test]
fn partial_admission_attaches_important_functions() {
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(names.len(), 68);
    let free = 40;
    let filler = provider_with_tables(
        51,
        "/opt/filler.so",
        1,
        MAX_SLOTS as usize - shared_scope_reserve(MAX_SLOTS as usize) - free,
        true,
    );
    let provider = named_table_provider(52, "/opt/trust.so", &names);
    let shared = scoped_plan(&[filler, provider], AdmissionScope::Shared);
    assert_eq!(
        slots_of(&shared, 51),
        MAX_SLOTS as usize - shared_scope_reserve(MAX_SLOTS as usize) - free,
        "filler admitted whole"
    );
    assert_eq!(
        slots_of(&shared, 52),
        40,
        "the 40 most important endpoints attach"
    );
    let partial = refusal_of(&shared, "/opt/trust.so").expect("partial gap reported");
    assert!(
        partial.reason.contains("40 of 68 endpoints attached")
            && partial.reason.contains("(provider_partial)"),
        "needed versus attached: {}",
        partial.reason
    );
    assert!(
        is_provider_partial(&partial.reason) && is_partial_coverage(&partial.reason),
        "recognized as partial coverage: {}",
        partial.reason
    );
    assert!(
        whole_refusal_needed_count(&partial.reason).is_none(),
        "never a whole refusal: {}",
        partial.reason
    );
    let kind = shared
        .refused_modules_typed()
        .find(|(_, skipped, _)| skipped.subject == "/opt/trust.so")
        .map(|(_, _, kind)| kind);
    assert_eq!(kind, Some(RefusalKind::ProviderPartial));
}

/// Function-level partial admission spans published tables: a
/// corroborated 213-demand provider with 100 free attaches 100
/// endpoints across its tables. Published-union atomicity is
/// replaced only on this fallback path.
#[test]
fn partial_admission_spans_published_tables() {
    let mut names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    names.extend(["C_GetInfo", "C_CancelFunction", "C_GetFunctionStatus"]);
    assert_eq!(names.len(), 71);
    let mut provider = provider_with_linked_tables(53, "/opt/softokn.so", 3, 71);
    for table in 0..3 {
        let targets: Vec<(&'static str, u32, u64)> = names
            .iter()
            .enumerate()
            .map(|(entry, name)| (*name, 53, (table * 71 + entry) as u64 * 8))
            .collect();
        replace_table_targets(&mut provider, table, &targets);
    }
    // Small-first decides every filler (each under the provider's
    // demand) before the provider, crowding all but 100 slots.
    let crowded = MAX_SLOTS as usize - 100;
    let mut modules: Vec<ReconciledModule> = (0..10usize)
        .map(|filler| {
            let entries = crowded / 10 + usize::from(filler < crowded % 10);
            provider_with_tables(100 + filler as u32, "/opt/filler.so", 1, entries, true)
        })
        .collect();
    let filled: usize = modules
        .iter()
        .map(|module| module.scanned.tables[0].entries.len())
        .sum();
    assert_eq!(filled, crowded);
    modules.push(provider);
    let shared = scoped_plan(&modules, AdmissionScope::Shared);
    assert_eq!(
        shared.slots.len() - slots_of(&shared, 53),
        filled,
        "fillers admitted whole"
    );
    assert_eq!(slots_of(&shared, 53), 100, "100 endpoints across tables");
    let partial = refusal_of(&shared, "/opt/softokn.so").expect("partial gap reported");
    assert!(
        partial.reason.contains("100 of 213 endpoints attached")
            && partial.reason.contains("(provider_partial)"),
        "needed versus attached: {}",
        partial.reason
    );
    assert!(
        is_provider_partial(&partial.reason) && is_partial_coverage(&partial.reason),
        "recognized as partial coverage: {}",
        partial.reason
    );
}

/// Function-level partial admission keeps operation families
/// closed: an admitted family is admitted whole, and no
/// continuation attaches without its Init — asserted over the
/// built plan's observable slot names.
#[test]
fn partial_admission_keeps_operation_families_closed() {
    let names = [
        "C_Initialize",
        "C_Finalize",
        "C_GetSlotList",
        "C_GetSlotInfo",
        "C_GetTokenInfo",
        "C_OpenSession",
        "C_CloseSession",
        "C_CloseAllSessions",
        "C_GetSessionInfo",
        "C_Login",
        "C_Logout",
        "C_GetMechanismList",
        "C_GetMechanismInfo",
        "C_GenerateRandom",
        "C_SignInit",
        "C_Sign",
        "C_SignUpdate",
        "C_SignFinal",
        "C_VerifyInit",
        "C_Verify",
        "C_VerifyUpdate",
        "C_VerifyFinal",
        "C_EncryptInit",
        "C_Encrypt",
        "C_EncryptUpdate",
        "C_EncryptFinal",
        "C_GetInfo",
        "C_GetFunctionList",
        "C_CancelFunction",
        "C_GetFunctionStatus",
    ];
    let mut provider = provider_with_linked_tables(54, "/opt/family.so", 1, names.len());
    let targets: Vec<(&'static str, u32, u64)> = names
        .iter()
        .enumerate()
        .map(|(entry, name)| (*name, 54, (entry * 8) as u64))
        .collect();
    replace_table_targets(&mut provider, 0, &targets);
    // Small-first decides every filler (each under the provider's
    // demand) before the provider, crowding all but 19 slots.
    let crowded = MAX_SLOTS as usize - 19;
    let mut modules: Vec<ReconciledModule> = (0..73usize)
        .map(|filler| {
            let entries = crowded / 73 + usize::from(filler < crowded % 73);
            provider_with_tables(100 + filler as u32, "/opt/filler.so", 1, entries, true)
        })
        .collect();
    let filled: usize = modules
        .iter()
        .map(|module| module.scanned.tables[0].entries.len())
        .sum();
    assert_eq!(filled, crowded);
    modules.push(provider);
    let shared = scoped_plan(&modules, AdmissionScope::Shared);
    assert_eq!(slots_of(&shared, 54), 19, "tier-0 plus one family plus one");
    let attached: BTreeSet<&str> = shared
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(54))
        .flat_map(|slot| slot.names.iter().map(String::as_str))
        .collect();
    for family in [
        ["C_SignInit", "C_Sign", "C_SignUpdate", "C_SignFinal"],
        [
            "C_VerifyInit",
            "C_Verify",
            "C_VerifyUpdate",
            "C_VerifyFinal",
        ],
        [
            "C_EncryptInit",
            "C_Encrypt",
            "C_EncryptUpdate",
            "C_EncryptFinal",
        ],
    ] {
        let present = family
            .iter()
            .filter(|name| attached.contains(*name))
            .count();
        assert!(
            present == 0 || present == family.len(),
            "a family admits whole or not at all: {family:?} has {present} attached"
        );
    }
    assert!(
        ["C_SignInit", "C_VerifyInit", "C_EncryptInit"]
            .iter()
            .any(|init| attached.contains(*init)),
        "one family fits beside tier-0: {attached:?}"
    );
}

/// Operator-attested modules stay whole-or-refused: a manifest
/// module over budget is refused whole, never attached in part.
#[test]
fn partial_admission_refuses_manifest_modules_whole() {
    let functions: Vec<FunctionRecord> = (0..MAX_SLOTS as u64 + 1)
        .map(|entry| resolved("C_Sign", 0x1000 + entry * 8))
        .collect();
    let manifest = manifest_with(functions);
    let plan = build_from_sources_with(
        &[],
        std::slice::from_ref(&manifest),
        &[],
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        None,
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Shared,
        false,
    );
    assert_eq!(plan.slots.len(), 0, "nothing attaches");
    assert_eq!(plan.modules_skipped.len(), 1, "{:?}", plan.modules_skipped);
    assert!(
        !is_partial_coverage(&plan.modules_skipped[0].reason),
        "a manifest module is refused whole: {}",
        plan.modules_skipped[0].reason
    );
}
