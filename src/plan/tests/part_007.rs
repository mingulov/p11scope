
#[test]
fn a_manifest_over_the_ceiling_is_refused_whole_and_names_the_module() {
    let m = manifest_with(
        (0..(MAX_SLOTS as u64 + 1))
            .map(|i| resolved("C_Sign", i * 8))
            .collect(),
    );
    let p = build(&m);
    assert!(p.slots.is_empty(), "a prefix is never attached");
    assert!(p.modules.is_empty());
    assert_eq!(
        p.entries_seen,
        MAX_SLOTS as usize + 1,
        "decoded occurrences survive refusal"
    );
    assert_eq!(p.modules_skipped.len(), 1);
    assert_eq!(p.modules_skipped[0].subject, "/opt/p11.so");
    assert!(
        p.modules_skipped[0]
            .reason
            .contains(&format!("{}", MAX_SLOTS + 1))
            && p.modules_skipped[0]
                .reason
                .contains(&format!("{MAX_SLOTS}")),
        "{:?}",
        p.modules_skipped[0]
    );
}

/// A manifest and the scan describing the *same object* are one module with one
/// slot space, not two rivals: treating them as two would mark every corroborated
/// target COUNT_ONLY and force PARTIAL, turning `--manifest` into a trapdoor.
#[test]
fn a_manifest_and_a_scan_of_the_same_object_are_one_module() {
    use crate::discovery::scan::ScannedInterface;

    let mut m = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Login", 0x50)]);
    // Both sources describe the same one standard interface of the same
    // provider — the shape that made the old sum report two.
    m.surfaces[0].source = SurfaceSource::Interface {
        index: 0,
        raw_name_hex: Some("504b4353203131".into()),
        name_lossy: Some("PKCS 11".into()),
        name_error: None,
        flags: 1,
        classification: InterfaceClassification::ExactStandard,
    };
    let mut scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10, 0x60]);
    scanned.scanned.tables[0].entries[1].name = "C_Verify";
    scanned.scanned.interfaces = vec![ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: Some("PKCS 11".into()),
        name_private: Some(b"PKCS 11".to_vec()),
        flags: 1,
        table: Some(0),
    }];

    let p = build_from_test_sources(std::slice::from_ref(&scanned), std::slice::from_ref(&m));
    assert_eq!(p.modules.len(), 1, "{:?}", p.modules);
    assert_eq!(p.modules[0].source, "scan+manifest");
    assert_eq!(p.module_ambiguous, 0, "corroboration is not ambiguity");
    // The union: 0x10 from both, 0x60 only the scan saw, 0x50 only the manifest.
    let offsets: Vec<u64> = p.slots.iter().map(|s| s.file_offset).collect();
    assert_eq!(offsets, vec![0x10, 0x60, 0x50]);
    for slot in &p.slots {
        assert_eq!(slot.module_ids, vec![ModuleId(0)], "{slot:?}");
        assert!(!slot.semantic_ambiguous, "{slot:?}");
    }
    // Both sources' tables stay visible as evidence — they declare their own
    // source, so two entries for one table is honest. `interfaces` is a flat
    // count with nowhere to say that, so it must never double.
    assert_eq!(p.modules[0].tables.len(), 2);
    assert_eq!(
        p.modules[0].interfaces, 1,
        "one provider, one interface, described twice"
    );
}

#[test]
fn an_oversized_scan_cannot_be_reattached_through_a_manifest_subset() {
    let later = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 99,
    };
    let scanned = [
        scanned_with(
            TEST_OBJECT,
            "/opt/p11.so",
            (0..MAX_SLOTS + 1).map(|i| u64::from(i) * 8),
        ),
        scanned_with(later, "/opt/later.so", [0x9000, 0x9010]),
    ];
    let manifest = manifest_with(vec![resolved("C_Sign", 0)]);

    let p = build_from_test_sources(&scanned, std::slice::from_ref(&manifest));
    assert_eq!(p.slots.len(), 2, "only the later distinct module fits");
    assert!(
        p.slots
            .iter()
            .all(|slot| slot.object == PinnedObjectId(later.inode as u32))
    );
    assert_eq!(p.modules.len(), 1);
    assert_eq!(p.modules[0].path, "/opt/later.so");
    assert_eq!(p.modules[0].source, "scan");
    assert_eq!(p.modules_skipped.len(), 1);
    assert_eq!(p.modules_skipped[0].subject, "/opt/p11.so");
    assert!(
        p.modules_skipped[0]
            .reason
            .contains(&format!("module needs {} more", MAX_SLOTS + 1))
    );
    assert!(p.modules_skipped[0].reason.contains("0 are in use"));
}

#[test]
fn an_overflowing_scan_manifest_union_refuses_the_whole_module() {
    let later = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 99,
    };
    let scanned = [
        scanned_with(TEST_OBJECT, "/opt/p11.so", [0, 8]),
        scanned_with(later, "/opt/later.so", [0x9000, 0x9010]),
    ];
    let manifest = manifest_with(
        (0..u64::from(MAX_SLOTS + 1))
            .map(|i| resolved("C_Sign", i * 8))
            .collect(),
    );

    let p = build_from_test_sources(&scanned, std::slice::from_ref(&manifest));
    assert_eq!(
        p.slots.len(),
        2,
        "no scan prefix of the refused module remains"
    );
    assert!(
        p.slots
            .iter()
            .all(|slot| slot.object == PinnedObjectId(later.inode as u32))
    );
    assert_eq!(p.modules.len(), 1);
    assert_eq!(p.modules[0].path, "/opt/later.so");
    assert_eq!(
        p.modules[0].tables.len(),
        1,
        "later-module evidence stays complete"
    );
    assert_eq!(p.modules_skipped.len(), 1);
    assert_eq!(p.modules_skipped[0].subject, "/opt/p11.so");
    assert!(
        p.modules_skipped[0]
            .reason
            .contains(&format!("module needs {} more", MAX_SLOTS + 1))
    );
    assert!(p.modules_skipped[0].reason.contains("0 are in use"));
}

#[test]
fn module_of_slot_names_one_module_or_nobody() {
    let m = manifest_with(vec![resolved("C_Sign", 0x10)]);
    let p = build(&m);
    assert_eq!(p.module_of_slot(0), Some(ModuleId(0)));
    assert_eq!(p.module_of_slot(7), None, "unknown slot");
}

fn exact_module(id: u32, object: PinnedObjectId) -> ModuleSummary {
    ModuleSummary {
        id: ModuleId(id),
        object,
        key: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: u64::from(object.0),
        },
        path: format!("/opt/module{}.so", object.0),
        tables: vec![],
        interfaces: 0,
        source: "manifest",
        corroborated: false,
        skipped: vec![],
        admission_class: None,
    }
}

fn exact_slot(
    index: u32,
    object: PinnedObjectId,
    file_offset: u64,
    descriptor_index: u32,
    module_ids: Vec<ModuleId>,
) -> Slot {
    Slot {
        index,
        descriptor_index,
        object,
        object_path: format!("/proc/self/fd/{}", object.0),
        file_offset,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: descriptor_index != 0,
        semantic_ambiguous: descriptor_index == 0,
        fork_safe: false,
        module_ids,
    }
}

fn exact_plan(slots: Vec<Slot>, modules: Vec<ModuleSummary>) -> AttachPlan {
    let mut plan = AttachPlan::from_slots(slots);
    plan.modules = modules;
    plan.entries_seen = plan.slots.len();
    plan
}

#[cfg(feature = "wide-detailed-2112")]
#[test]
fn wide_detailed_admits_all_2112_exact_targets_and_refuses_2113_whole() {
    let object = PinnedObjectId(7);
    let slots: Vec<_> = (0..2_113)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![]))
        .collect();
    let admitted =
        AttachPlan::from_slots_with_policy(slots[..2_112].to_vec(), AdmissionPolicy::detailed())
            .expect("all 2,112 distinct physical offsets must fit the wide profile");
    assert_eq!(admitted.slots.len(), 2_112);
    assert_eq!(admitted.slots[2_111].index, 2_111);
    let error = AttachPlan::from_slots_with_policy(slots, AdmissionPolicy::detailed())
        .expect_err("2,113 endpoints must be refused before any attachment");
    assert!(error.contains("2113") && error.contains("2112"), "{error}");
}

#[test]
fn sized_detailed_policy_caps_admission_at_the_host_budget() {
    // A 256-CPU, 2 GiB host sizes the Detailed ceiling to 662 (wide;
    // the 512 build clamps the same request to its own ceiling): the
    // last admitted endpoint fits and the next is refused naming it.
    let sized = 662.min(MAX_SLOTS);
    let policy = AdmissionPolicy::detailed_sized(662);
    let object = PinnedObjectId(11);
    let slots: Vec<_> = (0..sized + 1)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![]))
        .collect();
    let admitted = AttachPlan::from_slots_with_policy(slots[..sized as usize].to_vec(), policy)
        .expect("the sized ceiling must admit exactly its endpoints");
    assert_eq!(admitted.slots.len(), sized as usize);
    let error = AttachPlan::from_slots_with_policy(slots, policy)
        .expect_err("one past the sized ceiling must be refused");
    assert!(
        error.contains(&(sized + 1).to_string()) && error.contains(&format!("{sized}")),
        "{error}"
    );
    // The default stays the compiled ceiling.
    assert_eq!(
        AdmissionPolicy::detailed(),
        AdmissionPolicy::Detailed(crate::capacity::DetailedBudget::compiled())
    );
}

fn provisional_plan(object: PinnedObjectId) -> AttachPlan {
    exact_plan(vec![], vec![exact_module(0, object)])
}

#[test]
fn interface_only_helper_inventory_reaches_count_only_selection_plan() {
    let dir = tempfile::tempdir().unwrap();
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/discover/tests/fixture");
    let helper = dir.path().join("helper.so");
    let provider = dir.path().join("provider.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-Wl,-soname,helper.so", "-o"])
            .arg(&helper)
            .arg(fixtures.join("helper.c"))
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-DINTERFACE_ONLY_FIXTURE=1", "-o"])
            .arg(&provider)
            .arg(fixtures.join("provider.c"))
            .arg(&helper)
            .arg(format!("-Wl,-rpath,{}", dir.path().display()))
            .status()
            .unwrap()
            .success()
    );
    let manifest = selection_recovery_tests::acquire_manifest(&provider);
    assert_eq!(manifest.interface_list, Acquisition::Absent);
    assert_eq!(manifest.surfaces[0].acquisition, Acquisition::Absent);
    assert!(crate::manifest_input::validate_structure(&manifest).is_empty());
    let pins = crate::discovery::identity::pin_manifest_objects(&manifest).unwrap();
    let mut plan = build_from_sources(&[], std::slice::from_ref(&manifest), &pins);
    assert!(plan.slots.is_empty());
    assert_eq!(plan.modules.len(), 1);
    let allocated = plan.clone();
    for (_, targets) in crate::discovery::engine::manifest_selection_targets(&manifest, &pins) {
        plan.add_selection_table(&allocated, ModuleId(0), targets)
            .unwrap();
    }
    assert_eq!(plan.slots.len(), 92);
    assert!(plan.slots.iter().all(|slot| slot.descriptor_index == 0
        && !slot.semantic_authorized
        && slot.semantics == SlotSemantics::COUNT_ONLY));
    assert!(
        plan.slots
            .iter()
            .any(|slot| slot.names == ["C_MessageVerifyFinal"])
    );
}

fn selection_target(
    object: PinnedObjectId,
    file_offset: u64,
    name: &'static str,
) -> SelectionTableTarget {
    SelectionTableTarget::provider_local(
        object,
        format!("/proc/self/fd/{}", object.0),
        file_offset,
        name,
    )
}

#[test]
fn selection_table_reuses_inventory_key_without_descriptor_downgrade() {
    let object = PinnedObjectId(7);
    let inventory = exact_slot(0, object, 0x10, 1, vec![ModuleId(0)]);
    let allocated = exact_plan(vec![inventory.clone()], vec![exact_module(0, object)]);
    let mut rebuilt = allocated.clone();

    rebuilt
        .add_selection_table(
            &allocated,
            ModuleId(0),
            [selection_target(object, 0x10, "C_Verify")],
        )
        .unwrap();

    assert_eq!(rebuilt.slots.len(), 1);
    let reused = &rebuilt.slots[0];
    assert_eq!(reused.descriptor_index, inventory.descriptor_index);
    assert_eq!(reused.semantics, inventory.semantics);
    assert_eq!(reused.semantic_authorized, inventory.semantic_authorized);
    assert_eq!(reused.semantic_ambiguous, inventory.semantic_ambiguous);
    assert_eq!(reused.fork_safe, inventory.fork_safe);
    assert_eq!(reused.module_ids, inventory.module_ids);
    assert_eq!(reused.names, ["C_Sign", "C_Verify"]);
    assert!(reused.aliased);
    let mut expected = allocated.clone();
    expected.slots[0].names.push("C_Verify".into());
    expected.slots[0].aliased = true;
    // The selected position is disclosed too (review answer (c)); a
    // selection table has no table location.
    expected.slot_ordinals.insert(
        AttachKey::of(&expected.slots[0]),
        BTreeSet::from([SlotOrdinal {
            table_file_offset: None,
            ordinal: standard_ordinal("C_Verify").unwrap(),
        }]),
    );
    assert_eq!(rebuilt, expected, "only finite alias metadata may change");
    assert_eq!(rebuilt.module_of_slot(0), Some(ModuleId(0)));
}

#[test]
fn selection_table_coalesces_physical_keys_and_extends_with_ordinary_delta() {
    let object = PinnedObjectId(7);
    let allocated = exact_plan(vec![], vec![exact_module(0, object)]);
    let mut rebuilt = allocated.clone();

    rebuilt
        .add_selection_table(
            &allocated,
            ModuleId(0),
            [
                selection_target(object, 0x10, "C_Sign"),
                selection_target(object, 0x10, "C_Verify"),
                selection_target(object, 0x20, "C_Encrypt"),
            ],
        )
        .unwrap();

    assert_eq!(rebuilt.slots.len(), 2);
    assert_eq!(rebuilt.slots[0].names, ["C_Sign", "C_Verify"]);
    assert!(rebuilt.slots[0].aliased);
    assert_eq!(rebuilt.slots[1].names, ["C_Encrypt"]);
    for slot in &rebuilt.slots {
        assert_eq!(slot.descriptor_index, 0);
        assert_eq!(slot.semantics, SlotSemantics::COUNT_ONLY);
        assert!(!slot.semantic_authorized);
        assert!(!slot.semantic_ambiguous);
        assert!(!slot.fork_safe);
        assert_eq!(slot.module_ids, [ModuleId(0)]);
    }

    let mut committed = allocated;
    let delta = committed.extend_exact(rebuilt).unwrap();
    assert_eq!(
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>(),
        [0, 1]
    );
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
}

#[test]
fn selection_table_capacity_refusal_mutates_nothing() {
    let object = PinnedObjectId(7);
    let slots = (0..MAX_SLOTS)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![ModuleId(0)]))
        .collect();
    let allocated = exact_plan(slots, vec![exact_module(0, object)]);
    let mut rebuilt = exact_plan(vec![], vec![exact_module(0, object)]);
    let before = rebuilt.clone();

    assert!(
        rebuilt
            .add_selection_table(
                &allocated,
                ModuleId(0),
                [
                    selection_target(object, 0x10000, "C_Sign"),
                    selection_target(object, 0x10008, "C_Verify"),
                ],
            )
            .is_err()
    );
    assert_eq!(rebuilt, before, "a refused table cannot leave a prefix");
}

#[test]
fn selection_table_capacity_counts_pending_overlap_and_retired_allocations() {
    let object = PinnedObjectId(7);
    let allocated_slots = (0..MAX_SLOTS - 2)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![ModuleId(0)]))
        .collect();
    let allocated = exact_plan(allocated_slots, vec![exact_module(0, object)]);
    let pending = exact_slot(0, object, 0x10000, 1, vec![ModuleId(0)]);
    let mut fits = exact_plan(vec![pending.clone()], vec![exact_module(0, object)]);
    fits.add_selection_table(
        &allocated,
        ModuleId(0),
        [
            selection_target(object, pending.file_offset, "C_Verify"),
            selection_target(object, 0x10008, "C_Encrypt"),
        ],
    )
    .unwrap();
    assert_eq!(
        fits.slots.len(),
        2,
        "the overlapping target is not charged twice"
    );
    let mut committed = allocated.clone();
    assert_eq!(committed.extend_exact(fits).unwrap().new.len(), 2);
    assert_eq!(committed.slots.len(), MAX_SLOTS as usize);

    let mut overflows = exact_plan(vec![pending], vec![exact_module(0, object)]);
    let before = overflows.clone();
    assert!(
        overflows
            .add_selection_table(
                &allocated,
                ModuleId(0),
                [
                    selection_target(object, 0x10000, "C_Verify"),
                    selection_target(object, 0x10008, "C_Encrypt"),
                    selection_target(object, 0x10010, "C_Decrypt"),
                ],
            )
            .is_err()
    );
    assert_eq!(
        overflows, before,
        "pending over-budget work leaves no prefix"
    );

    let retired_key = 0x20000;
    let mut retired = exact_plan(
        vec![exact_slot(0, object, retired_key, 0, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    retired.deactivate(0);
    let mut rebuilt = exact_plan(vec![], vec![exact_module(0, object)]);
    rebuilt
        .add_selection_table(
            &retired,
            ModuleId(0),
            [selection_target(object, retired_key, "C_Sign")],
        )
        .unwrap();
    let delta = retired.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new[0].index, 1, "a retired key gets a fresh slot");
}

#[test]
fn selection_table_rejects_missing_or_wrong_provider_without_mutation() {
    let object = PinnedObjectId(7);
    let allocated = exact_plan(vec![], vec![exact_module(0, object)]);
    let mut rebuilt = allocated.clone();
    let before = rebuilt.clone();

    assert!(
        rebuilt
            .add_selection_table(
                &allocated,
                ModuleId(9),
                [selection_target(object, 0x10, "C_Sign")],
            )
            .is_err()
    );
    assert_eq!(rebuilt, before);
    assert!(
        rebuilt
            .add_selection_table(
                &allocated,
                ModuleId(0),
                [selection_target(PinnedObjectId(8), 0x10, "C_Sign")],
            )
            .is_err()
    );
    assert_eq!(rebuilt, before);
}

#[test]
fn provisional_get_function_list_seed_is_count_only_without_table_evidence() {
    let object = PinnedObjectId(7);
    let mut plan = provisional_plan(object);

    let inserted = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();

    assert_eq!(inserted.index, 0);
    assert_eq!(inserted.descriptor_index, 0);
    assert_eq!(inserted.names, ["C_GetFunctionList"]);
    assert!(!inserted.semantic_authorized);
    assert!(!inserted.semantic_ambiguous);
    assert!(!inserted.aliased);
    assert!(!inserted.fork_safe);
    assert_eq!(inserted.module_ids, [ModuleId(0)]);
    assert!(plan.modules[0].tables.is_empty());
    assert!(plan.surfaces.is_empty());
    assert_eq!(plan.entries_seen, 0);
    assert_eq!(plan.provisional_get_function_list.len(), 1);
}

// Fix round 1 removed the seed-topology tests with
// `object_attached_only_through_seeds`: the pending rule lives in
// `Engine::owned_publication_pending`, pinned by engine tests E1-E9.
/// View-collapse fix8 F1: a provisional seed whose retired key
/// cleared revivable reoccupies its old cell instead of burning a
/// fresh one per retry. Without clearance, at a wrong position, or
/// against a mismatched retired slot, the seed fails closed to a
/// fresh cell.
#[test]
fn provisional_seed_revives_a_cleared_retired_cell_in_place() {
    let object = PinnedObjectId(7);
    let mut plan = provisional_plan(object);
    let seed = |file_offset| ProvisionalGetFunctionList {
        module: ModuleId(0),
        object,
        object_path: "/opt/p11.so".into(),
        file_offset,
    };
    let first = plan
        .add_provisional_get_function_list(seed(0x10))
        .unwrap()
        .unwrap();
    assert_eq!(first.index, 0);
    let key = AttachKey::of(&first);
    plan.deactivate(0);
    assert_eq!(plan.slot_index_for_key(key), None);
    // No clearance: a fresh cell, fail closed.
    let fresh = plan
        .add_provisional_get_function_list(seed(0x10))
        .unwrap()
        .unwrap();
    assert_eq!(fresh.index, 1);
    assert_eq!(plan.slots.len(), 2);
    plan.deactivate(1);
    // A clearance for a position with no retired memory fails
    // closed at validation (the retired key sits at 1, not 99).
    plan.set_revivable(BTreeMap::from([(key, RetiredPositions::at(false, 99))]));
    assert!(plan.validate_slot_index().is_err());
    // The cleared, matching cell revives in place: same index, no
    // growth, key re-indexed, retirement cleared, still valid.
    plan.set_revivable(BTreeMap::from([(key, RetiredPositions::at(false, 1))]));
    let revived = plan
        .add_provisional_get_function_list(seed(0x10))
        .unwrap()
        .unwrap();
    assert_eq!(revived.index, 1);
    assert_eq!(plan.slots.len(), 2);
    assert_eq!(plan.slot_index_for_key(key), Some(1));
    assert!(!plan.retired_slots().contains(&1));
    assert!(plan.validate_slot_index().is_ok());
    // Active again: a repeat placement is a no-op.
    assert!(
        plan.add_provisional_get_function_list(seed(0x10))
            .unwrap()
            .is_none()
    );
    // A retired slot that no longer matches fails closed even with
    // a position-matching clearance.
    let other = plan
        .add_provisional_get_function_list(seed(0x20))
        .unwrap()
        .unwrap();
    let other_key = AttachKey::of(&other);
    plan.deactivate(other.index);
    plan.slots[other.index as usize].names = vec!["C_Sign".into()];
    plan.set_revivable(BTreeMap::from([(
        other_key,
        RetiredPositions::at(false, other.index as usize),
    )]));
    let fresh = plan
        .add_provisional_get_function_list(seed(0x20))
        .unwrap()
        .unwrap();
    assert_eq!(fresh.index, 3);
    assert!(plan.validate_slot_index().is_ok());
}

/// F6: a provisional seed from a new pin of the same verified file
/// reoccupies the retired seed cell instead of burning one per pin
/// generation; a missing identity fails closed to a fresh cell.
#[test]
fn provisional_seed_revives_a_same_file_new_pin() {
    let old = PinnedObjectId(7);
    let new = PinnedObjectId(9);
    let seed = |object| ProvisionalGetFunctionList {
        module: ModuleId(0),
        object,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
    };
    let mut plan = provisional_plan(old);
    plan.object_identities
        .insert(old, test_identity(7, "sha-seed"));
    let first = plan
        .add_provisional_get_function_list(seed(old))
        .unwrap()
        .unwrap();
    assert_eq!(first.index, 0);
    plan.deactivate(0);
    plan.revivable.clone_from(&plan.retired_keys);
    plan.modules[0].object = new;
    plan.modules[0].key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 9,
    };
    // Missing identity on the returning side: fail closed.
    let fresh = plan
        .add_provisional_get_function_list(seed(new))
        .unwrap()
        .unwrap();
    assert_eq!(fresh.index, 1, "no identity, no reclaim");
    plan.deactivate(1);
    plan.forget_retired_key(1);
    plan.revivable.clone_from(&plan.retired_keys);
    plan.object_identities
        .insert(new, test_identity(7, "sha-seed"));
    let revived = plan
        .add_provisional_get_function_list(seed(new))
        .unwrap()
        .unwrap();
    assert_eq!(revived.index, 0, "the same file reoccupies the seed cell");
    assert_eq!(plan.slots.len(), 2);
    assert_eq!(plan.provisional_get_function_list.len(), 1);
    assert!(plan.validate_slot_index().is_ok());
}

/// Seed path (tier-3 review of port3 fix2): a new pin's
/// `C_GetFunctionList` seed forward-flips onto another pin's
/// retired semantic cell of the same file — the seed-path side of
/// the cross-pin forward flip. The retired cell carries exactly
/// `C_GetFunctionList` under the merge-decoded nonzero descriptor
/// (its semantics still read count-only); the seed reoccupies
/// index 0 count-only, clears the retirement, and stays
/// sole-owned and valid. Without the flip the seed burns a fresh
/// index 1.
#[test]
fn provisional_seed_forward_flips_onto_a_retired_semantic_cell() {
    let old = PinnedObjectId(7);
    let new = PinnedObjectId(9);
    let seed = |object| ProvisionalGetFunctionList {
        module: ModuleId(0),
        object,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
    };
    let identity = test_identity(7, "sha-seed-flip");
    let mut plan = provisional_plan(old);
    plan.object_identities.insert(old, identity.clone());
    let first = plan
        .add_provisional_get_function_list(seed(old))
        .unwrap()
        .unwrap();
    assert_eq!(first.index, 0);
    // Promote the seed cell to the shape merge builds for an
    // authorized published `C_GetFunctionList`: the decoded
    // descriptor is nonzero even though its semantics read
    // count-only, so the retirement below is a semantic one.
    let (descriptor, ambiguous) =
        crate::kinds::descriptor_index(&["C_GetFunctionList".to_string()]);
    assert_ne!(descriptor, 0, "the decoded descriptor is semantic-shaped");
    assert!(!ambiguous);
    let slot = &mut plan.slots[0];
    slot.descriptor_index = descriptor;
    slot.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    slot.semantic_authorized = true;
    plan.deactivate(0);
    assert_eq!(plan.slot_index_for_key(AttachKey::of(&first)), None);
    plan.revivable.clone_from(&plan.retired_keys);
    plan.modules[0].object = new;
    plan.modules[0].key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 9,
    };
    plan.object_identities.insert(new, identity);
    let revived = plan
        .add_provisional_get_function_list(seed(new))
        .unwrap()
        .unwrap();
    assert_eq!(
        revived.index, 0,
        "the seed forward-flips onto the retired semantic cell"
    );
    assert_eq!(revived.descriptor_index, 0);
    assert!(!revived.semantic_authorized);
    assert_eq!(revived.names, ["C_GetFunctionList"]);
    assert_eq!(plan.slots.len(), 1, "no fresh cell burns");
    assert_eq!(plan.slot_index_for_key(AttachKey::of(&revived)), Some(0));
    assert!(!plan.retired_slots().contains(&0));
    assert_eq!(plan.module_of_slot(0), Some(ModuleId(0)));
    assert_eq!(plan.module_ambiguous, 0);
    assert_eq!(plan.provisional_get_function_list.len(), 1);
    assert!(plan.validate_slot_index().is_ok());
}

#[test]
fn tableless_rebuild_carries_provisional_without_attach_delta() {
    let object = PinnedObjectId(42);
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(object.0),
    };
    let mut plan = provisional_plan(object);
    let seeded = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();
    let mut tableless = scanned_with(key, "/opt/p11.so", []);
    tableless.scanned.tables.clear();
    tableless.entry_objects.clear();
    tableless.forward_verified.clear();

    let rebuilt = plan.rebuild_from_sources(&[tableless], &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.entries_seen, 0);
    assert_eq!(rebuilt.slots, [seeded]);
    assert_eq!(rebuilt.provisional_get_function_list.len(), 1);

    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.provisional_get_function_list.len(), 1);
}

#[test]
fn real_table_reuses_provisional_slot_and_removes_marker() {
    let object = PinnedObjectId(42);
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(object.0),
    };
    let mut plan = provisional_plan(object);
    let seeded = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();
    let mut table = scanned_with(key, "/opt/p11.so", [0x10]);
    table.scanned.tables[0].entries[0].name = "C_GetFunctionList";

    let rebuilt = plan.rebuild_from_sources(&[table], &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.entries_seen, 1);
    assert!(rebuilt.provisional_get_function_list.is_empty());
    assert_eq!(rebuilt.slots.len(), 1);
    assert_eq!(rebuilt.slots[0].index, seeded.index);

    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert!(plan.provisional_get_function_list.is_empty());
    assert_eq!(plan.entries_seen, 1);
    assert_eq!(plan.slots[0].names, ["C_GetFunctionList"]);
}

#[test]
fn provider_retirement_prunes_provisional_marker_with_slot() {
    let object = PinnedObjectId(7);
    let mut plan = provisional_plan(object);
    let seeded = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();

    let retired = plan.retire_unpinned_targets(&PinnedObjects::empty(), 0);
    assert_eq!(retired.as_slice(), std::slice::from_ref(&seeded));
    assert!(!plan.is_active(seeded.index));
    assert!(plan.provisional_get_function_list.is_empty());
}

#[test]
fn latched_ambiguity_keeps_a_provisional_target_through_tableless_rebuild() {
    let object = PinnedObjectId(42);
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(object.0),
    };
    let mut plan = provisional_plan(object);
    let seeded = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();
    let mut ambiguous = plan.clone();
    ambiguous.aggregate_owners[0] = AggregateOwner::Ambiguous;

    assert!(plan.latch_ambiguity_from(&ambiguous));
    assert!(plan.validate_slot_index().is_ok());
    assert_eq!(plan.module_of_slot(seeded.index), None);
    assert!(plan.slot_is_module_ambiguous(seeded.index));
    assert_eq!(plan.provisional_get_function_list.len(), 1);

    let mut tableless = scanned_with(key, "/opt/p11.so", []);
    tableless.scanned.tables.clear();
    tableless.entry_objects.clear();
    tableless.forward_verified.clear();
    let rebuilt = plan.rebuild_from_sources(&[tableless], &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.provisional_get_function_list.len(), 1);
    assert!(plan.slot_is_module_ambiguous(seeded.index));

    let mut table = scanned_with(key, "/opt/p11.so", [0x10]);
    table.scanned.tables[0].entries[0].name = "C_GetFunctionList";
    let rebuilt = plan.rebuild_from_sources(&[table], &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert!(plan.provisional_get_function_list.is_empty());
    assert_eq!(plan.slots[seeded.index as usize].descriptor_index, 0);
    assert!(plan.slot_is_module_ambiguous(seeded.index));
}
