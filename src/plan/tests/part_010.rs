
/// A provider that changed as well as grew: it no longer lists some
/// endpoints it had, and its growth does not fit. The dropped endpoints
/// retire exactly as before G-03, the ones it still lists stay attached,
/// and the growth is omitted: the provider is partially covered.
#[test]
fn a_changed_provider_whose_growth_is_refused_retires_only_what_it_dropped() {
    let existing = PinnedObjectId(10);
    let (mut plan, _) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS - 1, 0);
    let still_listed = MAX_SLOTS - 11;
    let changed = scanned_with(
        scanned_key(existing),
        "/proc/self/fd/10",
        (0..still_listed)
            .map(|index| u64::from(index) * 8)
            .chain([u64::from(MAX_SLOTS) * 8, u64::from(MAX_SLOTS + 1) * 8]),
    );
    let allocated = plan.slots.len();

    let rebuilt = plan.rebuild_from_sources(&[changed], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.slots.len(), still_listed as usize);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert!(is_growth_omission(&omission.reason), "{omission:?}");
    assert!(
        omission.reason.starts_with("admitted module needs 2 more;"),
        "{omission:?}"
    );
    assert!(
        omission
            .reason
            .contains(&format!("kept its {still_listed} attached endpoints")),
        "{omission:?}"
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty() && delta.replace.is_empty());
    assert_eq!(
        delta
            .retire
            .iter()
            .map(|slot| slot.index)
            .collect::<Vec<_>>(),
        (still_listed..MAX_SLOTS - 1).collect::<Vec<_>>(),
        "only the dropped endpoints retire"
    );
    assert!((0..still_listed).all(|slot| plan.is_active(slot)));
    assert_eq!(plan.active_slot_count(), still_listed as usize);
    assert_eq!(plan.slots.len(), allocated, "nothing is allocated");
    assert_eq!(plan.modules_skipped.len(), 1);
}

/// A provider whose sources list none of the endpoints it had is handled
/// exactly as before G-03: refused whole when its listing does not fit,
/// admitted on that listing when it does — its old endpoints retire
/// either way. It is never admitted on no endpoint behind a growth record.
#[test]
fn a_provider_that_lists_none_of_its_endpoints_is_handled_as_before() {
    let existing = PinnedObjectId(10);
    let path = "/proc/self/fd/10";
    let admitted = MAX_SLOTS - 1;
    let beyond = |count: u32| (admitted..admitted + count).map(|index| u64::from(index) * 8);

    let (mut plan, _) = grown_provider(existing, path, admitted, 0);
    let rebuilt = plan.rebuild_from_sources(
        &[scanned_with(scanned_key(existing), path, beyond(2))],
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        rebuilt.modules.is_empty(),
        "refused whole, never admitted on no endpoint: {:?}",
        rebuilt.modules_skipped
    );
    assert!(rebuilt.slots.is_empty());
    assert_eq!(
        rebuilt.modules_skipped,
        [Skipped {
            subject: path.into(),
            reason: format!(
                "module needs 2 more; only {MAX_SLOTS} attach slots are available; \
                     {admitted} are in use ({admitted} active, 0 retired) - refusing to attach \
                     a prefix; to capture one provider, name it with --module <path>; to free \
                     slots, exclude an unneeded module with --exclude-module <name>"
            ),
        }]
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), admitted as usize);
    assert!(delta.new.is_empty());
    assert_eq!(plan.active_slot_count(), 0);

    let (mut plan, _) = grown_provider(existing, path, admitted, 0);
    let rebuilt = plan.rebuild_from_sources(
        &[scanned_with(scanned_key(existing), path, beyond(1))],
        &[],
        &PinnedObjects::empty(),
    );
    assert!(rebuilt.modules_skipped.is_empty());
    assert_eq!(rebuilt.slots.len(), 1);
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), admitted as usize);
    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, admitted);
    assert_eq!(plan.active_slot_count(), 1);
}

/// The published-union refusal rather than the strongest table's: the
/// admitted provider's strongest table is the one it has attached, and
/// its new published table does not fit. The attached table stays and
/// the new one is omitted, never spilled.
#[test]
fn a_published_union_refusal_keeps_the_admitted_table() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable, order_tables_by_evidence};

    let existing = PinnedObjectId(10);
    let key = scanned_key(existing);
    // The provider was admitted from its one published table.
    let mut admitted = scanned_with(
        key,
        "/proc/self/fd/10",
        (0..MAX_SLOTS - 4).map(|index| u64::from(index) * 8),
    );
    admitted.scanned.tables[0].live_return = true;
    let mut plan = build_from_test_sources(std::slice::from_ref(&admitted), &[]);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize - 4);
    // A published scan table authorizes names, never semantics: its
    // slots are count-only, like an unlinked table's.
    assert!(plan.slots.iter().all(|slot| slot.names == ["C_Sign"]
        && slot.descriptor_index == 0
        && !slot.semantic_authorized));
    let mut grown = admitted;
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
    // Equal published evidence keeps discovery order: the attached table
    // stays the strongest, so its demand is zero and only the published
    // union can refuse.
    assert_eq!(
        order_tables_by_evidence(
            &grown.scanned.tables,
            &grown.scanned.interfaces,
            &[],
            &[],
            &ObjectExports::NONE,
        ),
        [0, 1]
    );
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources(&[grown], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.slots.len(), MAX_SLOTS as usize - 4);
    assert_eq!(rebuilt.uncorroborated_candidates, 0);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert!(
        omission.reason.starts_with("admitted module needs 8 more;"),
        "{omission:?}"
    );
    assert!(
        omission
            .reason
            .contains(&format!("kept its {} attached endpoints", MAX_SLOTS - 4)),
        "{omission:?}"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty());
    assert_eq!(plan.slots, before.slots);
}

/// One object mapped by two processes: its growth is seen through both
/// views, yet it is one module, omitted once, and its kept endpoints are
/// counted once.
#[test]
fn a_growth_seen_through_two_views_is_omitted_once() {
    let existing = PinnedObjectId(10);
    let (mut plan, grown) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS - 1, 2);
    let mut other_view = grown.clone();
    other_view.scanned.view = ProcessViewId::for_test(1);
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources(&[grown, other_view], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.modules.len(), 1);
    assert_eq!(rebuilt.slots.len(), MAX_SLOTS as usize - 1);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert_eq!(rebuilt.refused_modules().count(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert!(
        omission.reason.starts_with("admitted module needs 2 more;"),
        "{omission:?}"
    );
    assert!(
        omission
            .reason
            .contains(&format!("kept its {} attached endpoints", MAX_SLOTS - 1)),
        "{omission:?}"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty());
    assert_eq!(plan.slots, before.slots);
}

/// A manifest's targets are fixed at startup, so a manifest module never
/// gains targets mid-capture. Its demand can still rise: an endpoint
/// deactivated by a failed replacement or group reattach needs a fresh
/// slot when the next rebuild lists it again. With no slot left, that
/// re-admission is refused and the module keeps every other endpoint
/// instead of losing all of them.
#[test]
fn a_manifest_module_that_cannot_readmit_a_deactivated_endpoint_keeps_the_rest() {
    let manifest = manifest_with(
        (0..u64::from(MAX_SLOTS))
            .map(|index| resolved("C_Sign", index * 8))
            .collect(),
    );
    let mut plan = build_from_test_sources(&[], std::slice::from_ref(&manifest));
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    plan.deactivate(5);
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources_with(
        &[],
        std::slice::from_ref(&manifest),
        &[],
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        false,
        AdmissionPolicy::detailed(),
        false,
    );

    assert_eq!(rebuilt.slots.len(), MAX_SLOTS as usize - 1);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert_eq!(omission.subject, "/opt/p11.so");
    assert!(
        omission.reason.starts_with("admitted module needs 1 more;"),
        "{omission:?}"
    );
    // The re-admitted endpoint is not called new.
    assert!(
        omission.reason.contains(&format!(
            "- 1 endpoint not attached; kept its {} attached endpoints",
            MAX_SLOTS - 1
        )),
        "{omission:?}"
    );
    assert!(
        omission
            .reason
            .ends_with("exclude an unneeded module with --exclude-module <name>"),
        "omissions name the remedy: {omission:?}"
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(
        delta.retire.is_empty(),
        "{} manifest endpoints retired",
        delta.retire.len()
    );
    assert_eq!(plan.slots, before.slots);
    assert!(!plan.is_active(5));
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

/// An endpoint the grown provider shares with another provider keeps
/// both owners, and an endpoint only the other provider owns is not
/// claimed by the refused growth: kept endpoints keep their current
/// ownership, whole.
#[test]
fn a_grown_provider_keeps_the_current_owners_of_its_shared_endpoints() {
    use crate::discovery::scan::ScannedEntry;

    let grown_object = PinnedObjectId(10);
    let other_object = PinnedObjectId(11);
    let other_offset = 0x100;
    let mut slots = vec![exact_slot(
        0,
        grown_object,
        0,
        0,
        vec![ModuleId(0), ModuleId(1)],
    )];
    slots.extend((1..MAX_SLOTS - 2).map(|index| {
        exact_slot(
            index,
            grown_object,
            u64::from(index) * 8,
            0,
            vec![ModuleId(0)],
        )
    }));
    slots.push(exact_slot(
        MAX_SLOTS - 2,
        other_object,
        other_offset,
        0,
        vec![ModuleId(1)],
    ));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, grown_object), exact_module(1, other_object)],
    );
    assert_eq!(plan.module_ambiguous, 1);
    let before = plan.clone();

    // The grown provider lists every endpoint it has, two new ones, and
    // a new claim on the other provider's own endpoint.
    let mut grown = scanned_with(
        scanned_key(grown_object),
        "/proc/self/fd/10",
        (0..MAX_SLOTS - 2)
            .map(|index| u64::from(index) * 8)
            .chain([u64::from(MAX_SLOTS) * 8, u64::from(MAX_SLOTS + 1) * 8]),
    );
    grown.scanned.tables[0].entries.push(ScannedEntry {
        name: "C_Sign",
        object: scanned_key(other_object),
        object_path: "/proc/self/fd/11".into(),
        file_offset: other_offset,
    });
    grown.entry_objects[0].push(other_object);
    grown.forward_verified[0].push(false);
    // The other provider still forwards into the shared endpoint.
    let mut other = scanned_with(
        scanned_key(other_object),
        "/proc/self/fd/11",
        [other_offset],
    );
    other.scanned.tables[0].entries.push(ScannedEntry {
        name: "C_Sign",
        object: scanned_key(grown_object),
        object_path: "/proc/self/fd/10".into(),
        file_offset: 0,
    });
    other.entry_objects[0].push(grown_object);
    other.forward_verified[0].push(false);

    let rebuilt = plan.rebuild_from_sources(&[grown, other], &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert_eq!(rebuilt.modules_skipped[0].subject, "/proc/self/fd/10");
    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.retire.is_empty(), "{} retired", delta.retire.len());
    assert!(delta.replace.is_empty());
    assert!(delta.new.is_empty());
    assert_eq!(plan.slots, before.slots, "every owner set is unchanged");
    assert_eq!(plan.slots[0].module_ids, [ModuleId(0), ModuleId(1)]);
    assert_eq!(
        plan.active_module_of_slot(MAX_SLOTS - 2),
        Some(ModuleId(1)),
        "the refused growth does not claim the other provider's endpoint"
    );
    assert_eq!(plan.module_ambiguous, 1);
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

#[test]
fn a_rejected_shared_claimant_cannot_downgrade_an_accepted_slot() {
    let accepted = PinnedObjectId(1);
    let rejected = PinnedObjectId(2);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        (0..MAX_SLOTS - 1)
            .map(|index| {
                exact_slot(
                    index,
                    accepted,
                    u64::from(index) * 8,
                    descriptor,
                    vec![ModuleId(0)],
                )
            })
            .collect(),
        vec![exact_module(0, accepted)],
    );
    let rebuilt = merge(
        vec![
            discovered_for_capacity(accepted, "/opt/accepted.so", [(accepted, 0)]),
            discovered_for_capacity(
                rejected,
                "/opt/rejected.so",
                [(accepted, 0), (rejected, 0x1000), (rejected, 0x1008)],
            ),
        ],
        0,
        "absent".into(),
        &BTreeMap::new(),
        ExistingAllocation {
            slots: plan.slots.len(),
            active: &plan.slot_by_key,
            revivable: &plan.revivable,
            retired_keys: &plan.retired_keys,
            retired_slots: &plan.retired_slots,
            prior_slots: &plan.slots,
            prior_identities: &plan.object_identities,
            owned: &plan.active_keys_by_owner(),
            first_plan: Some(&plan.first_plan_objects),
            first_plan_had_provider: plan.first_plan_had_provider,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    );

    assert_eq!(rebuilt.modules.len(), 1);
    assert_eq!(rebuilt.modules[0].object, accepted);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert_eq!(rebuilt.modules_skipped[0].subject, "/opt/rejected.so");
    assert_eq!(rebuilt.slots.len(), 1);
    assert_eq!(rebuilt.slots[0].descriptor_index, descriptor);
    assert!(!rebuilt.slots[0].semantic_ambiguous);
    assert_eq!(rebuilt.slots[0].module_ids, [ModuleId(0)]);

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.replace.is_empty());
    assert_eq!(plan.slots[0].descriptor_index, descriptor);
    assert!(!plan.slots[0].semantic_ambiguous);
    assert_eq!(plan.slots[0].module_ids, [ModuleId(0)]);
}

#[test]
fn extend_exact_rejects_a_semantic_descriptor_without_an_owner() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let before = plan.clone();
    let rebuilt = exact_plan(
        vec![
            exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, descriptor, vec![]),
        ],
        vec![exact_module(0, object)],
    );

    let error = plan.extend_exact(rebuilt).unwrap_err();

    assert!(
        error.contains("one unambiguous authorized owner"),
        "{error}"
    );
    assert_eq!(plan, before);
}

#[test]
fn extend_exact_keeps_a_manifest_only_getter_valid_when_its_scan_retires() {
    // A getter-only manifest's getter slot outliving its program's
    // scanned table keeps its live descriptor (count-only, so no probe
    // churn) and stays valid: the kept descriptor keeps its sole
    // authorized owner instead of becoming a descriptor without
    // authorization. Deterministic twin for the live pass-1 drop
    // (slot 3 C_GetFunctionList, descriptor 4, authorized false) seen
    // when a rescan transiently misses the scanned table and the
    // rebuild carries only the manifest getter.
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_GetFunctionList").unwrap() + 1;
    assert_eq!(
        crate::kinds::DESCRIPTORS[descriptor as usize],
        SlotSemantics::COUNT_ONLY,
        "the getter descriptor decodes nothing"
    );
    let getter_slot = |descriptor_index: u32, authorized: bool| Slot {
        index: 0,
        descriptor_index,
        object,
        object_path: "/proc/self/fd/1".into(),
        file_offset: 0x10,
        names: vec!["C_GetFunctionList".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: authorized,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(0)],
    };
    let mut scan_module = exact_module(0, object);
    scan_module.source = "scan";
    let mut plan = exact_plan(vec![getter_slot(descriptor, true)], vec![scan_module]);
    plan.validate_slot_index().unwrap();
    let manifest_module = exact_module(0, object);
    assert_eq!(manifest_module.source, "manifest");
    let rebuilt = exact_plan(vec![getter_slot(0, false)], vec![manifest_module]);
    rebuilt.validate_slot_index().unwrap();

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty(),
        "the kept getter spares its probe: {delta:?}"
    );
    assert_eq!(plan.slots[0].descriptor_index, descriptor);
    assert!(
        plan.slots[0].semantic_authorized,
        "the kept descriptor keeps its authorization: {:?}",
        plan.slots[0]
    );
    plan.validate_slot_index().unwrap();
}

#[test]
fn extend_exact_replaces_a_getter_claimed_by_a_rival_manifest_owner() {
    // Failure twin for the manifest-only getter carry above: the
    // rebuilt manifest getter names a rival owner (a different module
    // id for the same exact target), so the merge must take the
    // replace branch — the rival must not inherit the old
    // authorization. Same names, both count-only, scan retired: only
    // the owner gate refuses the carry. Driven through the production
    // stable-id entry so the rival id survives (plain `extend_exact`
    // would remap a same-object id onto the old owner).
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_GetFunctionList").unwrap() + 1;
    let getter_slot = |descriptor_index: u32, authorized: bool, owner: u32| Slot {
        index: 0,
        descriptor_index,
        object,
        object_path: "/proc/self/fd/1".into(),
        file_offset: 0x10,
        names: vec!["C_GetFunctionList".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: authorized,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(owner)],
    };
    let mut scan_module = exact_module(0, object);
    scan_module.source = "scan";
    let mut plan = exact_plan(vec![getter_slot(descriptor, true, 0)], vec![scan_module]);
    plan.validate_slot_index().unwrap();
    let rival_module = exact_module(1, object);
    assert_eq!(rival_module.source, "manifest");
    let rebuilt = exact_plan(vec![getter_slot(0, false, 1)], vec![rival_module]);
    rebuilt.validate_slot_index().unwrap();

    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap();

    assert!(
        !delta.replace.is_empty(),
        "a rival owner must replace, never carry: {delta:?}"
    );
    assert!(
        delta.new.is_empty() && delta.retire.is_empty(),
        "pure replace, no churn elsewhere: {delta:?}"
    );
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert!(
        !plan.slots[0].semantic_authorized,
        "the rival must not inherit the old authorization: {:?}",
        plan.slots[0]
    );
    plan.validate_slot_index().unwrap();
}

#[test]
fn extend_exact_replaces_a_getter_whose_scan_still_contributes() {
    // Failure twin for the manifest-only getter carry: the rebuild
    // still carries a scan source for the same owner and name (a
    // rescan that still contributes, not a retired table), so the scan
    // is not retired and the merge must take the replace branch — no
    // authorization is carried. Same owner, same names, both
    // count-only: only the scan-retired gate refuses the carry.
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_GetFunctionList").unwrap() + 1;
    let getter_slot = |descriptor_index: u32, authorized: bool| Slot {
        index: 0,
        descriptor_index,
        object,
        object_path: "/proc/self/fd/1".into(),
        file_offset: 0x10,
        names: vec!["C_GetFunctionList".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: authorized,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(0)],
    };
    let mut scan_module = exact_module(0, object);
    scan_module.source = "scan";
    let mut plan = exact_plan(vec![getter_slot(descriptor, true)], vec![scan_module]);
    plan.validate_slot_index().unwrap();
    let mut rescan_module = exact_module(0, object);
    rescan_module.source = "scan";
    let rebuilt = exact_plan(vec![getter_slot(0, false)], vec![rescan_module]);
    rebuilt.validate_slot_index().unwrap();

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        !delta.replace.is_empty(),
        "a still-contributing scan must replace, never carry: {delta:?}"
    );
    assert!(
        delta.new.is_empty() && delta.retire.is_empty(),
        "pure replace, no churn elsewhere: {delta:?}"
    );
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert!(
        !plan.slots[0].semantic_authorized,
        "the rescan must not inherit the old authorization: {:?}",
        plan.slots[0]
    );
    plan.validate_slot_index().unwrap();
}

#[test]
fn extend_exact_refuses_an_over_capacity_snapshot_without_a_prefix_mutation() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let slots = (0..MAX_SLOTS)
        .map(|index| {
            exact_slot(
                index,
                object,
                u64::from(index) * 8,
                descriptor,
                vec![ModuleId(0)],
            )
        })
        .collect();
    let mut plan = exact_plan(slots, vec![exact_module(0, object)]);
    let before = plan.clone();
    let rebuilt = exact_plan(
        (0..=MAX_SLOTS)
            .map(|index| {
                exact_slot(
                    index,
                    object,
                    u64::from(index) * 8,
                    descriptor,
                    vec![ModuleId(0)],
                )
            })
            .collect(),
        vec![exact_module(0, object)],
    );

    let error = plan.extend_exact(rebuilt).unwrap_err();

    assert!(error.contains(&MAX_SLOTS.to_string()), "{error}");
    assert_eq!(
        plan, before,
        "capacity failure must leave no attached prefix"
    );
}

#[test]
fn extend_exact_refuses_an_invalid_new_descriptor_without_mutating() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let before = plan.clone();
    let mut invalid = exact_slot(1, object, 0x20, descriptor, vec![ModuleId(0)]);
    invalid.descriptor_index = p11scope_ebpf_common::MAX_DESCRIPTORS;
    invalid.semantics = SlotSemantics::COUNT_ONLY;
    let rebuilt = exact_plan(
        vec![
            exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)]),
            invalid,
        ],
        vec![exact_module(0, object)],
    );

    let error = plan.extend_exact(rebuilt).unwrap_err();

    assert!(error.contains("descriptor"), "{error}");
    assert_eq!(plan, before);
}

#[test]
fn extend_exact_replaces_a_shared_target_with_count_only_and_retires_without_reuse() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![
            exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, descriptor, vec![ModuleId(0)]),
        ],
        vec![exact_module(0, object)],
    );
    let rebuilt = exact_plan(
        vec![exact_slot(
            0,
            object,
            0x10,
            0,
            vec![ModuleId(0), ModuleId(1)],
        )],
        vec![exact_module(0, object), exact_module(1, PinnedObjectId(2))],
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert_eq!(delta.replace.len(), 1);
    assert_eq!(delta.replace[0].index, 0);
    assert_eq!(delta.replace[0].descriptor_index, 0);
    assert_eq!(delta.retire.len(), 1);
    assert_eq!(delta.retire[0].index, 1);
    assert!(plan.is_active(0));
    assert!(!plan.is_active(1));
    assert_eq!(plan.module_ambiguous, 1);

    let reappeared = exact_plan(
        vec![
            exact_slot(0, object, 0x10, 0, vec![ModuleId(0), ModuleId(1)]),
            exact_slot(1, object, 0x20, descriptor, vec![ModuleId(0)]),
        ],
        vec![exact_module(0, object), exact_module(1, PinnedObjectId(2))],
    );
    let unchanged = reappeared.clone();
    let delta = plan.extend_exact(reappeared).unwrap();
    assert_eq!(delta.new[0].index, 2, "retired slot 1 stays reserved");
    assert!(!plan.is_active(1));
    assert!(plan.is_active(2));

    let delta = plan.extend_exact(unchanged).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
}

fn counters_policy(endpoints: u64) -> AdmissionPolicy {
    AdmissionPolicy::counters(crate::capacity::CounterBudget::new(endpoints).unwrap())
}

fn counters_plan(slots: Vec<Slot>, modules: Vec<ModuleSummary>, endpoints: u64) -> AttachPlan {
    let mut plan = AttachPlan::from_slots_with_policy(slots, counters_policy(endpoints)).unwrap();
    plan.modules = modules;
    plan.entries_seen = plan.slots.len();
    plan
}

fn counter_history_plan(count: u32) -> AttachPlan {
    let object = PinnedObjectId(7);
    counters_plan(
        (0..count)
            .map(|index| {
                exact_slot(
                    index,
                    object,
                    0x10 + u64::from(index) * 0x10,
                    0,
                    vec![ModuleId(0)],
                )
            })
            .collect(),
        vec![exact_module(0, object)],
        8,
    )
}

#[test]
fn counter_consumed_history_prevents_tail_withdrawal() {
    let mut history = counter_history_plan(2);
    assert_eq!(history.counter_consumed_end(), 0);
    history.consume_counter_extent(0, 2).unwrap();
    history.deactivate(1);
    let consumed = history.clone();

    // Even a never-published rollback consumed its original ordinal.
    history.withdraw_unlinked_additions(1);
    assert_eq!(history, consumed, "consumed rollback holes stay allocated");

    let delta = history.extend_exact(counter_history_plan(2)).unwrap();
    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, 2, "the retry needs a fresh ordinal");
    assert_eq!(
        AttachKey::of(&delta.new[0]),
        AttachKey::of(&history.slots[1])
    );
    assert_eq!(history.slots[..2], consumed.slots);
    assert_eq!(history.counter_consumed_end(), 2);

    // A later planning-only cell still has the ordinary cleanup behavior.
    history.deactivate(2);
    history.withdraw_unlinked_additions(1);
    assert_eq!(history.slots, consumed.slots);
    assert_eq!(history.counter_consumed_end(), 2);
    let delta = history.extend_exact(counter_history_plan(2)).unwrap();
    assert_eq!(delta.new[0].index, 2);
    history.consume_counter_extent(2, 3).unwrap();
    assert_eq!(history.counter_consumed_end(), 3);
    assert!(!history.is_active(1) && history.is_active(2));
    assert!(history.validate_slot_index().is_ok());
}

#[test]
fn counter_consumed_history_prevents_tail_compaction() {
    let mut history = counter_history_plan(3);
    history.consume_counter_extent(0, 3).unwrap();
    history.extend_exact(counter_history_plan(5)).unwrap();
    for index in [1, 2, 3] {
        history.deactivate(index);
    }
    let prefix = history.slots[..3].to_vec();
    let fresh_key = AttachKey::of(&history.slots[4]);

    let mapping = history.excise_unlinked_tail_cells(1, &BTreeSet::from([1, 2, 3, 99]));
    assert_eq!(mapping, [0, 1, 2, u32::MAX, 3]);
    assert_eq!(history.slots[..3], prefix);
    assert_eq!(history.slots.len(), 4);
    assert_eq!(history.slots[3].index, 3);
    assert_eq!(AttachKey::of(&history.slots[3]), fresh_key);
    assert!(history.is_active(0) && history.is_active(3));
    assert!(!history.is_active(1) && !history.is_active(2));
    assert_eq!(history.counter_consumed_end(), 3);
    assert!(history.validate_slot_index().is_ok());

    history.consume_counter_extent(3, 4).unwrap();
    assert_eq!(history.counter_consumed_end(), 4);
    assert_eq!(history.slots[..3], prefix);
}
