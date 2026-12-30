
/// A getter slot that a scanned table also held keeps its live
/// descriptor when the table retires and only the getter-only
/// manifest still claims it: no replacement detaches the probe
/// (twin: the forged rescan below still replaces).
#[test]
fn a_getter_slot_outliving_its_scanned_table_is_not_replaced() {
    let scanned = sole_complete_module();
    let offset = scanned.scanned.tables[0]
        .entries
        .iter()
        .find(|entry| entry.name == "C_GetFunctionList")
        .expect("C_GetFunctionList entry")
        .file_offset;
    let manifest = getter_only_manifest(&[("C_GetFunctionList", offset)]);
    let lookup = |key: ObjectKey, _: &str| u32::try_from(key.inode).ok().map(PinnedObjectId);
    let mut plan = build_from_test_sources(
        std::slice::from_ref(&scanned),
        std::slice::from_ref(&manifest),
    );
    let getter = plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == offset)
        .cloned()
        .expect("the shared getter slot");
    assert_ne!(getter.descriptor_index, 0, "the scanned table grants first");
    assert_eq!(plan.modules[0].source, "scan+manifest");
    let rebuilt = plan.rebuild_from_sources_with(
        &[],
        std::slice::from_ref(&manifest),
        &[],
        lookup,
        |_, _| true,
        None,
        false,
        plan.admission_policy,
        false,
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.replace.is_empty(), "{:?}", delta.replace);
    assert!(delta.new.is_empty(), "{:?}", delta.new);
    assert_eq!(delta.retire.len(), plan.slots.len() - 1);
    let kept = plan
        .slots
        .iter()
        .find(|slot| slot.index == getter.index)
        .expect("kept getter slot");
    assert!(plan.is_active(kept.index));
    assert_eq!(kept.descriptor_index, getter.descriptor_index);
    assert!(
        kept.semantic_authorized,
        "the kept descriptor keeps its authorization"
    );
    plan.validate_slot_index().unwrap();
}

#[test]
fn unfinished_rescan_with_forged_entry_still_replaces() {
    // Failure twin: the unfinished rescan proves nothing when the
    // table itself changed — a foreign entry object refuses the whole
    // table, and the merge must still replace into count-only.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut forged = sole_complete_module();
    forged.scanned.tables_scan_finished = false;
    let position = forged.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    forged.scanned.tables[0].entries[position].object = ObjectKey {
        inode: 43,
        ..TEST_OBJECT
    };
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&forged), &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        !delta.replace.is_empty(),
        "a forged table must still downgrade attached semantic slots"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index == 0),
        "forged tables leave count-only descriptors behind"
    );
}

#[test]
fn unfinished_rescan_with_second_static_table_still_replaces() {
    // Failure twin: an unfinished scan surfacing a second static table
    // is genuine rivalry — the replace stands.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut rival = sole_complete_module();
    rival.scanned.tables_scan_finished = false;
    let mut sibling = rival.scanned.tables[0].clone();
    sibling.address = 0x7f00_0000;
    rival.scanned.tables.push(sibling);
    rival
        .entry_objects
        .push(vec![rival.object; rival.scanned.tables[0].entries.len()]);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&rival), &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        !delta.replace.is_empty(),
        "a static rival must still downgrade attached semantic slots"
    );
}

#[test]
fn unfinished_rescan_with_renamed_slot_still_replaces() {
    // Failure twin: the rename breaks table-wide exports agreement,
    // leaving no independent publication evidence (no linkage, live
    // return, or full agreement), so the table is ineligible and the
    // merge replaces into count-only: the old descriptors must not
    // stay on slots the new evidence cannot name.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut renamed = sole_complete_module();
    renamed.scanned.tables_scan_finished = false;
    let position = renamed.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_Initialize")
        .expect("C_Initialize entry");
    renamed.scanned.tables[0].entries[position].name = "C_Login";
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&renamed), &[], &PinnedObjects::empty());
    assert_plan_count_only(&rebuilt, "an unproven table");
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        delta.replace.len(),
        68,
        "unnamed slots must not inherit verified descriptors"
    );
}

#[test]
fn unfinished_rescan_with_consistent_rename_replaces_only_renamed_slot() {
    // The rename is consistent — the new name lands in the scanned
    // table AND the module's own exports — so per-ordinal export
    // agreement holds and the table stays proven. The renamed slot
    // alone changes: its name is no PKCS#11 function, so no argument
    // is read there, while the 67 untouched slots keep their probes.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut renamed = sole_complete_module();
    renamed.scanned.tables_scan_finished = false;
    let position = renamed.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_Initialize")
        .expect("C_Initialize entry");
    let renamed_offset = renamed.scanned.tables[0].entries[position].file_offset;
    renamed.scanned.tables[0].entries[position].name = "C_RenamedInitialize";
    let exports: Vec<(String, u64)> = renamed.scanned.tables[0]
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    renamed.exports = std::sync::Arc::from(exports);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&renamed), &[], &PinnedObjects::empty());
    assert_eq!(
        rebuilt.modules[0].tables[0].linkage, "exports",
        "the consistent rename keeps export agreement"
    );
    assert_eq!(
        rebuilt.modules[0].tables[0].exports_agreeing,
        Some(68),
        "every ordinal still agrees with the provider's own exports"
    );
    assert_eq!(
        rebuilt.standard_layout_slot_count(),
        68,
        "the exports confirm every entry"
    );
    let old_names = plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == renamed_offset)
        .expect("renamed offset attached")
        .names
        .clone();
    let new_names = rebuilt
        .slots
        .iter()
        .find(|slot| slot.file_offset == renamed_offset)
        .expect("renamed offset rebuilt")
        .names
        .clone();
    assert_eq!(old_names, ["C_Initialize"], "the verified name");
    assert_eq!(new_names, ["C_RenamedInitialize"], "the rebuilt name");
    assert_ne!(new_names, old_names, "the rename reaches the names gate");
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.retire.is_empty());
    assert_eq!(
        delta.replace.len(),
        1,
        "only the renamed slot is replaced"
    );
    assert_eq!(
        delta.replace[0].file_offset, renamed_offset,
        "the refused slot is the renamed one"
    );
    assert_eq!(
        plan.slots
            .iter()
            .filter(|slot| slot.descriptor_index == 0)
            .count(),
        1,
        "only the renamed slot loses its descriptor"
    );
    assert_eq!(
        plan.standard_layout_slot_count(),
        68,
        "the exports confirm the renamed function too; it takes no argument that is read"
    );
}

#[test]
fn a_provider_first_seen_in_an_unfinished_scan_is_read() {
    // Probes attached for counting never start to read arguments, so a
    // provider refused here would show no mechanism to the end. The file's
    // exports confirm every entry, which a finished scan could not improve.
    let mut unfinished = sole_complete_module();
    unfinished.scanned.tables_scan_finished = false;
    let plan = build_from_sources(
        std::slice::from_ref(&unfinished),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(plan.slots.iter().all(|slot| slot.semantic_authorized));
    assert_eq!(plan.standard_layout_slot_count(), 68);

    // One entry is another function than the file exports under its name.
    let mut other = unfinished.clone();
    other.scanned.tables[0].entries[42].file_offset += 0x4000;
    let plan = build_from_sources(std::slice::from_ref(&other), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "an entry the exports contradict");
    // The file exports nothing that could confirm the table.
    unfinished.exports = std::sync::Arc::from(Vec::new());
    let plan = build_from_sources(
        std::slice::from_ref(&unfinished),
        &[],
        &PinnedObjects::empty(),
    );
    assert_plan_count_only(&plan, "no exports");
}

#[test]
fn stale_supported_disagreeing_unfinished_table_stays_count_only() {
    // A3 twin (stale-port): a 68-slot stale-manifest replacement
    // whose exports disagree (swapped own-object targets, 66/68
    // agreeing) on an unfinished scan. Owner ruling 05:25: a stale
    // manifest grants NOTHING; only the replacement table's own
    // layout evidence counts. The fresh lowering stays COUNT_ONLY,
    // and so does the rescan.
    let mut disagreeing = sole_complete_module();
    let entries = &mut disagreeing.scanned.tables[0].entries;
    let sign_init = entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    let verify = entries
        .iter()
        .position(|entry| entry.name == "C_Verify")
        .expect("C_Verify entry");
    let swapped = entries[sign_init].file_offset;
    entries[sign_init].file_offset = entries[verify].file_offset;
    entries[verify].file_offset = swapped;
    disagreeing.scanned.tables[0].manifest_supported = true;
    disagreeing.scanned.tables_scan_finished = false;
    let fresh = build_from_sources(
        std::slice::from_ref(&disagreeing),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(fresh.slots.len(), 68, "all entries stay admitted");
    assert_eq!(
        fresh.modules[0].tables[0].exports_agreeing,
        Some(66),
        "the replacement disagrees with its own exports"
    );
    assert_eq!(
        fresh.modules[0].tables[0].linkage, "manifest",
        "stale support reaches the score"
    );
    assert_plan_count_only(&fresh, "stale disagreeing unfinished table");
    assert!(
        fresh.standard_layout_evidence().is_empty(),
        "no layout basis is recorded for a refused table"
    );
    assert!(
        fresh.slots.iter().all(|slot| slot.names != ["unknown"]),
        "the stale fallback still lends names"
    );
    assert_plan_count_only(&fresh, "an unproven table");
    // A verified plan meeting the same disagreeing
    // unfinished rescan must downgrade, never keep old descriptors.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "the sole-complete scan grants first"
    );
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&disagreeing),
        &[],
        &PinnedObjects::empty(),
    );
    assert_plan_count_only(&rebuilt, "an unproven table");
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        !delta.replace.is_empty(),
        "a disagreeing stale table must still downgrade attached semantic slots"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index == 0),
        "disagreeing stale tables leave count-only descriptors behind"
    );
    assert_eq!(
        plan.standard_layout_slot_count(),
        0,
        "no slot keeps a standard-layout basis"
    );
}

#[test]
fn live_sibling_with_incomplete_return_keeps_static_grant_without_replace() {
    // Fedora pair with an unreconciled live table: the observed
    // return has not bound its entry objects yet, so the
    // live-return leg cannot grant it — but the finished static
    // table still proves the layout (a live sibling confirms
    // rather than disputes), so the attached grant must survive
    // without a detach+reattach static episode.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut paired = sole_complete_module();
    let mut sibling = paired.scanned.tables[0].clone();
    sibling.live_return = true;
    sibling.address = 0x7f00_0000;
    paired.scanned.tables.push(sibling);
    paired
        .entry_objects
        .push(vec![paired.object; paired.scanned.tables[0].entries.len()]);
    // The live table is not reconciled yet: one entry sits
    // unpinned, so its clause-1 core fails while the static
    // table's holds (same disposition `move_entry_aside` gives
    // table zero, applied to the sibling).
    let position = paired.scanned.tables[1]
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetInfo")
        .expect("entry to move aside");
    let entry = paired.scanned.tables[1].entries.remove(position);
    paired.entry_objects[1].remove(position);
    paired.scanned.tables[1].unpinned.push(Skipped {
        subject: entry.name.to_string(),
        reason: "target could not be reconciled to a comparable pinned object; entry was not attached"
            .into(),
    });
    assert_eq!(
        paired.scanned.tables[1].decoded_slot_count(),
        68,
        "the decoded extent is preserved"
    );
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&paired), &[], &PinnedObjects::empty());
    assert!(
        rebuilt.slots.iter().all(|slot| slot.semantic_authorized),
        "the static grant survives an incomplete live sibling"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.retire.is_empty());
    assert!(
        delta.replace.is_empty(),
        "an incomplete live sibling must not downgrade attached semantic slots"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the incomplete live sibling"
    );
}

#[test]
fn interface_linked_table_with_foreign_entry_object_stays_count_only() {
    // The other identity domain of the own-object conjunction:
    // the pinned entry_objects agree, but the entry's own raw
    // object key names a different file. Both domains must
    // prove the provider's own object (r3 F1 twin).
    let mut module = interface_linked_module();
    let position = module.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    module.scanned.tables[0].entries[position].object = ObjectKey {
        inode: 43,
        ..TEST_OBJECT
    };
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "linked table with a foreign entry object key");
}

#[test]
fn interface_linked_table_with_fully_forged_entry_stays_count_only() {
    // Ruling 05:25b twin (forged): both identity domains agree the
    // entry is foreign — the pointer aims outside the provider and
    // the pinned object disagrees too. Either domain alone already
    // refuses (the foreign_entry twins); the realistic forged
    // pointer refuses as well, keeping its linked name count-only.
    let mut module = interface_linked_module();
    let position = module.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    module.scanned.tables[0].entries[position].object = ObjectKey {
        inode: 43,
        ..TEST_OBJECT
    };
    module.scanned.tables[0].entries[position].object_path = "/opt/other.so".into();
    module.entry_objects[0][position] = PinnedObjectId(43);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "linked table with a fully forged entry");
    assert!(
        plan.slots.iter().all(|slot| slot.names != ["unknown"]),
        "linkage still names the table; only authority is refused"
    );
    assert!(
        plan.standard_layout_evidence().is_empty(),
        "no layout basis is recorded for a refused table"
    );
}

#[test]
fn interface_linked_table_with_null_hole_keeps_standard_authority() {
    // A NULL hole is not an unproven non-NULL target: clause 1
    // only constrains non-NULL slots, so the remaining own-text
    // entries keep standard-layout authority (OD35).
    let mut module = interface_linked_module();
    move_entry_aside(&mut module, "C_GetInfo", false);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 67);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a NULL hole does not refuse the linked grant"
    );
    assert_eq!(plan.standard_layout_slot_count(), 67);
}

fn getter_export_module() -> ReconciledModule {
    // Only the typed-getter-export leg can grant here: a full
    // 3.0 table (92 slots) refuses the 68-slot sole leg, no
    // interface record links it, and nothing returns it live.
    // This is the ordinary-provider shape (OpenSC, p11-kit
    // modules, vendor libraries) publishing only the typed
    // getter: the scanned table agrees per-ordinal with the
    // provider's own exports.
    let key = TEST_OBJECT;
    let object = PinnedObjectId(key.inode as u32);
    let entries: Vec<ScannedEntry> = (0..92)
        .map(|ordinal| ScannedEntry {
            name: pkcs11_module::function_name(ordinal).expect("3.0 ordinals have standard names"),
            object: key,
            object_path: "/opt/p11-3x.so".into(),
            file_offset: 0x1000 + (ordinal as u64) * 8,
        })
        .collect();
    let exports: std::sync::Arc<[(String, u64)]> = std::sync::Arc::from(
        entries
            .iter()
            .map(|entry| (entry.name.to_string(), entry.file_offset))
            .collect::<Vec<_>>(),
    );
    ReconciledModule {
        exports,
        getter_present: true,
        witness_fault: false,
        object,
        entry_objects: vec![vec![object; entries.len()]],
        forward_verified: vec![vec![false; entries.len()]],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId::for_test(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            path: "/opt/p11-3x.so".into(),
            tables_scan_finished: true,
            tables_decode_stopped: false,
            decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (3, 0),
                walk: "full",
                entries,
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    }
}

#[test]
fn getter_export_standard_table_publishes_mechanism_names() {
    // Controller override (2026-11-11 20:40): the getter-export
    // leg is the route for ordinary providers that publish only
    // C_GetFunctionList, so a standard 3.x table reached through
    // it carries standard-layout authority and publishes
    // registered mechanism names without a manifest.
    let module = getter_export_module();
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 92);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "getter-export table slots carry semantic authority"
    );
    assert_eq!(plan.standard_layout_slot_count(), 92);
    assert_eq!(plan.standard_layout_evidence(), ["typed getter export"]);
    let sign_init = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot");
    assert!(plan.is_standard_layout_slot(sign_init.index));
    let mut state = crate::semantics::State::new(&plan);
    state.observe(&p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism: 0x40, // CKM_SHA256_RSA_PKCS
        rv: 0,
        slot: sign_init.index,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    });
    assert_eq!(
        state.mechanisms().get(&0x40).map(|stat| stat.calls),
        Some(1),
        "a registered mechanism read through the getter-export table publishes by name"
    );
}

#[test]
fn getter_export_table_with_version_mismatch_stays_count_only() {
    // Behind the hoisted core: a 3.2 label over a 92-slot extent
    // is not a standard layout (3.2 lays out 104), so the
    // getter-export leg refuses and every slot stays count-only.
    let mut module = getter_export_module();
    module.scanned.tables[0].version = (3, 2);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 92);
    assert_plan_count_only(&plan, "getter-export table with a version/count mismatch");
}

#[test]
fn getter_export_table_with_unpinned_nonnull_stays_count_only() {
    let mut module = getter_export_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetInfo")
        .expect("C_GetInfo entry");
    let entry = table.entries.remove(position);
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    module.scanned.tables[0].unpinned.push(Skipped {
        subject: entry.name.to_string(),
        reason: "target could not be reconciled to a comparable pinned object; entry was not attached"
            .into(),
    });
    assert_eq!(module.scanned.tables[0].decoded_slot_count(), 92);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(
        plan.slots.len(),
        92,
        "the usable observations remain available, with the unpinned entry's export place"
    );
    assert_plan_count_only(&plan, "getter-export table with an unpinned non-NULL entry");
}

#[test]
fn getter_export_table_with_foreign_entry_stays_count_only() {
    // An entry outside the provider's own text refuses the
    // getter-export grant like every other leg.
    let mut module = getter_export_module();
    let position = module.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    module.entry_objects[0][position] = PinnedObjectId(43);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "getter-export table with a foreign entry");
}

fn assert_getter_export_interface_forward_keeps_authority(getter: &str) {
    // Amendment 22:45 2026-11-11: a retained cross-object
    // interface-getter forward keeps the exports-only 3.x grant —
    // bind kept it, so the pinned target's own `.dynsym` defines
    // that same name at that exact offset (ordinary linker
    // interposition under p11-kit-proxy). The verified forward
    // agrees with the provider's exports instead of contradicting
    // them, so all 92 slots authorize via the typed-getter-export
    // leg; the forwarded getter slot itself stays count-only, and
    // every mechanism-published slot stays own-object +
    // unambiguous.
    let mut module = getter_export_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == getter)
        .expect("interface getter entry");
    let other_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 43,
    };
    table.entries[position].object = other_key;
    table.entries[position].object_path = "/opt/other.so".into();
    module.entry_objects[0][position] = PinnedObjectId(43);
    // The binder's per-entry proof this fixture stands in for:
    // the pinned target's own `.dynsym` defines this same name
    // at this exact offset.
    module.forward_verified[0][position] = true;
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 92);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a verified forwarded {getter} keeps the getter-export grant"
    );
    assert_eq!(plan.standard_layout_slot_count(), 92);
    assert_eq!(plan.standard_layout_evidence(), ["typed getter export"]);
    let (forwarded, local): (Vec<_>, Vec<_>) =
        plan.slots.iter().partition(|slot| slot.names == [getter]);
    assert_eq!(forwarded.len(), 1);
    assert_eq!(
        forwarded[0].semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
        "the exempted getter slot never reads arguments"
    );
    assert_eq!(forwarded[0].object, PinnedObjectId(43));
    assert_eq!(local.len(), 91);
    for slot in &local {
        assert_eq!(
            slot.object, module.object,
            "every mechanism-published slot stays own-object: {slot:?}"
        );
        assert!(
            !slot.aliased,
            "every mechanism-published slot stays unambiguous"
        );
    }
}

#[test]
fn getter_export_interface_forward_keeps_authority() {
    assert_getter_export_interface_forward_keeps_authority("C_GetInterface");
}

#[test]
fn getter_export_interface_list_forward_keeps_authority() {
    assert_getter_export_interface_forward_keeps_authority("C_GetInterfaceList");
}

#[test]
fn getter_export_table_with_partial_export_agreement_stays_count_only() {
    // Ruling 05:25b twin (exports-disagree): the getter-export leg
    // needs EVERY retained entry to agree per-ordinal with the
    // provider's exports. One dropped export symbol leaves no leg —
    // the 92-slot table refuses sole by count, nothing links it —
    // so every slot stays count-only and unnamed.
    let mut module = getter_export_module();
    let exports: Vec<(String, u64)> = module
        .exports
        .iter()
        .filter(|(name, _)| *name != "C_Sign")
        .cloned()
        .collect();
    module.exports = std::sync::Arc::from(exports);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "getter-export table with partial export agreement");
    assert!(
        plan.slots.iter().all(|slot| slot.names == ["unknown"]),
        "no publication evidence names a partially agreeing table"
    );
    assert!(
        plan.standard_layout_evidence().is_empty(),
        "no layout basis is recorded for a refused table"
    );
}

#[test]
fn conservative_rebuild_preserves_standard_layout_basis() {
    // N1: the removal-only rebuild copies old slots one-for-one
    // by position, so the standard-layout basis and its evidence
    // labels must survive the install — losing them would read
    // every gated slot as manifest-confirmed.
    use crate::discovery::identity::GraphStep;
    use crate::semantics_edge::resources::SemanticResourcePool;

    let module = sole_complete_module();
    let old = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(old.standard_layout_slot_count(), 68);
    let expected: BTreeMap<AttachKey, bool> = old
        .slots
        .iter()
        .map(|slot| (AttachKey::of(slot), old.is_standard_layout_slot(slot.index)))
        .collect();
    let surviving = [module];
    let pins = PinnedObjects::empty();
    let mut stable = |object: PinnedObjectId| Some(ModuleId(object.0));
    let pool = SemanticResourcePool::default();
    let reserve = pool.reserver();
    let mut cursor = ConservativePlanCursor::new();
    let mut ready = false;
    for _ in 0..10_000 {
        let sources = ConservativePlanSources::new(&surviving, &[], &pins, false);
        match old
            .poll_conservative_rebuild(sources, &mut stable, &mut cursor, &reserve, 256)
            .expect("conservative rebuild of a surviving module")
        {
            GraphStep::Ready => {
                ready = true;
                break;
            }
            GraphStep::Advanced | GraphStep::Yielded => {}
        }
    }
    assert!(ready, "the conservative rebuild reaches Ready");
    let rebuilt = cursor.plan().expect("ready cursor holds the rebuilt plan");
    assert_eq!(rebuilt.slots.len(), old.slots.len());
    for slot in &rebuilt.slots {
        assert_eq!(
            rebuilt.is_standard_layout_slot(slot.index),
            expected[&AttachKey::of(slot)],
            "basis follows the slot through the conservative rebuild"
        );
    }
    assert_eq!(rebuilt.standard_layout_slot_count(), 68);
    assert_eq!(
        rebuilt.standard_layout_evidence(),
        old.standard_layout_evidence()
    );
}

#[test]
fn tail_excision_remaps_standard_layout_basis() {
    // N1: excising a tail cell renumbers the survivors; the
    // position-keyed basis set must move with them and drop the
    // excised cell's entry.
    let fixture = counter_history_plan(3);
    let mut base =
        AttachPlan::from_slots_with_policy(fixture.slots, AdmissionPolicy::detailed()).unwrap();
    base.modules = fixture.modules;
    let tail_key = AttachKey::of(&base.slots[2]);

    let mut plan = base.clone();
    plan.standard_layout_slots = BTreeSet::from([2]);
    plan.deactivate(1);
    assert_eq!(
        plan.excise_unlinked_tail_cells(1, &BTreeSet::from([0, 1, 99])),
        [0, u32::MAX, 1]
    );
    assert_eq!(AttachKey::of(&plan.slots[1]), tail_key);
    assert!(
        plan.is_standard_layout_slot(1),
        "the basis follows the renumbered slot"
    );
    assert!(!plan.is_standard_layout_slot(0));
    assert_eq!(plan.standard_layout_slot_count(), 1);

    let mut excised_only = base.clone();
    excised_only.standard_layout_slots = BTreeSet::from([1]);
    excised_only.deactivate(1);
    excised_only.excise_unlinked_tail_cells(1, &BTreeSet::from([1]));
    assert_eq!(
        excised_only.standard_layout_slot_count(),
        0,
        "an excised cell leaves no stale basis behind"
    );
    assert!(!excised_only.is_standard_layout_slot(1));
}

#[test]
fn tail_withdrawal_drops_standard_layout_basis_of_withdrawn_cells() {
    let fixture = counter_history_plan(3);
    let mut plan =
        AttachPlan::from_slots_with_policy(fixture.slots, AdmissionPolicy::detailed()).unwrap();
    plan.modules = fixture.modules;
    plan.standard_layout_slots = BTreeSet::from([2]);
    plan.deactivate(1);
    plan.deactivate(2);
    plan.withdraw_unlinked_additions(1);
    assert_eq!(plan.slots.len(), 1);
    assert_eq!(
        plan.standard_layout_slot_count(),
        0,
        "a withdrawn cell leaves no stale basis for a later occupant"
    );
}

#[test]
fn sync_plan_basis_only_change_keeps_mechanism_rows() {
    // N1: the publication gate is evaluated on every observation
    // and rows carry their own basis flags, so a basis-only plan
    // change must not purge semantic state.
    let module = sole_complete_module();
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let sign_init = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot")
        .index;
    let mut state = crate::semantics::State::new(&plan);
    state.observe(&p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism: 0x40, // CKM_SHA256_RSA_PKCS
        rv: 0,
        slot: sign_init,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    });
    assert_eq!(
        state.mechanisms().get(&0x40).map(|stat| stat.calls),
        Some(1)
    );
    let mut flipped = plan.clone();
    flipped.standard_layout_slots.clear();
    state.sync_plan(&flipped);
    assert_eq!(
        state.mechanisms().get(&0x40).map(|stat| stat.calls),
        Some(1),
        "a basis-only sync keeps the mechanism rows"
    );
}

#[test]
fn getter_export_leg_takes_the_nss_getters_too() {
    // The same file, handing out its table under one other name. It exports
    // no `C_` getter, so those three fields of its table are empty.
    let with_getter = |getter: Option<&str>| {
        let mut module = getter_export_module();
        let table = &mut module.scanned.tables[0];
        for position in (0..table.entries.len()).rev() {
            let name = table.entries[position].name;
            if p11scope_file_functions::getter_kind(name).is_some() {
                table.entries.remove(position);
                table.null_entries.push(name);
                module.entry_objects[0].remove(position);
                module.forward_verified[0].remove(position);
            }
        }
        let mut exports = module.exports.to_vec();
        exports.retain(|(name, _)| p11scope_file_functions::getter_kind(name).is_none());
        exports.extend(getter.map(|name| (name.to_string(), 0x9000)));
        module.exports = exports.into();
        build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty())
    };
    for getter in [
        "NSC_GetFunctionList",
        "FC_GetFunctionList",
        "NSC_GetInterface",
        "FC_GetInterface",
    ] {
        let plan = with_getter(Some(getter));
        assert_eq!(plan.standard_layout_slot_count(), 89, "{getter}");
    }
    // An interface list hands out no one table, and no getter proves nothing.
    assert_plan_count_only(&with_getter(Some("NSC_GetInterfaceList")), "a list getter");
    assert_plan_count_only(&with_getter(None), "no getter");
}
