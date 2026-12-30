use manifest_fixtures::{manifest_with, rec, resolved};

fn scanned_with(
    key: ObjectKey,
    path: &str,
    offsets: impl IntoIterator<Item = u64>,
) -> ReconciledModule {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let entries: Vec<_> = offsets
        .into_iter()
        .map(|file_offset| ScannedEntry {
            name: "C_Sign",
            object: key,
            object_path: path.into(),
            file_offset,
        })
        .collect();
    let object = PinnedObjectId(key.inode as u32);
    ReconciledModule {
        exports: Default::default(),
        getter_present: false,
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
            path: path.into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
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

fn sole_complete_module() -> ReconciledModule {
    let key = TEST_OBJECT;
    let object = PinnedObjectId(key.inode as u32);
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(names.len(), 68);
    let entries: Vec<ScannedEntry> = names
        .into_iter()
        .enumerate()
        .map(|(index, name)| ScannedEntry {
            name,
            object: key,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x1000 + (index as u64) * 8,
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
        getter_present: false,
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
            path: "/opt/p11.so".into(),
            tables_scan_finished: true,
            tables_decode_stopped: false,
            decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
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

fn sole_scan_semantic(module: &ReconciledModule) -> bool {
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(module),
        &[],
        &PinnedObjects::empty(),
    );
    !plan.slots.is_empty() && plan.slots.iter().all(|slot| slot.semantic_authorized)
}

/// Decision 154: the export of a standard name at another offset than
/// the table's entry is another place of the same function: both are
/// hooked, and the export's own name is known there.
#[test]
fn an_export_at_another_offset_than_the_table_entry_is_hooked_too() {
    let mut module = sole_complete_module();
    let moved = module
        .exports
        .iter()
        .position(|(name, _)| name == "C_Sign")
        .expect("C_Sign export");
    let entry_offset = module.scanned.tables[0]
        .entries
        .iter()
        .find(|entry| entry.name == "C_Sign")
        .expect("C_Sign entry")
        .file_offset;
    let mut exports = module.exports.to_vec();
    exports[moved].1 = 0x9000;
    module.exports = std::sync::Arc::from(exports);
    // OpenSC links its table through an exact interface too, so the
    // moved export does not take name authority with it.
    module
        .scanned
        .interfaces
        .push(crate::discovery::scan::ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(0),
        });
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let at = |offset: u64| {
        plan.slots
            .iter()
            .find(|slot| slot.file_offset == offset)
            .unwrap_or_else(|| {
                panic!(
                    "slot at {offset:#x}: {:?}",
                    plan.slots
                        .iter()
                        .map(|slot| slot.file_offset)
                        .collect::<Vec<_>>()
                )
            })
    };
    at(entry_offset);
    let placed = at(0x9000);
    assert_eq!(placed.names, vec!["C_Sign".to_string()]);
    assert!(!placed.semantic_authorized);
}

/// A table read from the staged file itself, every function hidden, the
/// file exporting only `getter`: the OnlyGetInterface shape.
fn staged_module_with_hidden_table(
    version: (u8, u8),
    getter: &str,
) -> ReconciledModule {
    let key = scanned_key(PinnedObjectId(93));
    let mut module = scanned_with(key, "/opt/staged.so", [0x1000, 0x1008, 0x1010]);
    module.scanned.mount_namespace = ScannedModule::READ_FROM_FILE;
    module.scanned.tables[0].version = version;
    for (entry, name) in module.scanned.tables[0]
        .entries
        .iter_mut()
        .zip(["C_Initialize", "C_Finalize", "C_GetInfo"])
    {
        entry.name = name;
    }
    module.exports = std::sync::Arc::from([(getter.to_string(), 0x5000)]);
    module
}

/// Decision 154: a table read from the staged file is named by its ordinals
/// when the file exports the matching getter, even when every function
/// hides: the sweep proved the standard layout from the pinned bytes, and
/// the getter claims the role. Count-only: no argument is read through it.
#[test]
fn a_staged_3x_table_with_hidden_functions_is_named_by_its_getter() {
    let module = staged_module_with_hidden_table((3, 0), "C_GetInterface");
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 3);
    let names: Vec<String> = plan
        .slots
        .iter()
        .flat_map(|slot| slot.names.clone())
        .collect();
    for name in ["C_Initialize", "C_Finalize", "C_GetInfo"] {
        assert!(names.contains(&name.to_string()), "named: {names:?}");
    }
    assert!(
        plan.slots.iter().all(|slot| !slot.semantic_authorized),
        "staged names stay count-only"
    );
}

/// The 2.x family is named by the function-list getter.
#[test]
fn a_staged_2x_table_with_hidden_functions_is_named_by_its_getter() {
    let module = staged_module_with_hidden_table((2, 40), "NSC_GetFunctionList");
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 3);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names != ["unknown"]),
        "staged names are known"
    );
}

/// A 2.x table is not named by an interface getter alone: the getter must
/// match the table's family.
#[test]
fn a_staged_2x_table_is_not_named_by_an_interface_getter() {
    let module = staged_module_with_hidden_table((2, 40), "C_GetInterface");
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 3);
    assert!(
        plan.slots.iter().all(|slot| slot.names == ["unknown"]),
        "mismatched family stays unnamed"
    );
}

#[test]
fn sole_complete_single_full_table_mints_scan_semantics() {
    let module = sole_complete_module();
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a sole complete 2.x table mints scan semantics without linkage or live return"
    );
}

#[test]
fn standard_layout_scan_table_mints_main_plan_semantics_without_manifest() {
    // No-manifest mechanism attribution (no manifest
    // needed for standard providers): a SoftHSM-shaped standard table —
    // single 2.x function list, full walk, every entry in own code and
    // agreeing with the provider's exports, finished scan — carries
    // semantic authority in the main plan, so profile/trace attribute
    // mechanism ids without --manifest.
    let module = sole_complete_module();
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "standard-layout scan slots carry semantic authority without a manifest"
    );
    let sign_init = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot");
    assert_ne!(
        sign_init.semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
        "C_SignInit carries argument semantics for mechanism reads"
    );
    // Mechanism rows: an observed C_SignInit with a mechanism value is attributed.
    let mut state = crate::semantics::State::new(&plan);
    let ev = p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism: 0x101,
        rv: 0,
        slot: sign_init.index,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    };
    state.observe(&ev);
    assert_eq!(
        state.mechanisms().get(&0x101).map(|stat| stat.calls),
        Some(1),
        "mechanism id from a standard-layout slot is attributed without a manifest"
    );
}

#[test]
fn stale_supported_sole_complete_table_keeps_own_layout_evidence() {
    // Controller ruling 2026-11-12 05:25, clause 1: a stale
    // manifest must not make a verified standard-layout
    // replacement WORSE than having no manifest at all. The
    // fallback proof (`manifest_supported`) lends names; the
    // semantic authority comes from the replacement's OWN sole
    // leg, with the layout basis recorded — never confirmed.
    let mut module = sole_complete_module();
    module.scanned.tables[0].manifest_supported = true;
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a sole-complete replacement keeps its own authority under a stale manifest"
    );
    assert_eq!(
        plan.standard_layout_evidence(),
        ["typed getter export"],
        "the basis is the replacement's own layout leg, not the stale manifest"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| plan.is_standard_layout_slot(slot.index)),
        "stale-supported layout slots stay membership-gated, never confirmed"
    );
}

#[test]
fn stale_supported_nonstandard_table_stays_count_only() {
    // Controller ruling 2026-11-12 05:25, clause 2: the stale
    // manifest itself grants NOTHING. A 67-slot replacement
    // (non-standard count, no layout leg of its own) keeps its
    // fallback lent names but stays count-only.
    let mut module = sole_complete_module();
    module.scanned.tables[0].manifest_supported = true;
    module.scanned.tables[0].entries.pop();
    module.entry_objects[0].pop();
    assert_eq!(module.scanned.tables[0].decoded_slot_count(), 67);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    // Decision 154: the dropped entry's export is another place of the same
    // function, so it stays hooked beside the 67 table rows.
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| !slot.semantic_authorized
            && slot.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY),
        "a stale-supported table with no layout leg of its own stays count-only"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.names != ["unknown"]),
        "the stale fallback still lends names so the proof completes"
    );
    assert!(
        plan.standard_layout_evidence().is_empty(),
        "no layout basis is recorded for a stale-only table"
    );
}

fn assert_disagreeing_sole_table_refuses_with_and_without_stale(
    mutate: impl Fn(&mut ReconciledModule),
    agreeing: usize,
    why: &str,
) {
    // F1 toggle (ruling 05:25a): an exports-disagreeing 68-slot
    // replacement refuses identically with and without stale
    // support, in both the main and the scan-authorized lowering.
    // The stale manifest lends names only; the replacement must
    // establish semantic authority independently.
    for stale in [false, true] {
        let mut module = sole_complete_module();
        mutate(&mut module);
        module.scanned.tables[0].manifest_supported = stale;
        for (label, plan) in [
            (
                "main",
                build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty()),
            ),
            (
                "scan-authorized",
                build_from_sources_scan_authorized(
                    std::slice::from_ref(&module),
                    &[],
                    &PinnedObjects::empty(),
                ),
            ),
        ] {
            let context = format!("{why} ({label}, stale={stale})");
            assert_eq!(plan.slots.len(), 68, "{context}: all entries stay admitted");
            assert_eq!(
                plan.modules[0].tables[0].exports_agreeing,
                Some(agreeing),
                "{context}: the replacement disagrees with its own exports"
            );
            assert_eq!(
                plan.modules[0].tables[0].linkage,
                if stale { "manifest" } else { "heuristic" },
                "{context}: stale support reaches the score"
            );
            assert_plan_count_only(&plan, &context);
            assert!(
                plan.standard_layout_evidence().is_empty(),
                "{context}: no layout basis is recorded for a refused table"
            );
            if stale {
                assert!(
                    plan.slots.iter().all(|slot| slot.names != ["unknown"]),
                    "{context}: the stale fallback still lends names"
                );
            }
        }
    }
}

#[test]
fn stale_supported_sole_table_with_swapped_targets_stays_count_only() {
    // F1 twin (swapped-own-targets): swapping two own-object
    // targets keeps all 68 entries present and unique but breaks
    // per-ordinal export agreement (66/68). The 68-slot sole
    // predicate does not itself require full agreement, so the
    // semantic-eligibility gate must refuse — with stale support
    // exactly as without it.
    assert_disagreeing_sole_table_refuses_with_and_without_stale(
        |module| {
            let entries = &mut module.scanned.tables[0].entries;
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
        },
        66,
        "swapped-targets sole table",
    );
}

#[test]
fn stale_supported_sole_table_with_missing_export_stays_count_only() {
    // F1 twin (missing-export): dropping one export symbol (67/68)
    // leaves the (d) export and all 68 entries in place, so only
    // export agreement refuses — with stale support exactly as
    // without it.
    assert_disagreeing_sole_table_refuses_with_and_without_stale(
        |module| {
            let exports: Vec<(String, u64)> = module
                .exports
                .iter()
                .filter(|(name, _)| *name != "C_Sign")
                .cloned()
                .collect();
            assert!(
                exports.iter().any(|(name, _)| name == "C_GetFunctionList"),
                "the (d) export stays, so only agreement refuses"
            );
            module.exports = std::sync::Arc::from(exports);
        },
        67,
        "missing-export sole table",
    );
}

#[test]
fn standard_layout_slot_publishes_only_registered_mechanisms() {
    // Membership gate (controller ruling 2026-11-11 clause 2): a
    // mechanism value read through a standard-layout-only slot
    // publishes only as an exact registered CKM_* member; any
    // other value counts without its number and keeps no row.
    let module = sole_complete_module();
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let sign_init = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot");
    assert!(
        plan.is_standard_layout_slot(sign_init.index),
        "sole-complete authority is standard-layout basis, not manifest"
    );
    let event = |mechanism: u64, extra: u32| p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism,
        rv: 0,
        slot: sign_init.index,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL
            | extra,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    };
    let mut state = crate::semantics::State::new(&plan);
    // Garbage/secret-like word in the mechanism position: never a row.
    state.observe(&event(
        0xCE53_43A9,
        p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED,
    ));
    assert!(
        state.mechanisms().is_empty(),
        "unregistered value through a standard-layout slot keeps no row"
    );
    assert_eq!(
        state
            .semantic_evidence()
            .unregistered_standard_layout_mechanisms,
        1,
        "the gated value is counted without its number"
    );
    // A registered id through the same slot publishes normally.
    state.observe(&event(0x40, 0)); // CKM_SHA256_RSA_PKCS
    let stat = state
        .mechanisms()
        .get(&0x40)
        .expect("registered mechanism row");
    assert_eq!(stat.calls, 1);
    assert!(stat.attributed_standard_layout);
    assert!(!stat.attributed_confirmed);
}

#[test]
fn vendor_shifted_table_stays_count_only_without_manifest() {
    // A vendor-shifted layout (every function sitting one slot
    // away from its standard position) disagrees with the
    // provider's own exports at every ordinal: no layout evidence
    // admits it, so it stays count-only and no argument is read.
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let offsets: Vec<u64> = table.entries.iter().map(|e| e.file_offset).collect();
    let n = offsets.len();
    for (index, entry) in table.entries.iter_mut().enumerate() {
        entry.file_offset = offsets[(index + 1) % n];
    }
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert!(
        plan.slots.iter().all(|slot| !slot.semantic_authorized),
        "shifted table slots carry no semantic authority"
    );
    assert_eq!(plan.standard_layout_slot_count(), 0);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY),
        "shifted table slots stay count-only"
    );
}

#[test]
fn interface_linked_scan_table_mints_main_plan_semantics_without_manifest() {
    // The owner symptom shape (review F4): an exports-vacuous
    // provider (softokn3-like: only the typed getter is exported)
    // whose own exact "PKCS 11" interface record names the table.
    // The sole leg is refused by the 3.x getter presence, so only
    // interface linkage can grant — and it must, in the main plan.
    let mut module = sole_complete_module();
    module.getter_present = true;
    module.exports = std::sync::Arc::from(vec![("C_GetFunctionList".to_string(), 0x1000u64)]);
    module
        .scanned
        .interfaces
        .push(crate::discovery::scan::ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(0),
        });
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "interface-linked slots carry semantic authority without a manifest"
    );
    assert_eq!(
        plan.standard_layout_evidence(),
        ["interface linkage"],
        "the recorded basis is the linkage leg — the only leg that can grant here"
    );
    let sign_init = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot");
    assert_ne!(
        sign_init.semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
    );
    assert!(plan.is_standard_layout_slot(sign_init.index));
    let mut state = crate::semantics::State::new(&plan);
    state.observe(&p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism: 0x101,
        rv: 0,
        slot: sign_init.index,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    });
    assert_eq!(
        state.mechanisms().get(&0x101).map(|stat| stat.calls),
        Some(1),
        "mechanism id from an interface-linked slot is attributed without a manifest"
    );
}

fn interface_linked_module() -> ReconciledModule {
    let mut module = sole_complete_module();
    module.getter_present = true;
    module.exports = std::sync::Arc::from(vec![("C_GetFunctionList".to_string(), 0x1000u64)]);
    module
        .scanned
        .interfaces
        .push(crate::discovery::scan::ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(0),
        });
    module
}

fn assert_plan_count_only(plan: &AttachPlan, why: &str) {
    assert!(
        plan.slots.iter().all(|slot| !slot.semantic_authorized),
        "{why}: no slot carries semantic authority"
    );
    assert_eq!(plan.standard_layout_slot_count(), 0, "{why}");
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY),
        "{why}: every slot stays count-only"
    );
}

#[test]
fn interface_linked_table_with_version_mismatch_stays_count_only() {
    // Ruling clause 1 on the linkage path: an exact "PKCS 11"
    // interface record naming the table does not by itself prove
    // the standard layout — the version field must still match
    // the decoded slot count. A 3.0 table decoded at 68 slots
    // without the wider layouts refuted is unproven, linked or not.
    let mut module = interface_linked_module();
    module.scanned.tables[0].version = (3, 0);
    module.scanned.tables[0].extension_impossible = false;
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "linked table with a version/count mismatch");
}

#[test]
fn interface_linked_short_table_stays_count_only() {
    // Ruling 05:25b twin (non-standard): the linkage record names
    // the table, but 67 entries under a (2, 40) version word fail
    // the clause-1 shape (68), so no slot carries authority. The
    // linked names persist — only the semantic grant is refused.
    let mut module = interface_linked_module();
    let table = &mut module.scanned.tables[0];
    let dropped = table.entries.pop().expect("68 entries");
    assert_eq!(dropped.name, "C_WaitForSlotEvent");
    module.entry_objects[0].pop();
    assert_eq!(module.scanned.tables[0].decoded_slot_count(), 67);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 67);
    assert_plan_count_only(&plan, "linked table with a short slot count");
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
fn interface_linked_table_with_foreign_entry_stays_count_only() {
    // Ruling clause 1 on the linkage path: every retained entry
    // must point into the provider's own object. One entry
    // attaching into another object refuses the whole table —
    // no argument is read through an unproven slot.
    let mut module = interface_linked_module();
    let position = module.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    module.entry_objects[0][position] = PinnedObjectId(43);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "linked table with a foreign entry");
}

fn live_return_module() -> ReconciledModule {
    // Only the subset live-return leg can grant here: the 3.x
    // getter presence refuses the sole leg and the getter-export
    // leg refuses a 2.x table beside it, and nothing links.
    let mut module = sole_complete_module();
    module.getter_present = true;
    module.exports = std::sync::Arc::from(vec![("C_GetFunctionList".to_string(), 0x1000u64)]);
    module.scanned.tables[0].live_return = true;
    module
}

#[test]
fn live_return_subset_table_with_version_mismatch_stays_count_only() {
    // The live-return leg carries the same clause-1 core: a
    // returned table whose version disagrees with its decoded
    // slot count is unproven even in the scan-authorized subset.
    let mut module = live_return_module();
    module.scanned.tables[0].version = (3, 0);
    module.scanned.tables[0].extension_impossible = false;
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_plan_count_only(&plan, "live-return table with a version/count mismatch");
}

#[test]
fn live_return_subset_table_with_foreign_entry_stays_count_only() {
    let mut module = live_return_module();
    let position = module.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    module.entry_objects[0][position] = PinnedObjectId(43);
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_plan_count_only(&plan, "live-return table with a foreign entry");
}

#[test]
fn live_return_subset_healthy_table_still_grants_standard_layout() {
    // Healthy twin: a version-consistent own-object table
    // returned by the typed getter keeps its subset grant.
    let module = live_return_module();
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "healthy live-return table carries semantic authority in the subset"
    );
    assert_eq!(plan.standard_layout_slot_count(), 68);
}

fn move_entry_aside(module: &mut ReconciledModule, name: &str, unpinned: bool) {
    // Move one retained entry out of `entries` the way decode /
    // reconciliation does: the decoded slot count is preserved
    // (entries + NULL holes + unpinned), only its disposition
    // changes.
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == name)
        .expect("entry to move aside");
    let entry = table.entries.remove(position);
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    if unpinned {
        table.unpinned.push(Skipped {
            subject: entry.name.to_string(),
            reason: "target could not be reconciled to a comparable pinned object; entry was not attached"
                .into(),
        });
    } else {
        table.null_entries.push(entry.name);
    }
    assert_eq!(
        module.scanned.tables[0].decoded_slot_count(),
        68,
        "the decoded extent is preserved either way"
    );
}

#[test]
fn interface_linked_table_with_unpinned_nonnull_stays_count_only() {
    // Ruling clause 1 requires every non-NULL slot to point into
    // the provider's own executable text. An unpinned record is
    // a non-NULL target that proof never covered, so dropping it
    // cannot establish whole-table layout evidence for its
    // neighbors: the linked leg refuses like sole/getter do.
    let mut module = interface_linked_module();
    move_entry_aside(&mut module, "C_GetInfo", true);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(
        plan.slots.len(),
        67,
        "the usable observations remain available"
    );
    assert_plan_count_only(&plan, "linked table with an unpinned non-NULL entry");
}

#[test]
fn live_return_subset_table_with_unpinned_nonnull_stays_count_only() {
    // The live-return leg carries the same whole-table core: an
    // unusable non-NULL target in the returned extent refuses
    // semantic authority for the remaining slots.
    let mut module = live_return_module();
    move_entry_aside(&mut module, "C_GetInfo", true);
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(
        plan.slots.len(),
        67,
        "the usable observations remain available"
    );
    assert_plan_count_only(&plan, "live-return table with an unpinned non-NULL entry");
}

#[test]
fn live_return_confirmation_keeps_main_plan_semantics_without_replace() {
    // Static-first episode (v070-static-gap, observed live): the
    // initial scan grants the sole-complete leg and attaches
    // semantic slots; the live C_GetFunctionList return then
    // relabels the same table (live_return) and the rebuilt
    // candidate must confirm — not defeat — the grant, or every
    // capture churns through a detach+reattach static episode.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut confirmed = sole_complete_module();
    confirmed.scanned.tables[0].live_return = true;
    // The live publication module never ran a tables scan
    // (`publication_module` sets `tables_scan_finished: false`),
    // so the scan-finished legs cannot grant it — exactly the
    // live rebuilt candidate.
    confirmed.scanned.tables_scan_finished = false;
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&confirmed),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        rebuilt.slots.iter().all(|slot| slot.semantic_authorized),
        "the confirming live return keeps semantic authority"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.retire.is_empty());
    assert!(
        delta.replace.is_empty(),
        "confirmation must not downgrade attached semantic slots"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the confirmation"
    );
}

#[test]
fn agreeing_live_return_sibling_keeps_main_plan_semantics_without_replace() {
    // Fedora SoftHSM 2.7 shape: the exports table plus its
    // agreeing live C_GetFunctionList return. The sibling
    // confirms the reachable table; it must not read as a rival
    // that downgrades the attached sole-complete grant.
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
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&paired), &[], &PinnedObjects::empty());
    assert!(
        rebuilt.slots.iter().all(|slot| slot.semantic_authorized),
        "the agreeing sibling keeps semantic authority"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.retire.is_empty());
    assert!(
        delta.replace.is_empty(),
        "an agreeing sibling must not downgrade attached semantic slots"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the agreeing sibling"
    );
}

#[test]
fn unfinished_rescan_of_verified_table_keeps_semantics_without_replace() {
    // Desktop-Firefox churn (v070-ff-churn, observed live): a
    // metadata-only loader scan restores the retained tables onto a
    // fresh module shell with `tables_scan_finished=false`, and the
    // complete-scan replacement rebuilds the plan from the same
    // verified table. The exports still confirm every entry, so no
    // slot is replaced by a count-only one (which detaches static
    // probes and reattaches exact pairs).
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut rescanned = sole_complete_module();
    rescanned.scanned.tables_scan_finished = false;
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&rescanned),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        rebuilt.slots.iter().all(|slot| slot.semantic_authorized),
        "the exports confirm the table without a finished scan"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.retire.is_empty());
    assert!(
        delta.replace.is_empty(),
        "the same verified table keeps its basis across the unfinished rescan"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the unfinished rescan"
    );
    assert_eq!(
        plan.standard_layout_slot_count(),
        68,
        "the slots keep their standard-layout basis"
    );
    // The next finished scan re-grants in place: still no replace.
    let finished = sole_complete_module();
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&finished),
        &[],
        &PinnedObjects::empty(),
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        delta.new.is_empty() && delta.retire.is_empty() && delta.replace.is_empty(),
        "the confirming finished scan changes nothing"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the confirming scan"
    );
}
