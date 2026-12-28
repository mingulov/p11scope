
/// RED (fix round 1): a full 3.0 provider whose interface-getter slot
/// forwards to a preloaded same-named export still names every ordinal
/// (linkage `exports`) and keeps the getter-export grant: the verified
/// forward agrees with the provider's exports instead of contradicting
/// them. Amendment 22:45 2026-11-11. Drives the production scan → pin →
/// bind → plan chain over a real interposed child.
fn assert_3x_interface_forward_keeps_authority(getter: &str) {
    let names = full_3x_names();
    let (loaded, preload) = Loaded::build_3x_interposed(getter, false);
    let exports = loaded.exports_by_offset_for(&names);
    assert_eq!(
        exports.len(),
        FULL_3X_ORDINALS,
        "every name is its own stub"
    );
    let preload_file = std::fs::File::open(&preload).unwrap();
    let preload_offsets =
        scopekit_elf::exports_matching(&preload_file, &[getter]).unwrap();
    assert_eq!(
        preload_offsets.len(),
        1,
        "the preload exports exactly the getter"
    );
    let (_, preload_offset) = &preload_offsets[0];
    let (reconciled, _pinned, lost) = loaded.reconciled_with_loss();
    assert!(lost.is_empty(), "the verified forward binds: {lost:?}");
    assert_eq!(reconciled.len(), 1);
    // Bind-time verification proof: the forwarded entry's name/offset
    // exactly matches the pinned preload's own ELF definition, and
    // every other entry stays in the provider object.
    let key = reconciled[0].scanned.key;
    let entries = &reconciled[0].scanned.tables[0].entries;
    assert_eq!(entries.len(), FULL_3X_ORDINALS);
    for entry in entries {
        if entry.name == getter {
            assert_ne!(entry.object, key, "the getter slot forwards out");
            assert_eq!(
                entry.file_offset, *preload_offset,
                "the forwarded slot targets the preload's export"
            );
        } else {
            assert_eq!(
                entry.object, key,
                "only the getter forwards: {}",
                entry.name
            );
        }
    }
    let provider = reconciled[0].object;
    let plan = build_from_reconciled_modules(&reconciled);
    let tables = &plan.modules[0].tables;
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].version, (3, 0), "{tables:?}");
    assert_eq!(tables[0].linkage, "exports", "{tables:?}");
    assert_eq!(plan.slots.len(), FULL_3X_ORDINALS);
    assert_eq!(plan.standard_layout_slot_count(), 92);
    assert_eq!(plan.standard_layout_evidence(), ["typed getter export"]);
    let surface = plan
        .surfaces
        .iter()
        .find(|surface| surface.source.contains("table 3.0"))
        .expect("the 3.0 table surface is published");
    assert_eq!(surface.walk, "full", "{surface:?}");
    assert_eq!(surface.functions, FULL_3X_ORDINALS, "{surface:?}");
    let (forwarded, local): (Vec<_>, Vec<_>) =
        plan.slots.iter().partition(|slot| slot.names == [getter]);
    assert_eq!(forwarded.len(), 1, "one forwarded slot: {:?}", plan.slots);
    assert_eq!(
        forwarded[0].semantics,
        SlotSemantics::COUNT_ONLY,
        "the exempted getter slot stays count-only"
    );
    assert_ne!(
        forwarded[0].object, provider,
        "the getter slot targets the preload"
    );
    assert_eq!(local.len(), FULL_3X_ORDINALS - 1);
    for slot in &local {
        assert_eq!(
            slot.object, provider,
            "every mechanism-published slot stays own-object: {slot:?}"
        );
        assert!(
            !slot.aliased,
            "every mechanism-published slot stays unambiguous: {slot:?}"
        );
    }
}

#[test]
fn interposed_3x_interface_forward_keeps_authority() {
    assert_3x_interface_forward_keeps_authority("C_GetInterface");
}

#[test]
fn interposed_3x_interface_list_forward_keeps_authority() {
    assert_3x_interface_forward_keeps_authority("C_GetInterfaceList");
}

/// The hostile twin: a 3.0 interface-getter slot forwarded to the
/// preload's *decoy* export — a wrong offset — must not name the
/// table. Bind refuses the forward and every ordinal stays `unknown`
/// (linkage `heuristic`): the interface exemption trusts only a
/// forward the pinned target's own `.dynsym` resolves by name.
fn assert_3x_interface_misdirected_stays_unnamed(getter: &str) {
    let (loaded, preload) = Loaded::build_3x_interposed(getter, true);
    let preload_file = std::fs::File::open(&preload).unwrap();
    let mut preload_offsets =
        scopekit_elf::exports_matching(&preload_file, &[getter, "p11scope_decoy"])
            .unwrap();
    preload_offsets.sort();
    assert_eq!(
        preload_offsets.len(),
        2,
        "the preload exports the getter and the decoy"
    );
    let genuine = preload_offsets
        .iter()
        .find(|(name, _)| name == getter)
        .map(|(_, offset)| *offset)
        .expect("the preload exports the getter");
    let decoy = preload_offsets
        .iter()
        .find(|(name, _)| name == "p11scope_decoy")
        .map(|(_, offset)| *offset)
        .expect("the preload exports the decoy");
    assert_ne!(
        genuine, decoy,
        "the decoy must sit at a different offset than the getter"
    );
    let (reconciled, _pinned, lost) = loaded.reconciled_with_loss();
    assert_eq!(reconciled.len(), 1);
    assert_eq!(
        lost.len(),
        1,
        "exactly the misdirected getter is refused: {lost:?}"
    );
    assert_eq!(lost[0].subject, getter);
    assert!(
        lost[0].reason.contains(getter) && lost[0].reason.contains("not attached"),
        "the refusal names the check and the outcome: {}",
        lost[0].reason
    );
    let plan = build_from_reconciled_modules(&reconciled);
    let tables = &plan.modules[0].tables;
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].version, (3, 0), "{tables:?}");
    assert_eq!(tables[0].linkage, "heuristic", "{tables:?}");
    assert_eq!(plan.slots.len(), FULL_3X_ORDINALS - 1);
    for slot in &plan.slots {
        assert_eq!(slot.names, ["unknown"], "{slot:?}");
    }
    assert_count_only(&plan);
}

#[test]
fn misdirected_3x_interface_forward_stays_unnamed() {
    assert_3x_interface_misdirected_stays_unnamed("C_GetInterface");
}

#[test]
fn misdirected_3x_interface_list_forward_stays_unnamed() {
    assert_3x_interface_misdirected_stays_unnamed("C_GetInterfaceList");
}

/// A table that contradicts any exported name is refused as a whole: the
/// single table predicate never names a suspect layout by position.
#[test]
fn one_contradicted_export_leaves_every_ordinal_unknown() {
    let loaded = Loaded::build(Variant::Swapped);
    let plan = loaded.plan();

    assert_eq!(plan.modules[0].tables[0].linkage, "heuristic");
    assert_eq!(plan.slots.len(), LEGACY_ORDINALS);
    for slot in &plan.slots {
        assert_eq!(slot.names, ["unknown"], "{slot:?}");
    }
    assert_count_only(&plan);
}

/// Two ordinals on one exported stub are one target: one row, both names,
/// aliased — the grouping README promises to disclose.
#[test]
fn two_ordinals_on_one_exported_stub_are_one_aliased_row() {
    let loaded = Loaded::build(Variant::SharedStub);
    let exports = loaded.exports_by_offset();
    let shared = exports
        .iter()
        .find(|(_, names)| names.len() == 2)
        .map(|(offset, names)| (*offset, names.clone()))
        .expect("the alias shares one offset");
    assert_eq!(shared.1, ["C_CancelFunction", "C_GetFunctionStatus"]);
    let plan = loaded.plan();

    assert_eq!(plan.modules[0].tables[0].linkage, "exports");
    assert_eq!(plan.slots.len(), LEGACY_ORDINALS - 1);
    let slot = plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == shared.0)
        .expect("the shared stub is one slot");
    assert_eq!(slot.names, shared.1);
    assert!(slot.aliased);
    // Owner 2026-11-11: sole-complete authorizes every slot; the aliased
    // pair shares one signature, so it carries that descriptor (a
    // conflicting-signature alias would resolve to count-only instead).
    assert_sole_authorized(&plan);
}

/// An IFUNC symbol's value is its resolver, never the function: ruling D
/// counts the names as exports, but resolver offsets never name a table.
#[test]
fn ifunc_resolver_addresses_never_corroborate_a_table() {
    let loaded = Loaded::build(Variant::IfuncResolvers);
    let resolver_exports = loaded.exports_by_offset();
    assert_eq!(resolver_exports.len(), LEGACY_ORDINALS);
    assert!(resolver_exports.values().all(|names| names.len() == 1));
    let plan = loaded.plan();

    assert_eq!(plan.modules[0].tables[0].linkage, "heuristic");
    for slot in &plan.slots {
        assert_eq!(slot.names, ["unknown"], "{slot:?}");
    }
    assert_count_only(&plan);
}

/// The witness flags ride the production pin → bind chain: the compiled
/// fixture exports its 3.x getter as an IFUNC (no definition in the
/// witness), yet the pinned entry and the bound module both record the
/// presence bit. Stubbing `export_witness_flags_for` to `(false, false)`
/// turns this red.
#[test]
fn an_ifunc_getter_presence_bit_survives_pin_and_bind() {
    let loaded = Loaded::build(Variant::IfuncGetter);
    let (reconciled, pinned) = loaded.reconciled();
    assert_eq!(reconciled.len(), 1);
    let module = &reconciled[0];
    assert!(
        !module
            .exports
            .iter()
            .any(|(name, _)| name == "C_GetInterface"),
        "an IFUNC getter leaves no definition in the witness"
    );
    assert_eq!(
        pinned.export_witness_flags_for(module.object),
        (true, false),
        "the pinned entry records the IFUNC getter presence"
    );
    assert!(
        module.getter_present,
        "binding carries the pinned presence bit onto the module"
    );
    assert!(
        !module.witness_fault,
        "a healthy image binds without a witness fault"
    );
}

/// A table of version 2.0 has 67 functions, one less than the later ones. All
/// of them show their mechanisms.
#[test]
fn every_old_version_has_its_mechanisms() {
    for (minor, functions) in [(0, 67), (1, 68), (40, 68)] {
        let plan = Loaded::build(Variant::Labelled(minor)).plan();
        assert_eq!(plan.modules[0].tables[0].version, (2, minor));
        assert_eq!(plan.slots.len(), functions, "2.{minor}");
        assert_sole_authorized(&plan);
    }
}

/// An interface getter can hand out a wider table than the old one beside it,
/// so the exports alone do not prove the old one then. NSS's names for such a
/// getter count as the standard ones do.
#[test]
fn an_interface_getter_asks_for_more_proof_of_an_old_table() {
    assert_sole_authorized(&Loaded::build(Variant::With("NSC_GetFunctionList")).plan());
    for name in [
        "C_GetInterface",
        "C_GetInterfaceList",
        "NSC_GetInterface",
        "NSC_GetInterfaceList",
        "FC_GetInterface",
        "FC_GetInterfaceList",
    ] {
        let plan = Loaded::build(Variant::With(name)).plan();
        assert_eq!(plan.modules[0].tables[0].linkage, "exports", "{name}");
        assert_count_only(&plan);
    }
}

#[test]
fn the_fixture_source_is_the_2_40_layout() {
    // Guard the fixture itself: 68 functions, the version bytes first.
    let text = source(Variant::Agreeing);
    assert_eq!(text.matches("unsigned long C_").count(), LEGACY_ORDINALS);
    assert!(text.contains("{ 2, 40, {"));
}

/// An entry reconciliation could not pin (for example one forwarded into an
/// object it could not open) is moved from `entries` to `unpinned`, never
/// dropped from the evidence. If its standard name is exported by this
/// object, the table points somewhere else for that name: a contradiction,
/// not a neutral hole.
#[test]
fn an_unpinned_entry_whose_name_is_exported_contradicts_the_table() {
    use super::{
        ExportAgreement, ObjectExports, ScannedEntry, ScannedTable, Skipped, export_agreement,
    };
    use scopekit_procfs::maps::{Device, ObjectKey};

    let object = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 42,
    };
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Initialize",
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        }],
        null_entries: vec!["C_GetFunctionStatus"],
        unpinned: vec![Skipped {
            subject: "C_Sign".into(),
            reason: "/opt/dep.so could not be reconciled to a comparable pinned object; \
                     entry was not attached"
                .into(),
        }],
        address: 0x7000,
        file_offset: Some(0x100),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let symbols = vec![
        ("C_Initialize".to_string(), 0x10),
        ("C_Sign".to_string(), 0x40),
        ("C_GetFunctionStatus".to_string(), 0x50),
    ];
    let agreement = export_agreement(
        &table,
        &ObjectExports {
            object,
            symbols: &symbols,
            getter_present: false,
            witness_fault: false,
        },
    );
    assert_eq!(
        agreement,
        ExportAgreement {
            agreeing: 1,
            disagreeing: 1,
        },
        "the unpinned C_Sign contradicts; the NULL entry stays neutral"
    );
    assert!(!agreement.corroborates());
}

/// RED (live triage): the interposed bootstrap — `C_GetFunctionList`
/// forwarded to another object while the rest of the table agrees —
/// keeps its ABI-definitional name instead of contradicting the table.
/// The dynamic linker resolves that relocation by name, so the target is
/// a `C_GetFunctionList` definition by construction; the unanimous rest
/// proves the layout is a real function list. Isolation check for the
/// scoring arm only: production tables reach this score after bind
/// verifies the forward against the pinned target's own exports, and a
/// forward to a wrong offset is refused before scoring (see the
/// `forwarded_bootstrap_to_a_wrong_offset` twin).
#[test]
fn forwarded_bootstrap_with_agreeing_rest_keeps_its_name() {
    use super::{ExportAgreement, ObjectExports, ScannedEntry, ScannedTable, export_agreement};
    use scopekit_procfs::maps::{Device, ObjectKey};

    let object = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 42,
    };
    let forwarded = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 43,
    };
    let table = ScannedTable {
        version: (3, 2),
        walk: "known_prefix",
        entries: vec![
            ScannedEntry {
                name: "C_Initialize",
                object,
                object_path: "/opt/p11.so".into(),
                file_offset: 0x10,
            },
            ScannedEntry {
                name: "C_GetFunctionList",
                object: forwarded,
                object_path: "/opt/dep.so".into(),
                file_offset: 0xebe0,
            },
        ],
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0x100),
        live_return: false,
        manifest_supported: false,
        extension_impossible: true,
    };
    let symbols = vec![
        ("C_Initialize".to_string(), 0x10),
        ("C_GetFunctionList".to_string(), 0x20),
    ];
    let agreement = export_agreement(
        &table,
        &ObjectExports {
            object,
            symbols: &symbols,
            getter_present: false,
            witness_fault: false,
        },
    );
    assert_eq!(
        agreement,
        ExportAgreement {
            agreeing: 2,
            disagreeing: 0,
        },
        "the forwarded bootstrap agrees once the rest proves the layout"
    );
    assert!(agreement.corroborates());
}

/// The bootstrap exemption needs the layout proof: a forwarded
/// `C_GetFunctionList` with no agreeing entry anywhere is a contradiction,
/// exactly as before — a lone forward proves nothing.
#[test]
fn forwarded_bootstrap_without_agreeing_rest_still_contradicts() {
    use super::{ExportAgreement, ObjectExports, ScannedEntry, ScannedTable, export_agreement};
    use scopekit_procfs::maps::{Device, ObjectKey};

    let object = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 42,
    };
    let forwarded = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 43,
    };
    let table = ScannedTable {
        version: (3, 2),
        walk: "known_prefix",
        entries: vec![ScannedEntry {
            name: "C_GetFunctionList",
            object: forwarded,
            object_path: "/opt/dep.so".into(),
            file_offset: 0xebe0,
        }],
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0x100),
        live_return: false,
        manifest_supported: false,
        extension_impossible: true,
    };
    let symbols = vec![("C_GetFunctionList".to_string(), 0x20)];
    let agreement = export_agreement(
        &table,
        &ObjectExports {
            object,
            symbols: &symbols,
            getter_present: false,
            witness_fault: false,
        },
    );
    assert_eq!(
        agreement,
        ExportAgreement {
            agreeing: 0,
            disagreeing: 1,
        },
        "a lone forwarded bootstrap contradicts"
    );
    assert!(!agreement.corroborates());
}

/// The bootstrap exemption is narrow: a forwarded ordinary entry still
/// contradicts even when the rest of the table agrees.
#[test]
fn forwarded_non_bootstrap_with_agreeing_rest_still_contradicts() {
    use super::{ExportAgreement, ObjectExports, ScannedEntry, ScannedTable, export_agreement};
    use scopekit_procfs::maps::{Device, ObjectKey};

    let object = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 42,
    };
    let forwarded = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 43,
    };
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![
            ScannedEntry {
                name: "C_Initialize",
                object,
                object_path: "/opt/p11.so".into(),
                file_offset: 0x10,
            },
            ScannedEntry {
                name: "C_Login",
                object: forwarded,
                object_path: "/opt/dep.so".into(),
                file_offset: 0x30,
            },
        ],
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0x100),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let symbols = vec![
        ("C_Initialize".to_string(), 0x10),
        ("C_Login".to_string(), 0x70),
    ];
    let agreement = export_agreement(
        &table,
        &ObjectExports {
            object,
            symbols: &symbols,
            getter_present: false,
            witness_fault: false,
        },
    );
    assert_eq!(
        agreement,
        ExportAgreement {
            agreeing: 1,
            disagreeing: 1,
        },
        "only the bootstrap forward is exempt"
    );
    assert!(!agreement.corroborates());
}
