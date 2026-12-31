// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

/// A provider with a complete table whose `C_Sign` export is other code
/// than the table's entry: 68 table places and one export place.
fn module_with_an_export_place() -> ReconciledModule {
    let mut module = sole_complete_module();
    let mut exports = module.exports.to_vec();
    exports
        .iter_mut()
        .find(|(name, _)| name == "C_Sign")
        .expect("C_Sign export")
        .1 = 0x9000;
    module.exports = std::sync::Arc::from(exports);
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

/// A build with `taken` of the 512 places already allocated.
fn build_beside(modules: &[ReconciledModule], taken: usize, scope: AdmissionScope) -> AttachPlan {
    build_from_sources_with(
        modules,
        &[],
        &[],
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        None,
        ExistingAllocation {
            slots: taken,
            ..ExistingAllocation::NONE
        },
        false,
        AdmissionPolicy::detailed(),
        scope,
        false,
    )
}

/// The export places of a module are charged like its table's entries: the
/// next module gets only what is really left, and a full table is no crash.
#[test]
fn an_export_place_takes_room_from_the_next_module() {
    let left = MAX_SLOTS as u64 - 68;
    let second = scanned_with(
        scanned_key(PinnedObjectId(43)),
        "/opt/second.so",
        (0..left).map(|index| 0x10_000 + index * 8),
    );
    let modules = [module_with_an_export_place(), second];
    let plan = build_beside(&modules, 0, AdmissionScope::Named);
    assert!(plan.slots.len() <= MAX_SLOTS as usize, "{}", plan.slots.len());
    assert!(plan.slots.iter().any(|slot| slot.file_offset == 0x9000));
    assert!(
        plan.modules_skipped
            .iter()
            .any(|skip| skip.subject == "/opt/second.so"),
        "{:?}",
        plan.modules_skipped
    );
}

/// A table that fills the room exactly leaves none for the export place:
/// the module is refused by name, or admitted in part where parts are
/// admitted, and the export place is one of the part.
#[test]
fn an_export_place_that_does_not_fit_is_a_named_loss() {
    let taken = MAX_SLOTS as usize - 68;
    let modules = [module_with_an_export_place()];
    let named = build_beside(&modules, taken, AdmissionScope::Named);
    assert!(named.slots.is_empty(), "{}", named.slots.len());
    assert!(
        named
            .modules_skipped
            .iter()
            .any(|skip| skip.subject == "/opt/p11.so"),
        "{:?}",
        named.modules_skipped
    );
    let shared = build_beside(&modules, taken, AdmissionScope::Shared);
    assert_eq!(shared.slots.len(), 68);
    assert!(shared.slots.iter().any(|slot| slot.file_offset == 0x9000));
    assert!(
        shared
            .modules_skipped
            .iter()
            .any(|skip| skip.reason.starts_with("68 of 69 endpoints attached")),
        "{:?}",
        shared.modules_skipped
    );
}

/// A place is an object and an offset in it: a table entry that leads into
/// another library says nothing about the same offset in this one.
#[test]
fn an_export_is_hooked_beside_a_foreign_entry_at_its_offset() {
    let mut module = module_with_an_export_place();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetInfo")
        .expect("C_GetInfo entry");
    table.entries[position].object = ObjectKey {
        inode: 43,
        ..TEST_OBJECT
    };
    table.entries[position].object_path = "/opt/other.so".into();
    table.entries[position].file_offset = 0x9000;
    module.entry_objects[0][position] = PinnedObjectId(43);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let placed: Vec<u32> = plan
        .slots
        .iter()
        .filter(|slot| slot.file_offset == 0x9000)
        .map(|slot| slot.object.0)
        .collect();
    assert_eq!(placed.len(), 2, "{placed:?}");
    assert!(placed.contains(&module.object.0), "{placed:?}");
}

/// A named library is read from its file at the start and in its program
/// later. Its table is one table, with the best that is known about it.
#[test]
fn a_table_told_by_its_file_and_by_a_program_is_one_row() {
    let row = |linkage, file_offset| TableSummary {
        version: (3, 2),
        entries: 104,
        source: "scan",
        file_offset,
        linkage,
        exports_agreeing: Some(67),
    };
    for order in [["heuristic", "interface"], ["interface", "heuristic"]] {
        let mut tables = Vec::new();
        for linkage in order {
            list_table(&mut tables, row(linkage, Some(0x70c0)));
        }
        assert_eq!(tables, [row("interface", Some(0x70c0))], "{order:?}");
        list_table(&mut tables, row("exports", Some(0x8000)));
        assert_eq!(tables.len(), 2, "another place is another table");
    }
    // Without a place nobody can say that two rows are one table.
    let mut tables = vec![row("heuristic", None)];
    list_table(&mut tables, row("interface", None));
    assert_eq!(tables.len(), 2);
}
