//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system.rs

use super::*;
use crate::discovery::identity::{pin_scanned_view_objects, test_fixture};
use crate::discovery::scan::{ScannedEntry, ScannedTable};

/// A real pinned object (the small owned fixture), its pin set, its id
/// in that set, and its executable file ranges.
fn pinned_fixture() -> (
    ScannedModule,
    PinnedObjects,
    PinnedObjectId,
    Vec<(u64, u64)>,
) {
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let module = test_fixture::small_owned_module(&view);
    let mut budget = CaptureWorkBudget::default();
    let (pins, skipped) =
        pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    let object = pins
        .id_for_scanned(&module, module.key, &module.path)
        .expect("the fixture pin resolves");
    let file = scopekit_heldfile::open_object(std::path::Path::new(&module.path))
        .expect("the fixture opens");
    let inspected = p11scope_manifest::identity::inspect_file(&file).expect("the fixture inspects");
    (module, pins, object, inspected.executable_ranges)
}

fn decoded_table(entries: Vec<ScannedEntry>) -> ScannedTable {
    ScannedTable {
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
    }
}

fn collection_with(
    pid: u32,
    view: ProcessViewId,
    module: ScannedModule,
    pins: PinnedObjects,
) -> Collection {
    let member = MemberResult {
        read_ns: None,
        libraries: None,
        pid,
        view,
        status: MemberStatus::Scanned,
        work_disposition: MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        generation: None,
        complete_scan: Some(CompleteMemberScan::scripted(
            MemberGeneration {
                start_time: None,
                exe: None,
            },
            0,
            1,
        )),
        application: InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
        mapping_scan_completed: true,
        hints_examined: true,
        modules: vec![module],
        examined: vec![],
        pins,
        gaps: vec![],
        scan_ms: 0,
    };
    Collection {
        enumerated: vec![pid],
        selected: vec![pid],
        cap: 1,
        cap_hit: false,
        members: vec![member],
        scope_gaps: vec![],
        proc_list_failed: false,
        sweep: vec![],
        sweep_unavailable: BTreeSet::new(),
        budget: CaptureWorkBudget::default(),
        digests: BTreeMap::new(),
        generations: BTreeMap::new(),
        unchanged: Default::default(),
        stopped: false,
    }
}

/// An executable offset the pin proves nothing about: inside a `PF_X`
/// range (the crash shape — a uprobe planted here runs mid-instruction)
/// but in neither proof list.
fn unproven_executable_offset(
    pins: &PinnedObjects,
    object: PinnedObjectId,
    executable: &[(u64, u64)],
) -> u64 {
    let exports = pins.exports_for(object);
    let starts = pins.function_starts_for(object);
    let (start, end) = executable
        .iter()
        .max_by_key(|(start, end)| end - start)
        .copied()
        .expect("the fixture has an executable range");
    ((start + 1)..end)
        .find(|offset| {
            !exports.iter().any(|(_, proven)| proven == offset)
                && starts.binary_search(offset).is_err()
        })
        .expect("an unproven executable offset exists")
}

#[test]
fn bind_collection_refuses_uncorroborated_non_entry_offsets() {
    let (mut module, pins, object, executable) = pinned_fixture();
    let dangling = unproven_executable_offset(&pins, object, &executable);
    module.tables = vec![decoded_table(vec![ScannedEntry {
        name: "C_Initialize",
        object: module.key,
        object_path: module.path.clone(),
        file_offset: dangling,
    }])];
    let pid = std::process::id();
    let mut collection = collection_with(pid, module.view, module, pins);

    let bound = bind_collection(&mut collection);

    // The module reconciles (its identity held) but the unproven
    // entry is gone from the bound tables.
    assert_eq!(bound.reconciled.len(), 1, "the module identity held");
    let tables = &bound.reconciled[0].2.scanned.tables;
    assert_eq!(tables.len(), 1);
    assert!(
        tables[0].entries.is_empty(),
        "the uncorroborated non-entry offset must not bind: {:?}",
        tables[0].entries
    );
    // The refusal is a named gap, never silence: the bind gap, the
    // table-level record, and the lost complete scan (partial catalog).
    assert_eq!(
        bound.bind_gaps.len(),
        1,
        "one named gap: {:?}",
        bound.bind_gaps
    );
    let gap = &bound.bind_gaps[0];
    assert_eq!(gap.pid, Some(pid));
    assert_eq!(gap.subject, "C_Initialize");
    assert!(
        gap.reason.contains("not a proven function entry") && gap.reason.contains("not attached"),
        "the gap names the check and the outcome: {}",
        gap.reason
    );
    assert_eq!(tables[0].unpinned.len(), 1);
    assert!(
        collection.members[0].complete_scan.is_none(),
        "the refused member loses its complete scan"
    );
}

/// Programs 1, 2 and 3, each with a library of its own in `folder`. The bytes of
/// `libraries` make the files different ones or copies.
fn three_programs(folder: &std::path::Path, libraries: [&str; 3]) -> Collection {
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let programs = (1..).zip(libraries).map(|(pid, bytes)| {
        let path = folder.join(format!("{pid}.so"));
        let mut library = std::fs::read(test_fixture::small_owned_object()).unwrap();
        library.extend(bytes.bytes());
        std::fs::write(&path, library).unwrap();
        let module = test_fixture::owned_module_at(&view, &path);
        let mut budget = CaptureWorkBudget::default();
        let modules = std::slice::from_ref(&module);
        let (pins, skipped) = pin_scanned_view_objects(&view, modules, &mut budget).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        collection_with(pid, module.view, module, pins)
    });
    let join = |mut all: Collection, one: Collection| {
        all.members.extend(one.members);
        all
    };
    programs.reduce(join).unwrap()
}

/// The programs whose scans are still taken for complete.
fn completely_read(collection: &Collection) -> Vec<u32> {
    let members = collection.members.iter();
    let whole = members.filter(|member| member.complete_scan.is_some());
    whole.map(|member| member.pid).collect()
}

/// Somebody opens a library for writing after its program was read and before the
/// files of all programs are put together. That says nothing about the other
/// programs: their scans stay complete, or `inventory` could not tell any more
/// whose calls it counts. In a process of its own, because leases are switched on
/// for all of it.
#[test]
fn a_library_open_for_writing_costs_no_other_program_its_scan() {
    const TEST: &str = "inspect_system::bind_collection_strict_tests::a_library_open_for_writing_costs_no_other_program_its_scan";
    if !crate::test_support::isolation::enter(TEST, "a-writer-costs-no-other-program") {
        return;
    }
    p11scope_providers::guard::set_up(true, |_| {});
    let folder = tempfile::tempdir().unwrap();
    let mut collection = three_programs(folder.path(), ["before", "written", "after"]);
    let write = std::fs::OpenOptions::new().write(true).clone();
    let _writer = write.open(folder.path().join("2.so")).unwrap();

    let bound = bind_collection(&mut collection);

    let named: BTreeSet<_> = bound.bind_gaps.iter().map(|gap| gap.pid).collect();
    assert_eq!(named, [Some(2)].into(), "{:?}", bound.bind_gaps);
    assert_eq!(completely_read(&collection), [1, 3]);
}

/// The kernel does not say whether two files with the same bytes are one. Only the
/// programs that use one of the two lose their scans.
#[test]
fn two_files_that_may_be_one_cost_only_their_programs_the_scan() {
    use crate::discovery::identity::{
        ScriptedAnswer, let_files_be_on_an_overlay_for_test, let_kernel_say_for_test,
    };
    let folder = tempfile::tempdir().unwrap();
    let mut collection = three_programs(folder.path(), ["copy", "other", "copy"]);
    for member in &mut collection.members {
        let_files_be_on_an_overlay_for_test(&mut member.pins);
    }
    let copy = collection.members[0].pins.pinned().next().unwrap();
    let copy = copy.sha256.to_string().leak();
    let_kernel_say_for_test(ScriptedAnswer::Unavailable(copy));

    let bound = bind_collection(&mut collection);

    let gaps = &bound.bind_gaps;
    assert!(gaps.len() == 1 && gaps[0].pid.is_none(), "{gaps:?}");
    assert_eq!(completely_read(&collection), [2]);
}

#[test]
fn bind_collection_binds_corroborated_tables_without_entry_proof() {
    let (mut module, pins, object, executable) = pinned_fixture();
    let offset = unproven_executable_offset(&pins, object, &executable);
    let mut table = decoded_table(vec![ScannedEntry {
        name: "C_Initialize",
        object: module.key,
        object_path: module.path.clone(),
        file_offset: offset,
    }]);
    // A live provider return vouches for these slots, so no
    // function-entry proof is required.
    table.live_return = true;
    module.tables = vec![table];
    let pid = std::process::id();
    let mut collection = collection_with(pid, module.view, module, pins);

    let bound = bind_collection(&mut collection);

    assert_eq!(bound.reconciled.len(), 1);
    let entries = &bound.reconciled[0].2.scanned.tables[0].entries;
    assert_eq!(
        entries.len(),
        1,
        "the corroborated entry binds: {entries:?}"
    );
    assert!(bound.bind_gaps.is_empty(), "{:?}", bound.bind_gaps);
    assert!(collection.members[0].complete_scan.is_some());
}

#[test]
fn bind_collection_binds_proven_function_entries_on_uncorroborated_tables() {
    let (mut module, pins, object, _) = pinned_fixture();
    let starts = pins.function_starts_for(object);
    assert!(
        !starts.is_empty(),
        "the fixture must carry function-start proofs or the check is vacuous"
    );
    module.tables = vec![decoded_table(vec![ScannedEntry {
        name: "C_Initialize",
        object: module.key,
        object_path: module.path.clone(),
        file_offset: starts[0],
    }])];
    let pid = std::process::id();
    let mut collection = collection_with(pid, module.view, module, pins);

    let bound = bind_collection(&mut collection);

    assert_eq!(bound.reconciled.len(), 1);
    let entries = &bound.reconciled[0].2.scanned.tables[0].entries;
    assert_eq!(entries.len(), 1, "the proven entry binds: {entries:?}");
    assert!(bound.bind_gaps.is_empty(), "{:?}", bound.bind_gaps);
    assert!(collection.members[0].complete_scan.is_some());
}

#[test]
fn bind_collection_function_starts_come_from_executable_segments() {
    let (_module, pins, object, executable) = pinned_fixture();
    assert!(
        !executable.is_empty(),
        "the fixture must have executable ranges or the check is vacuous"
    );
    // This fixture carries no wanted `C_*` dynamic symbols, so its
    // export list is empty and export PF_X stays pinned at the pin
    // layer instead. This test covers function starts alone.
    let inside = |offset: u64| {
        executable
            .iter()
            .any(|(start, end)| *start <= offset && offset < *end)
    };
    let starts = pins.function_starts_for(object);
    assert!(
        !starts.is_empty(),
        "the fixture must carry function-start proofs or the check is vacuous"
    );
    for offset in starts.iter() {
        assert!(
            inside(*offset),
            "function-start proof outside every executable segment: {offset:#x}"
        );
    }
}

/// A refused entry plus a proved sibling through catalog assembly:
/// the refusal surfaces as a named `skipped` row with its table
/// `unpinned` record and a partial catalog, while the sibling still
/// binds. Fails when `bind_gaps` propagation is removed.
#[test]
fn bind_collection_refusal_surfaces_as_skipped_and_partial_catalog() {
    let (mut module, pins, object, executable) = pinned_fixture();
    let dangling = unproven_executable_offset(&pins, object, &executable);
    let starts = pins.function_starts_for(object);
    assert!(
        !starts.is_empty(),
        "the fixture must carry function-start proofs or the check is vacuous"
    );
    let proved = starts[0];
    assert_ne!(
        dangling, proved,
        "the refused and proved offsets must differ"
    );
    module.tables = vec![decoded_table(vec![
        ScannedEntry {
            name: "C_Initialize",
            object: module.key,
            object_path: module.path.clone(),
            file_offset: dangling,
        },
        ScannedEntry {
            name: "C_GetFunctionList",
            object: module.key,
            object_path: module.path.clone(),
            file_offset: proved,
        },
    ])];
    let pid = std::process::id();
    let mut collection = collection_with(pid, module.view, module, pins);
    let bound = bind_collection(&mut collection);
    assert_eq!(bound.bind_gaps.len(), 1, "{:?}", bound.bind_gaps);
    assert_eq!(bound.bind_gaps[0].subject, "C_Initialize");
    let tables = &bound.reconciled[0].2.scanned.tables;
    assert_eq!(
        tables[0].entries.len(),
        1,
        "the proved sibling still binds: {:?}",
        tables[0].entries
    );
    assert_eq!(tables[0].entries[0].file_offset, proved);
    assert_eq!(tables[0].unpinned.len(), 1);
    assert_eq!(tables[0].unpinned[0].subject, "C_Initialize");
    let catalog = assemble(
        collection,
        bound,
        None,
        AdmissionPolicy::detailed(),
        crate::plan::AdmissionScope::Shared,
    );
    assert_eq!(
        catalog.scan_status, "partial",
        "skipped: {:?}, notes: {:?}",
        catalog.skipped, catalog.notes
    );
    assert_eq!(catalog.skipped.len(), 1, "{:?}", catalog.skipped);
    assert_eq!(catalog.skipped[0].subject, "C_Initialize");
    assert!(
        catalog.skipped[0]
            .reason
            .contains("not a proven function entry"),
        "{}",
        catalog.skipped[0].reason
    );
    assert!(
        catalog
            .notes
            .iter()
            .all(|note| note.subject != "C_Initialize"),
        "a refusal is a loss, never a note: {:?}",
        catalog.notes
    );
    assert_eq!(
        catalog.objects.len(),
        1,
        "the proved sibling keeps its provider object"
    );
    let object = &catalog.objects[0];
    assert_eq!(
        object.observations.len(),
        1,
        "one deep-scan observation per provider object"
    );
    assert_eq!(object.observations[0].pid, pid);
    let tables = &object.observations[0].tables;
    assert_eq!(tables.len(), 1, "the bound table survives assembly");
    assert_eq!(tables[0].entries.len(), 1, "{:?}", tables[0].entries);
    assert_eq!(tables[0].entries[0].file_offset, proved);
    assert_eq!(tables[0].unpinned.len(), 1, "{:?}", tables[0].unpinned);
    assert_eq!(tables[0].unpinned[0].subject, "C_Initialize");
    assert!(
        tables[0].unpinned[0]
            .reason
            .contains("not a proven function entry"),
        "{}",
        tables[0].unpinned[0].reason
    );
    match &object.admission {
        AdmissionRecord::Admitted { endpoints, .. } => {
            assert_eq!(*endpoints, 1, "the proved sibling admits one endpoint");
        }
        other => panic!("the proved sibling stays admitted: {other:?}"),
    }
}

/// Bind gaps file by source, not by reason text: every binder
/// refusal shape whose pathname contains the verified-absence marker
/// still lands in `skipped`, while genuine verified absence in
/// ordinary gaps still lands in `notes`.
#[test]
fn bind_gaps_with_marker_pathnames_stay_losses_by_source() {
    use crate::discovery::scan::{NO_TABLE_FOUND_MARKER, no_table_found_reason};
    let marker_path = format!("/tmp/{NO_TABLE_FOUND_MARKER}/libprobe.so");
    let refusal = |subject: &str, suffix: &str| {
        PidGap::member(
            7,
            Skipped {
                subject: subject.into(),
                reason: format!("{marker_path}{suffix}"),
            },
        )
    };
    let bind_gaps = vec![
        refusal(
            "C_Initialize",
            " does not define C_Initialize at the uncorroborated offset and the \
             offset is not a proven function entry; entry was not attached",
        ),
        refusal(
            "C_Initialize",
            " has a different target ABI from its provider; entry was not attached",
        ),
        refusal(
            "C_Initialize",
            " could not be reconciled to a comparable pinned object; entry was not \
             attached",
        ),
        refusal(
            "C_GetFunctionList",
            " does not define C_GetFunctionList at the forwarded offset; entry was not \
             attached",
        ),
    ];
    let gaps = vec![PidGap::member(
        9,
        Skipped {
            subject: "/opt/b.so".into(),
            reason: no_table_found_reason("/opt/b.so", false),
        },
    )];
    let (skipped, notes) = split_gaps(gaps, bind_gaps);
    assert_eq!(
        skipped.len(),
        4,
        "marker pathnames must not hide refusals: {skipped:?}"
    );
    assert!(skipped.iter().all(|gap| gap.pid == Some(7)), "{skipped:?}");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert_eq!(notes[0].pid, Some(9));
    assert_eq!(notes[0].subject, "/opt/b.so");
}

/// End-to-end pathname case: a real provider file copied under a
/// directory whose name contains the verified-absence marker. Its
/// strict refusal embeds that pathname and must still surface as
/// `skipped` with a partial catalog.
#[test]
fn bind_gap_with_marker_pathname_surfaces_as_skipped_and_partial() {
    use crate::discovery::scan::NO_TABLE_FOUND_MARKER;
    use scopekit_procfs::maps::Device;
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let source = test_fixture::small_owned_object();
    let dir = tempfile::tempdir().unwrap();
    let marker_dir = dir.path().join(NO_TABLE_FOUND_MARKER);
    std::fs::create_dir_all(&marker_dir).unwrap();
    let dest = marker_dir.join("libmarker-probe.so");
    std::fs::copy(source, &dest).unwrap();
    let file = scopekit_heldfile::open_object(&dest).expect("marker copy opens");
    let mapping = p11scope_manifest::identity::mapping_file_key(&file).expect("marker copy keys");
    let key = ObjectKey {
        device: Device {
            major: mapping.device_major,
            minor: mapping.device_minor,
        },
        inode: mapping.inode,
    };
    let mut module = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key,
        path: dest.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: Vec::new(),
        tables: Vec::new(),
        interfaces: Vec::new(),
    };
    let mut budget = CaptureWorkBudget::default();
    let (pins, skipped) =
        pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    let object = pins
        .id_for_scanned(&module, module.key, &module.path)
        .expect("the marker pin resolves");
    let inspected = p11scope_manifest::identity::inspect_file(&file).expect("marker copy inspects");
    let dangling = unproven_executable_offset(&pins, object, &inspected.executable_ranges);
    module.tables = vec![decoded_table(vec![ScannedEntry {
        name: "C_Initialize",
        object: module.key,
        object_path: module.path.clone(),
        file_offset: dangling,
    }])];
    let pid = std::process::id();
    let mut collection = collection_with(pid, module.view, module, pins);
    let bound = bind_collection(&mut collection);
    assert_eq!(bound.bind_gaps.len(), 1, "{:?}", bound.bind_gaps);
    assert!(
        bound.bind_gaps[0].reason.contains(NO_TABLE_FOUND_MARKER),
        "the refusal must embed the marker pathname to test the shape: {}",
        bound.bind_gaps[0].reason
    );
    let catalog = assemble(
        collection,
        bound,
        None,
        AdmissionPolicy::detailed(),
        crate::plan::AdmissionScope::Shared,
    );
    assert_eq!(
        catalog.scan_status, "partial",
        "skipped: {:?}, notes: {:?}",
        catalog.skipped, catalog.notes
    );
    assert_eq!(catalog.skipped.len(), 1, "{:?}", catalog.skipped);
    assert!(
        catalog
            .notes
            .iter()
            .all(|note| note.subject != "C_Initialize"),
        "a marker-pathname refusal is a loss, never a note: {:?}",
        catalog.notes
    );
    drop(dir);
}
