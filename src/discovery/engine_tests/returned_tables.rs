//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Tables that a getter returned and no scan can see, over whole scans of a
//! real process: this one, with a provider that it loads itself.

use super::*;
use crate::discovery::pause::PauseIo;

/// An engine that knows `provider`, with one more table of it that lies on the
/// heap: its getter returned it.
struct Known {
    provider: E07Provider,
    engine: Engine,
    context: LoaderContextId,
    session: ScriptedSession,
}

const HEAP: u64 = 0x10;

impl Known {
    fn new() -> Self {
        let provider = E07Provider::dlopen();
        let mut engine = e07_engine();
        engine.inputs.module_hints = vec![provider.path.clone()];
        let view = engine.view_table.views[0].id();
        let context = e07_loader_context(&mut engine, view);
        let mut known = Self {
            provider,
            engine,
            context,
            session: ScriptedSession::default(),
        };
        known.rescan();
        let path = known.provider.path.display().to_string();
        let modules = &mut known.engine.publish.modules;
        let module = modules
            .iter_mut()
            .find(|module| module.scanned.path == path)
            .expect("the scan finds the provider");
        let mut table = module.scanned.tables[0].clone();
        table.address = HEAP;
        table.file_offset = None;
        table.live_return = true;
        module.scanned.tables.push(table);
        module.entry_objects.push(module.entry_objects[0].clone());
        known
    }

    fn rescan(&mut self) {
        e07_rescan(
            &mut self.engine,
            &mut self.session,
            self.context,
            &mut true,
            &mut PendingViewRetirements::new(),
        );
    }

    /// The module that has the returned table now.
    fn owner(&self) -> Option<&ScannedModule> {
        let mut modules = self.engine.publish.modules.iter();
        let owner = modules.find(|module| module.scanned.tables.iter().any(is_returned));
        owner.map(|module| &module.scanned)
    }

    /// Unloads the provider and loads what stands at its path now.
    fn load_again(&mut self) {
        // SAFETY: the handle is this test's own; `provider` closes the new one.
        unsafe {
            assert_eq!(libc::dlclose(self.provider.handle), 0);
            let path = std::ffi::CString::new(self.provider.path.as_os_str().as_bytes()).unwrap();
            self.provider.handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            assert!(!self.provider.handle.is_null());
        }
    }
}

fn is_returned(table: &ScannedTable) -> bool {
    table.live_return && table.address == HEAP
}

/// Loaded twice, then once: the table stays, and the file no longer counts as
/// loaded twice, or its calls could not be given to one instance any more.
// glibc-only: musl has no `dlmopen`.
#[cfg(target_env = "gnu")]
#[test]
fn a_scan_keeps_the_returned_table_and_counts_the_loads_anew() {
    const TEST: &str = "discovery::engine::tests::returned_tables::a_scan_keeps_the_returned_table_and_counts_the_loads_anew";
    if !crate::test_support::isolation::enter(TEST, "returned-loads") {
        return;
    }
    let mut known = Known::new();
    let second = known.provider.open_second_load();
    known.rescan();
    let owner = known.owner().expect("kept over the second load");
    assert_eq!((owner.double_loaded, owner.same_file_loads), (true, 2));
    // SAFETY: the handle was opened above.
    unsafe { libc::dlclose(second) };
    known.rescan();
    let owner = known.owner().expect("kept over the unload of the second");
    assert_eq!((owner.double_loaded, owner.same_file_loads), (false, 1));
}

/// The thin wrapper: its table points into a helper file that exports no
/// getter. A scan that was not given the file's name leaves it out without a
/// row, which does not say that it was unloaded.
// glibc-only: musl has no `dlmopen`.
#[cfg(target_env = "gnu")]
#[test]
fn a_returned_table_of_a_helper_file_ends_with_the_file() {
    const TEST: &str = "discovery::engine::tests::returned_tables::a_returned_table_of_a_helper_file_ends_with_the_file";
    if !crate::test_support::isolation::enter(TEST, "returned-helper") {
        return;
    }
    let mut known = Known::new();
    known.engine.inputs.module_hints.clear();
    let second = known.provider.open_second_load();
    known.rescan();
    let owner = known.owner().expect("the helper file is still mapped");
    assert_eq!(owner.same_file_loads, 2, "read from the maps");
    // SAFETY: both handles are open; the provider's own is opened again for
    // its end.
    unsafe {
        libc::dlclose(second);
        libc::dlclose(known.provider.handle);
    }
    known.rescan();
    let left = known.owner().is_some();
    let path = std::ffi::CString::new(known.provider.path.as_os_str().as_bytes()).unwrap();
    // SAFETY: as above.
    known.provider.handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW) };
    assert!(!left, "unloaded");
}

/// A new file at the old path is another file: the table of the old one is
/// not its table.
#[test]
fn a_returned_table_ends_when_its_file_is_replaced_and_loaded_again() {
    const TEST: &str = "discovery::engine::tests::returned_tables::a_returned_table_ends_when_its_file_is_replaced_and_loaded_again";
    if !crate::test_support::isolation::enter(TEST, "returned-replaced") {
        return;
    }
    let mut known = Known::new();
    let path = known.provider.path.clone();
    let new = path.with_extension("new");
    std::fs::copy(&path, &new).unwrap();
    std::fs::rename(&new, &path).unwrap();
    known.load_again();
    let skips = known.engine.publish.counters.object_skips.len();
    known.rescan();
    assert!(
        known.owner().is_none(),
        "the old file is not mapped any more"
    );
    let rows = &known.engine.publish.counters.object_skips[skips..];
    assert!(
        rows.iter().all(|row| names_unknown_tables(&row.reason)),
        "nothing is said about the old file: {rows:?}"
    );
}

/// The refresh of a whole process, which `--pid` and `--system` make, keeps
/// the table too, unless the process started another program.
#[test]
fn a_refresh_of_the_process_keeps_the_returned_table_but_an_exec_ends_it() {
    const TEST: &str = "discovery::engine::tests::returned_tables::a_refresh_of_the_process_keeps_the_returned_table_but_an_exec_ends_it";
    if !crate::test_support::isolation::enter(TEST, "returned-refresh") {
        return;
    }
    let mut known = Known::new();
    let view = known.engine.view_table.views[0].id();
    let refreshed_with_table = |known: &mut Known| {
        let (scans, _, _, _) = known.engine.scan_inventory_views(
            &BTreeSet::from([view]),
            "a refresh failed",
            &mut || Some(0),
        );
        let (_, modules, _) = &scans[0];
        let mut tables = modules.iter().flat_map(|module| &module.tables);
        tables.any(is_returned)
    };
    assert!(refreshed_with_table(&mut known));
    known.engine.view_table.owe_exec_rearm(view, None);
    assert!(!refreshed_with_table(&mut known));
}

/// A process that ended between the scan and the pinning of its old files is
/// an ordinary end, not a gap.
#[test]
fn a_process_that_ended_leaves_no_row_about_its_returned_tables() {
    let mut child = std::process::Command::new("sleep")
        .arg("600")
        .spawn()
        .unwrap();
    let mut engine = Engine::empty();
    let view = ProcessView::open(ProcessViewId::for_test(0), child.id()).unwrap();
    let (_fixture, _view, mut scanned, _pins) = loaded_seed_provider();
    scanned.view = view.id();
    scanned.mount_namespace = view.mount_namespace();
    scanned.tables = vec![ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: HEAP,
        file_offset: None,
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    }];
    engine.view_table.views.push(view);
    engine.publish.modules.push(ReconciledModule {
        scanned,
        object: PinnedObjectId(7),
        entry_objects: vec![Vec::new()],
        forward_verified: Vec::new(),
        exports: std::sync::Arc::from([]),
        getter_present: false,
        witness_fault: false,
    });
    child.kill().unwrap();
    child.wait().unwrap();
    let mut skipped = Vec::new();
    engine.keep_returned_tables(
        0,
        &mut Vec::new(),
        &mut PinnedObjects::empty(),
        &mut skipped,
    );
    assert!(skipped.is_empty(), "{skipped:?}");
    let rows = &engine.publish.counters.object_skips;
    assert!(rows.is_empty(), "{rows:?}");
}

/// A table whose functions belong to two files is a returned one in each part,
/// so a scan does not end it. That it gives no names is tested with a real one
/// (`ambiguous_factory_ownership_keeps_verified_code_targets_count_only`).
#[test]
fn both_parts_of_a_table_of_two_files_are_returned_ones() {
    use crate::discovery::identity::open_view_object_cached;
    let mut engine = Engine::empty();
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    engine.view_table.views.push(view);
    let dir = tempfile::tempdir().unwrap();
    let bytes = std::fs::read("/bin/true").unwrap();
    let mut mounts = crate::process::MountTableCache::default();
    let mut budget = CaptureWorkBudget::default();
    let entries = ["one.so", "two.so"].map(|name| {
        let path = dir.path().join(name);
        std::fs::write(&path, &bytes).unwrap();
        let view = &engine.view_table.views[0];
        let (_file, object) =
            open_view_object_cached(view, &path, &mut mounts, &mut budget).unwrap();
        ScannedEntry {
            name: "C_Initialize",
            object,
            object_path: path.display().to_string(),
            file_offset: 0x1000,
        }
    });
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: entries.to_vec(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: HEAP,
        file_offset: None,
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    record.pid_tgid = u64::from(std::process::id()) << 32;
    record.hook_ts_ns = 1_000_000;
    engine
        .apply_unowned_publication(
            table,
            true,
            0,
            &record,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
            "live export discovery",
        )
        .unwrap();
    assert_eq!(engine.publish.modules.len(), 2);
    for module in &engine.publish.modules {
        let part = &module.scanned;
        assert!(is_returned(&part.tables[0]), "{}", part.path);
    }
}

/// What the pause asks through the real session: files and different function
/// lists of the child, from nothing again after an exec.
#[test]
fn the_pause_sees_what_is_new_among_the_providers_of_the_child() {
    let child = crate::run::OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
    let mut engine = Engine::empty();
    let view = ProcessView::open(ProcessViewId::for_test(0), child.pid()).unwrap();
    let view_id = view.id();
    engine.view_table.views.push(view);
    engine.owned_run.begin(child.pid());
    let known = |engine: &mut Engine| {
        let mut session = ScriptedSession::default();
        let no = || -> Result<bool, String> { Ok(false) };
        crate::discovery::pause::SessionPauseIo::new(engine, &mut session, &child, &no, &no)
            .providers_known()
    };
    let none = known(&mut engine);
    assert_eq!(none.known, 0);

    let (_fixture, _view, mut scanned, _pins) = loaded_seed_provider();
    scanned.view = view_id;
    let table = |minor, address| ScannedTable {
        version: (3, minor),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address,
        file_offset: None,
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    };
    scanned.tables = vec![table(0, 1)];
    engine.publish.modules.push(ReconciledModule {
        scanned,
        object: PinnedObjectId(7),
        entry_objects: vec![Vec::new()],
        forward_verified: Vec::new(),
        exports: std::sync::Arc::from([]),
        getter_present: false,
        witness_fault: false,
    });
    let one = known(&mut engine);
    assert!(one.adds_to(none));
    engine.publish.modules[0].scanned.tables.push(table(0, 2));
    let copied = known(&mut engine);
    assert!(!copied.adds_to(one), "the same list at another address");
    engine.publish.modules[0].scanned.tables.push(table(1, 3));
    let two = known(&mut engine);
    assert!(two.adds_to(copied), "another list");

    let mut exec: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exec.kind = DISCOVERY_KIND_EXEC;
    exec.pid_tgid = u64::from(child.pid()) << 32;
    exec.hook_ts_ns = u64::MAX;
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exec,
        &mut PendingViewRetirements::new(),
    );
    let started = known(&mut engine);
    assert_eq!(started.known, 0, "these are the modules of the old program");
    assert!(!started.adds_to(two));
    engine.view_table.exec_rearm_views.clear();
    engine.publish.modules[0].scanned.tables.truncate(1);
    assert!(
        known(&mut engine).adds_to(two),
        "fewer than before, but all new"
    );
}
