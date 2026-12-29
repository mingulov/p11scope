
fn loaded_seed_provider_with_seed_table(
    owned_loader: bool,
    readable_table: bool,
) -> (
    LoadedSeedProvider,
    ProcessView,
    ScannedModule,
    PinnedObjects,
) {
    let dir = tempfile::tempdir().unwrap();
    let library = dir.path().join("seed-provider.so");
    let source = dir.path().join("seed-provider.c");
    let runner_source = dir.path().join("seed-runner.c");
    let runner = dir.path().join("seed-runner");
    std::fs::write(
        &source,
        r#"
#include <stddef.h>
/* Manifest places in the tests: a hook goes only where a function starts. */
#define FILLER(n) void seed_filler_##n(void) {}
#define FILLER10(n) FILLER(n##0) FILLER(n##1) FILLER(n##2) FILLER(n##3) FILLER(n##4) \
    FILLER(n##5) FILLER(n##6) FILLER(n##7) FILLER(n##8) FILLER(n##9)
FILLER10(1) FILLER10(2) FILLER10(3) FILLER10(4) FILLER10(5)
FILLER10(6) FILLER10(7) FILLER10(8) FILLER10(9)
int C_GetFunctionList(void **out);
#ifdef P11SCOPE_SEED_READABLE_TABLE
static struct {
    unsigned char version[2];
    void *functions[68];
} seed_selection_table __attribute__((used)) = {
    {7,231}, {[67] = (void *)C_GetFunctionList}
};
static struct {
    const char *name;
    void *table;
    unsigned long flags;
} seed_selection_interface = {"Opaque Fixture", &seed_selection_table, 0};
#define SEED_TABLE (&seed_selection_table)
#define SEED_INTERFACE (&seed_selection_interface)
#else
#define SEED_TABLE NULL
#define SEED_INTERFACE NULL
#endif
__attribute__((visibility("default"), noinline))
int C_GetFunctionList(void **out) {
    if (out != NULL) *out = SEED_TABLE;
    return 0;
}
__attribute__((visibility("default"), noinline))
int C_GetInterfaceList(void *out, unsigned long *count) {
    if (out != NULL) *(void **)out = NULL;
    if (count != NULL) *count = 0;
    return 0;
}
__attribute__((visibility("default"), noinline))
int C_GetInterface(const char *name, void *version, void **out, unsigned long flags) {
    (void)name;
    (void)version;
    (void)flags;
    if (out != NULL) *out = SEED_INTERFACE;
    return 0;
}
"#,
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(readable_table.then_some("-DP11SCOPE_SEED_READABLE_TABLE"))
            .args(["-shared", "-fPIC", "-o"])
            .arg(&library)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(
        &runner_source,
        r#"
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) return 2;
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) return 3;
    /* Cooperative readiness: with argv[2] the runner reports past-dlopen
       itself, so the waiter never infers loader completion from stable
       maps. Fail closed (no silent runner) when the report cannot land. */
    if (argc == 3) {
        FILE *ready = fopen(argv[2], "w");
        if (ready == NULL) return 4;
        if (fputs("READY\n", ready) < 0 || fclose(ready) != 0) return 4;
    }
    /* The test owns this child's lifetime (the fixture guard kills it):
       never expire on wall time. A sleep here lets a slow instrumented
       runner outlive its provider and flakes live-process assertions. */
    for (;;) pause();
    dlclose(handle);
    return 0;
}
"#,
    )
    .unwrap();
    let mut link = std::process::Command::new("gcc");
    link.arg("-o").arg(&runner).arg(&runner_source).arg("-ldl");
    if owned_loader {
        let executable = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let (interpreter, _) =
            read_bounded_interpreter(&executable, executable.metadata().unwrap().len()).unwrap();
        let loader = dir.path().join("seed-loader.so");
        std::fs::copy(
            interpreter.expect("the dynamic test executable has PT_INTERP"),
            &loader,
        )
        .unwrap();
        link.arg(format!("-Wl,--dynamic-linker={}", loader.display()));
    }
    assert!(link.status().unwrap().success());
    let child = std::process::Command::new(&runner)
        .arg(&library)
        .die_with_parent()
        .spawn()
        .unwrap();
    let fixture = LoadedSeedProvider {
        child,
        peers: Vec::new(),
        _dir: dir,
    };
    let view = ProcessView::open(ProcessViewId::for_test(0), fixture.child.id()).unwrap();
    let mut mapped = None;
    for _ in 0..200 {
        let maps =
            parse_maps(&std::fs::read(format!("/proc/{}/maps", fixture.child.id())).unwrap())
                .unwrap();
        let map_index = MapIndex::new(&maps).expect("the loaded child maps snapshot is valid");
        mapped = maps
            .iter()
            .find_map(|mapping| match map_index.resolve(mapping.start) {
                Resolved::File {
                    path: MappedPath::Usable(path),
                    ..
                } if path == library => Some((mapping.clone(), path)),
                _ => None,
            });
        if mapped.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let (mapping, mapped_path) = mapped.expect("the loaded seed provider is mapped");
    // A SIGSTOP after this fixture returns freezes the child wherever it
    // is: unless the provider's executable row is already mapped, a later
    // stop can pin the child mid-dlopen and any executable-row read then
    // fails. Wait for that row here (bounded); the returned module still
    // names the first mapping found above.
    let mut exec_mapped = false;
    for _ in 0..500 {
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", fixture.child.id())).unwrap();
        if maps_have_executable_image(&maps, &library) {
            exec_mapped = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(exec_mapped, "the loaded seed provider is executable-mapped");
    let mut module = mapped_object(&view, &mapping, &mapped_path);
    module.exports = vec!["C_GetFunctionList".into()];
    let pins = pin_test_module(&view, &module);
    (fixture, view, module, pins)
}
fn initial_export_route() -> (LoadedSeedProvider, Engine, ScriptedSession) {
    initial_export_route_from_seed(loaded_seed_provider())
}
fn initial_export_route_from_seed(
    seed: (
        LoadedSeedProvider,
        ProcessView,
        ScannedModule,
        PinnedObjects,
    ),
) -> (LoadedSeedProvider, Engine, ScriptedSession) {
    let (fixture, view, mut module, pins) = seed;
    let pid = view.pid();
    module.exports = vec![
        "C_GetFunctionList".into(),
        "C_GetInterfaceList".into(),
        "C_GetInterface".into(),
    ];
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    engine.view_table.ids.set_next(1);
    engine.view_table.views.push(view);
    let candidate = engine
        .live_candidate(pins, vec![module], Vec::new())
        .unwrap();
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .unwrap();
    assert!(outcome.accepted());
    engine
        .arm_loader_or_partial(
            0,
            &mut session,
            &mut additions_allowed,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(additions_allowed);
    (fixture, engine, session)
}

/// Fix-round-1 provenance exit (`Engine::owned_publication_pending`):
/// pending holds only while a seeded object is mapped in the owned pid's
/// views and no module of that object in those views carries a typed
/// live-returned table. E1-E9 drive the predicate through the production
/// seed route, then vary the modules and plan.
fn seed_route_provenance_setup() -> (LoadedSeedProvider, Engine, ScriptedSession, u32) {
    // No readable seed table: the rescan admits no table slot, so the
    // drain cannot absorb the seed at its key; the E-flips use a
    // stand-in tables[0] instead.
    let (fixture, mut engine, mut session) =
        initial_export_route_from_seed(loaded_seed_provider_with_seed_table(false, false));
    assert!(
        !engine.publish.modules.is_empty(),
        "the seed route binds the provider"
    );
    session.dynamic_attach_reports_added = true;
    engine.attach_initial_exports(
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
    );
    // The seed is a loader-scan artifact: neither the route nor the
    // export attach places one. A production RT_ADD scan binds the
    // provider and seeds it (probe: seeds 0 -> 1, scans 0 -> 1); the
    // drain then retires the deferred scan, leaving seeds == 1.
    // (`announced_count = 0` in place seeds nothing, so the drain stays.)
    assert_eq!(engine.view_table.views.len(), 1, "the route opens one view");
    let pid = engine.view_table.views[0].pid();
    session.counters.loader_hits = 2;
    let context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(0))[0];
    let spec = engine
        .loader_registry
        .context(context)
        .unwrap()
        .spec
        .clone();
    let mapping = spec.mapping.as_ref().unwrap();
    let mut record = loader_record_for(context, pid);
    record.table_ptr = mapping.start + (spec.hook.file_offset - mapping.file_offset);
    record.hook_ts_ns = engine.view_table.views[0].admitted_ns();
    let mut pending_views = PendingViewRetirements::new();
    engine.update_counter_snapshot(&session).unwrap();
    record.announced_count = 1;
    engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut pending_views,
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        1,
        "the binding scan seeds the provider"
    );
    let mut consistent = record;
    consistent.announced_count = 0;
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(consistent)))].into();
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.drain_discovery_from(&mut session).unwrap();
    assert!(
        engine.loader.pending_loader_scans.is_empty(),
        "the drain retires the deferred scan"
    );
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        1,
        "the seed survives the drain"
    );
    assert_eq!(
        engine.publish.modules[0].scanned.view,
        engine.view_table.views[0].id(),
        "the rescan merges into the seed view's module"
    );
    // The plain fixture decodes no table; the E-tests flip tables[0],
    // so stand one in when the scan left none (the flip, never the
    // fixture's decode, is under test).
    if engine.publish.modules[0].scanned.tables.is_empty() {
        let object = engine.publish.modules[0].object;
        let key = engine.publish.modules[0].scanned.key;
        let path = engine.publish.modules[0].scanned.path.clone();
        engine.publish.modules[0].scanned.tables.push(ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name: "C_Initialize",
                object: key,
                object_path: path,
                file_offset: 0x1000,
            }],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        });
        engine.publish.modules[0].entry_objects.push(vec![object]);
        engine.publish.modules[0].forward_verified.push(vec![false]);
    }
    (fixture, engine, session, pid)
}

/// One interface triple for table 0 with the given name class.
fn provenance_interface(name_class: &'static str) -> ScannedInterface {
    ScannedInterface {
        index: 0,
        name_class,
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    }
}

/// A static (non-seed) slot standing in for a production-scan table slot,
/// per the `complete_initial_arming_files_no_window_gap` precedent: the
/// seed route binds the provider but reads no tables.
fn provenance_static_slot(engine: &Engine, file_offset: u64) -> plan::Slot {
    plan::Slot {
        index: engine.publish.plan.slots.len() as u32,
        descriptor_index: 1,
        object: engine.publish.modules[0].object,
        object_path: engine.publish.modules[0].scanned.path.clone(),
        file_offset,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[1],
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![engine.publish.plan.modules[0].id],
    }
}

/// E1: seed only. The setup seeds the object through a production
/// scan, mapping it with no live-returned table, so the publication is
/// pending.
#[test]
fn e1_owned_pending_seed_mapped_without_typed_table() {
    let (_fixture, engine, _session, pid) = seed_route_provenance_setup();
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        1,
        "the setup seeds exactly one object"
    );
    assert!(
        engine.loader.pending_loader_scans.is_empty(),
        "no loader scan may mask the seed exit"
    );
    assert!(
        engine.publish.modules.iter().all(|module| module
            .scanned
            .tables
            .iter()
            .all(|table| !table.live_return)),
        "the route returns no table live"
    );
    assert!(engine.owned_publication_pending(pid));
}

/// E2: seed plus static slots, `live_return = false` (NSS before
/// publication). Static interface/exports/heuristic/manifest slots never
/// prove publication, so the seed stays pending. Kills `7e97d4efb` (any
/// non-seed slot cleared the seed) and the live_return-drop mutant.
#[test]
fn e2_owned_pending_static_slots_without_live_return() {
    let (_fixture, mut engine, _session, pid) = seed_route_provenance_setup();
    let offset = engine.publish.plan.slots[0].file_offset.wrapping_add(0x1000);
    let slot = provenance_static_slot(&engine, offset);
    engine.publish.plan.slots.push(slot);
    assert!(
        engine.publish.modules.iter().all(|module| module
            .scanned
            .tables
            .iter()
            .all(|table| !table.live_return)),
        "static slots carry no live return"
    );
    assert!(
        engine.loader.pending_loader_scans.is_empty(),
        "no loader scan may mask the seed exit"
    );
    assert!(engine.owned_publication_pending(pid));
}

/// E3: seed plus a typed live-returned table on O in the owned view. The
/// publication event clears the seed. Kills the base (pending forever).
#[test]
fn e3_owned_pending_cleared_by_typed_live_return() {
    let (_fixture, mut engine, _session, pid) = seed_route_provenance_setup();
    engine.publish.modules[0].scanned.interfaces = vec![provenance_interface("exact_standard")];
    engine.publish.modules[0].scanned.tables[0].live_return = true;
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        1,
        "the seed is still placed: the live return clears it, not absorption"
    );
    assert!(
        engine.loader.pending_loader_scans.is_empty(),
        "no loader scan may mask the seed exit"
    );
    assert!(!engine.owned_publication_pending(pid));
}

/// E4: the typed live return exists only in another pid's view. O in the
/// owned view still awaits its own publication, so the owned pid stays
/// pending while the other pid is clear. Kills the view-filter drop.
#[test]
fn e4_owned_pending_live_return_in_other_view_only() {
    let (_fixture, mut engine, _session, pid) = seed_route_provenance_setup();
    let other = ProcessView::open(ProcessViewId::for_test(32), std::process::id()).unwrap();
    let other_pid = other.pid();
    assert_ne!(other_pid, pid, "the twin view belongs to another pid");
    engine.view_table.views.push(other);
    let mut twin = engine.publish.modules[0].clone();
    twin.scanned.view = ProcessViewId::for_test(32);
    twin.scanned.interfaces = vec![provenance_interface("exact_standard")];
    twin.scanned.tables[0].live_return = true;
    engine.publish.modules.push(twin);
    assert!(
        engine.publish.modules[0]
            .scanned
            .tables
            .iter()
            .all(|table| !table.live_return),
        "the owned view's module returns no table live"
    );
    assert!(engine.owned_publication_pending(pid));
    assert!(
        !engine.owned_publication_pending(other_pid),
        "the view that saw the publication is clear"
    );
}

/// E5: foreign publication. A's table targets O and a live return lands
/// on B, a module of another object: neither proves O's publication, so
/// O stays pending. Kills the object-filter drop (and `7e97d4efb`, whose
/// slot-topology rule the foreign slot targeting O defeats).
#[test]
fn e5_owned_pending_foreign_live_return_targets_seed_object() {
    let (_fixture, mut engine, _session, pid) = seed_route_provenance_setup();
    let seed_object = engine.publish.modules[0].object;
    let mut foreign = engine.publish.modules[0].clone();
    foreign.object = PinnedObjectId(seed_object.0.wrapping_add(4242));
    assert_ne!(foreign.object, seed_object);
    foreign.scanned.interfaces = vec![provenance_interface("exact_standard")];
    foreign.scanned.tables[0].live_return = true;
    // A's table targets O: every entry of the live table names O.
    while foreign.entry_objects.len() < foreign.scanned.tables.len() {
        foreign.entry_objects.push(Vec::new());
    }
    foreign.entry_objects[0] = vec![seed_object; foreign.scanned.tables[0].entries.len()];
    engine.publish.modules.push(foreign);
    // The foreign table's slot targets O, like a cross-object publication.
    let offset = engine.publish.plan.slots[0].file_offset.wrapping_add(0x1000);
    let mut slot = provenance_static_slot(&engine, offset);
    slot.module_ids = Vec::new();
    engine.publish.plan.slots.push(slot);
    assert!(
        engine.publish.modules[0]
            .scanned
            .tables
            .iter()
            .all(|table| !table.live_return),
        "the seed object's own module returns no table live"
    );
    assert!(engine.owned_publication_pending(pid));
}

/// E6: opaque-only live return (a vendor interface triple, no
/// `exact_standard` name for the table). The table's publisher is still
/// unproven, so the seed stays pending. Kills the opaque-check drop.
#[test]
fn e6_owned_pending_opaque_only_live_return() {
    let (_fixture, mut engine, _session, pid) = seed_route_provenance_setup();
    engine.publish.modules[0].scanned.interfaces = vec![provenance_interface("other")];
    engine.publish.modules[0].scanned.tables[0].live_return = true;
    assert!(
        table_has_only_opaque_interfaces(0, &engine.publish.modules[0].scanned.interfaces),
        "the test's own triple is opaque through the production helper"
    );
    assert!(engine.owned_publication_pending(pid));
}

/// E7: O live-returned, then its slots retired. Once a publication
/// happened, losing coverage later is the coverage-retired gap's report,
/// not "publication pending": the seed stays clear. Kills the
/// must-stay-attached mutant.
#[test]
fn e7_owned_pending_cleared_despite_retired_slots() {
    let (_fixture, mut engine, _session, pid) = seed_route_provenance_setup();
    let offset = engine.publish.plan.slots[0].file_offset.wrapping_add(0x1000);
    let slot = provenance_static_slot(&engine, offset);
    engine.publish.plan.slots.push(slot);
    engine.publish.modules[0].scanned.interfaces = vec![provenance_interface("exact_standard")];
    engine.publish.modules[0].scanned.tables[0].live_return = true;
    engine.publish.plan.deactivate((engine.publish.plan.slots.len() - 1) as u32);
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        1,
        "retiring the static slot leaves the seed placed"
    );
    assert!(!engine.owned_publication_pending(pid));
}

/// E7b: a retired static slot with no live return. Retirement proves no
/// publication, so the seed stays pending.
#[test]
fn e7b_owned_pending_retired_static_without_live_return() {
    let (_fixture, mut engine, _session, pid) = seed_route_provenance_setup();
    let offset = engine.publish.plan.slots[0].file_offset.wrapping_add(0x1000);
    let slot = provenance_static_slot(&engine, offset);
    engine.publish.plan.slots.push(slot);
    engine.publish.plan.deactivate((engine.publish.plan.slots.len() - 1) as u32);
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        1,
        "retiring the static slot leaves the seed placed"
    );
    assert!(engine.owned_publication_pending(pid));
}

/// E8: the seed absorbed at its key. A table slot at the seed's own key
/// ends the seed's pending state through the base exit (no live return
/// is set, so only the absorption clears it).
#[test]
fn e8_owned_pending_seed_absorbed_at_key() {
    let (_fixture, mut engine, _session, pid) = seed_route_provenance_setup();
    assert_eq!(
        engine.publish.plan.slots.len(),
        3,
        "the setup admits only the seeds of the getters"
    );
    let seed = engine.publish.plan.slots[0].clone();
    // A table slot arrives at the seed's own key, then the seed retires
    // into it: the rebuild's absorption, minus the rebuild.
    let mut absorbed = provenance_static_slot(&engine, seed.file_offset);
    absorbed.object = seed.object;
    engine.publish.plan.slots.push(absorbed);
    engine.publish.plan.deactivate(seed.index);
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        0,
        "the seed is absorbed at its key"
    );
    assert_eq!(engine.publish.plan.slots.len(), 4, "both slots stay visible");
    assert!(
        engine.publish.modules.iter().all(|module| module
            .scanned
            .tables
            .iter()
            .all(|table| !table.live_return)),
        "no live return may mask the absorption exit"
    );
    assert!(!engine.owned_publication_pending(pid));
}

/// E9: the `pending_loader_scans` branch is unchanged. A production
/// RT_ADD plants a scan for the owned view and seeds the provider it
/// binds (probe: seeds 0 -> 1, scans 0 -> 1, modules 0 -> 1). Engine A
/// retires the seed through production retirement, so the scan alone
/// holds pending; engine B drains the scan, which closes the scan exit
/// while the seed exit holds undisturbed.
#[test]
fn e9_owned_pending_loader_scan_branch_unchanged() {
    // Engine A: the scan alone holds pending once the seed retires.
    let (_fixture, mut engine, _context, mut add, mut session) = armed_seed_route(2);
    let pid = engine.view_table.views[0].pid();
    let mut pending_views = PendingViewRetirements::new();
    engine.update_counter_snapshot(&session).unwrap();
    add.announced_count = 1;
    engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record: add,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut pending_views,
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        1,
        "the binding scan seeds the provider"
    );
    assert!(engine.owned_publication_pending(pid));
    assert_eq!(
        engine.publish.plan.slots.len(),
        3,
        "the scan admits only the seeds of the getters"
    );
    engine.publish.plan.deactivate(0);
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        0,
        "retirement closes the seed exit"
    );
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    assert!(
        engine.owned_publication_pending(pid),
        "the scan alone holds pending"
    );
    // Engine B: draining the scan closes only the scan exit.
    let (_fixture, mut engine, _context, mut add, mut session) = armed_seed_route(2);
    let pid = engine.view_table.views[0].pid();
    let mut pending_views = PendingViewRetirements::new();
    engine.update_counter_snapshot(&session).unwrap();
    add.announced_count = 1;
    engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record: add,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut pending_views,
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    let mut consistent = add;
    consistent.announced_count = 0;
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(consistent)))].into();
    engine.frame.frame_work_budget_ns = 0;
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(
        engine.loader.pending_loader_scans.len(),
        1,
        "an empty budget leaves the scan pending"
    );
    assert!(engine.owned_publication_pending(pid));
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.drain_discovery_from(&mut session).unwrap();
    assert!(engine.loader.pending_loader_scans.is_empty());
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        1,
        "the seed exit is undisturbed by the drain"
    );
    assert!(
        engine.owned_publication_pending(pid),
        "the seed holds after the scan closes"
    );
}

/// E10, E4's mirror: the seed stays in the plan but the seeded
/// object has no module in the owned pid's views (every module
/// retargeted to a foreign view). The mapped-in-views conjunct fails,
/// so the predicate is false. Kills the dropped-`objects.contains`
/// mutant.
#[test]
fn e10_owned_pending_seed_object_only_in_foreign_view() {
    let (_fixture, mut engine, _session, pid) = seed_route_provenance_setup();
    let other = ProcessView::open(ProcessViewId::for_test(33), std::process::id()).unwrap();
    assert_ne!(other.pid(), pid, "the twin view belongs to another pid");
    engine.view_table.views.push(other);
    for module in engine.publish.modules.iter_mut() {
        module.scanned.view = ProcessViewId::for_test(33);
    }
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        1,
        "the seed stays in the plan while its object leaves the owned views"
    );
    assert!(
        engine.loader.pending_loader_scans.is_empty(),
        "no loader scan may mask the mapped-views exit"
    );
    assert!(
        !engine.owned_publication_pending(pid),
        "an object unmapped from the owned views holds nothing pending"
    );
}

/// One data-driven record-guard cell: a fresh foreign view (the
/// setup's own view is already unpaused, which would make the
/// pre-assert vacuous), an unheld record of the given publishing
/// kind, and exact marking asserts. The marking sets are cleared
/// between cells so each kind stands alone.
fn assert_publishing_kind_marks_unpaused(
    engine: &mut Engine,
    mark: fn(&mut Engine, &DiscoveryRecord),
    kind: u8,
    kind_name: &str,
    view_id: ProcessViewId,
) {
    engine.loader.unpaused_loader_views.clear();
    let other = ProcessView::open(view_id, std::process::id()).unwrap();
    let other_pid = other.pid();
    engine.view_table.views.push(other);
    assert!(!engine.loader.unpaused_loader_views.contains(&view_id));
    assert!(!engine.loader.paused_loader_views.contains(&view_id));
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = kind;
    record.pid_tgid = u64::from(other_pid) << 32;
    mark(engine, &record);
    assert!(
        engine.loader.unpaused_loader_views.contains(&view_id),
        "an unheld {kind_name} marks its views unpaused"
    );
    assert!(
        !engine.loader.paused_loader_views.contains(&view_id),
        "a {kind_name} never marks paused"
    );
}

/// Record-guard arms, data-driven: every publishing kind marks its
/// pid's views unpaused through `note_record_protection` when unheld.
/// The loader cell calls the guard directly: through the batch path
/// the scan also marks loader records, so the batch pair alone
/// cannot isolate the guard's loader arm. One dropped-kind mutant
/// per kind.
#[test]
fn unheld_publishing_records_mark_their_views_unpaused() {
    let (_fixture, mut engine, _session, _pid) = seed_route_provenance_setup();
    for (index, (kind, name)) in [
        (DISCOVERY_KIND_LOADER, "loader record"),
        (DISCOVERY_KIND_FUNCTION_LIST_RETURN, "function-list return"),
        (
            DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
            "interface-list-element return",
        ),
        (DISCOVERY_KIND_INTERFACE_RETURN, "interface return"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_publishing_kind_marks_unpaused(
            &mut engine,
            Engine::note_record_protection,
            kind,
            name,
            ProcessViewId::for_test(40 + index as u32),
        );
    }
}

/// Terminal-twin return arms, data-driven: the terminal drain books
/// every publishing kind (including the loader record) as never
/// pause-held through `note_terminal_record_unheld`. One dropped-kind
/// mutant per kind, like the main guard.
#[test]
fn terminal_drain_publishing_records_mark_their_views_unpaused() {
    let (_fixture, mut engine, _session, _pid) = seed_route_provenance_setup();
    for (index, (kind, name)) in [
        (DISCOVERY_KIND_LOADER, "terminal loader record"),
        (
            DISCOVERY_KIND_FUNCTION_LIST_RETURN,
            "terminal function-list return",
        ),
        (
            DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
            "terminal interface-list-element return",
        ),
        (DISCOVERY_KIND_INTERFACE_RETURN, "terminal interface return"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_publishing_kind_marks_unpaused(
            &mut engine,
            Engine::note_terminal_record_unheld,
            kind,
            name,
            ProcessViewId::for_test(50 + index as u32),
        );
    }
}
