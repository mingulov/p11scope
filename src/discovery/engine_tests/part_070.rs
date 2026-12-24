
// Audit F5/F7 spill-then-settle publication pair: five distinct one-target
// heuristic tables, admitted whole beside the sidecar provider; the second
// publication corroborates the fifth table with a live return and rebuilds
// through the same stable-ID extension path the engine uses.
// PA-9/C1: every build holds a sidecar provider beside the closure, so the
// fitting five admit whole; closure-alone would take published-only.
fn spill_history_engine() -> (Engine, ScannedModule) {
    let mut raw = p11kit_like_64_table_module();
    raw.tables.truncate(5);
    for table in &mut raw.tables {
        table.entries.truncate(1);
    }
    raw.interfaces.clear();
    let sidecar = overlay_module(overlay_key(58));
    let mut engine = Engine::empty();
    let mut spill_pins = overlay_pins(&[(raw.key, OVERLAY_SHA, 1), (sidecar.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut spill_pins);
    engine.publish.pinned = spill_pins;
    let (modules, skipped) = bind_scanned_modules(&[raw.clone(), sidecar], &mut engine.publish.pinned);
    assert!(skipped.is_empty());
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.modules = modules;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    (engine, raw)
}

fn publish_fifth_table_live(engine: &mut Engine, mut raw: ScannedModule) {
    raw.tables[4].live_return = true;
    let sidecar = overlay_module(overlay_key(58));
    let (modules, skipped) = bind_scanned_modules(&[raw, sidecar], &mut engine.publish.pinned);
    assert!(skipped.is_empty());
    let mut rebuilt = plan::build_from_reconciled_modules(&modules);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut rebuilt, &modules, &[], &engine.publish.pinned)
        .unwrap();
    engine
        .publish.plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap();
    engine.publish.modules = modules;
    engine.publish_current_capture_facts().unwrap();
}

/// Audit F5 (round-1 vehicle retired): five heuristic tables are a closure
/// array by the classifier, so round 1 admits the fitting five whole rather
/// than spilling the fifth past K=4 — a K=4 spill is unrepresentable for a
/// scan-only module this size, and spill-history retention stays covered by
/// the growth-omission (G-03) tests. What remains here is the live half: a
/// later live publication settles through the same stable-ID extension path
/// with no spill at any point, and upgrades the table's linkage.
/// PA-9/C1: whole needs a provider beside the closure in the first plan;
/// the pair holds a sidecar provider, so six slots admit, none spill.
#[test]
fn whole_closure_module_settles_live_publication_without_spill() {
    let (mut engine, raw) = spill_history_engine();
    assert_eq!(engine.publish.plan.uncorroborated_candidates, 0);
    assert_eq!(engine.publish.discovery.uncorroborated_candidates, 0);
    assert_eq!(engine.publish.plan.slots.len(), 6);
    let offset = raw.tables[4].file_offset;
    publish_fifth_table_live(&mut engine, raw);
    assert_eq!(engine.publish.plan.slots.len(), 6);
    assert_eq!(
        engine.publish.plan.uncorroborated_candidates, 0,
        "the live merge settles with no spill"
    );
    assert_eq!(
        engine.publish.discovery.uncorroborated_candidates, 0,
        "lifetime evidence carries no spill that never happened"
    );
    let current = engine
        .publish.plan
        .modules
        .iter()
        .flat_map(|module| &module.tables)
        .find(|table| table.file_offset == offset)
        .unwrap();
    assert_eq!(current.linkage, "live_return");
}

/// Audit F7: public table provenance follows a later live publication. The
/// fifth table is first seen heuristic, then corroborated by a live return:
/// the published history must upgrade to `live_return`, not keep whichever
/// linkage was inserted first.
#[test]
fn public_linkage_reflects_later_live_publication() {
    let (mut engine, raw) = spill_history_engine();
    let offset = raw.tables[4].file_offset;
    publish_fifth_table_live(&mut engine, raw);
    let current = engine
        .publish.plan
        .modules
        .iter()
        .flat_map(|module| &module.tables)
        .find(|table| table.file_offset == offset)
        .unwrap();
    let public = engine
        .publish.discovery
        .modules
        .iter()
        .flat_map(|module| &module.tables)
        .find(|table| table.file_offset == offset)
        .unwrap();
    assert_eq!(current.linkage, "live_return");
    assert_eq!(
        public.linkage, "live_return",
        "current publication proof is hidden by initial heuristic history"
    );
}

/// Audit F7 converse: provenance never downgrades. A third publication that
/// no longer carries the live proof (a view retired with it) leaves the
/// corroborated public linkage in place.
#[test]
fn public_linkage_never_downgrades_after_proof_retires() {
    let (mut engine, raw) = spill_history_engine();
    let offset = raw.tables[4].file_offset;
    publish_fifth_table_live(&mut engine, raw.clone());
    let public = engine
        .publish.discovery
        .modules
        .iter()
        .flat_map(|module| &module.tables)
        .find(|table| table.file_offset == offset)
        .unwrap();
    assert_eq!(public.linkage, "live_return");
    republish_all_heuristic(&mut engine, raw);
    let public = engine
        .publish.discovery
        .modules
        .iter()
        .flat_map(|module| &module.tables)
        .find(|table| table.file_offset == offset)
        .unwrap();
    assert_eq!(
        public.linkage, "live_return",
        "a less-informed later reading revoked observed publication proof"
    );
}

fn republish_all_heuristic(engine: &mut Engine, raw: ScannedModule) {
    let sidecar = overlay_module(overlay_key(58));
    let (modules, skipped) = bind_scanned_modules(&[raw, sidecar], &mut engine.publish.pinned);
    assert!(skipped.is_empty());
    let mut rebuilt = plan::build_from_reconciled_modules(&modules);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut rebuilt, &modules, &[], &engine.publish.pinned)
        .unwrap();
    engine
        .publish.plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap();
    engine.publish.modules = modules;
    engine.publish_current_capture_facts().unwrap();
}

// SYSPLAN Package B (E07/E09): preserve coverage through incomplete scans.
//
// The fixture below is a gcc-built provider look-alike with one planted
// function table and NO hook exports: hint-scoped scans of this process see
// it, while hintless full scans skip it for lack of exports — so it is
// invisible to every other test scanning this process.
const E07_TABLE_WORDS: usize = 105;

extern "C" fn e07_anchor() {}

struct E07Provider {
    _dir: tempfile::TempDir,
    path: PathBuf,
    handle: *mut std::ffi::c_void,
    interposer_handle: *mut std::ffi::c_void,
    table: *mut u64,
    second_bootstrap: u64,
}

impl E07Provider {
    fn dlopen() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let c = dir.path().join("provider.c");
        let path = dir.path().join("provider.so");
        std::fs::write(
            &c,
            "unsigned long p11scope_e07_table[105] = { 1 };\n\
             unsigned long p11scope_e07_iface[3] = { 4, 5, 6 };\n\
             char p11scope_e07_name[8] = \"PKCS 11\";\n",
        )
        .unwrap();
        let status = std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&path)
            .arg(&c)
            .status()
            .unwrap();
        assert!(status.success(), "the fixture provider must compile");
        // A second fixture holding the bootstrap definition: every planted
        // slot collapses onto genuine interposition there, so the
        // cross-object C_GetFunctionList verifies against the target's own
        // exports (F2 fail-closed contract) while the scanned module itself
        // stays free of seeds and anchors.
        let interposer_c = dir.path().join("interposer.c");
        let interposer = dir.path().join("interposer.so");
        std::fs::write(
            &interposer_c,
            "void *C_GetFunctionList(void) { return 0; }\n\
             void *C_GetSlotList(void) { return 0; }\n",
        )
        .unwrap();
        let status = std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&interposer)
            .arg(&interposer_c)
            .status()
            .unwrap();
        assert!(status.success(), "the fixture interposer must compile");
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: an owned file just written by this test; RTLD_LOCAL keeps
        // its symbols out of every other test in this process.
        let handle = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        assert!(!handle.is_null(), "the fixture provider must load");
        let ipath = std::ffi::CString::new(interposer.as_os_str().as_bytes()).unwrap();
        // SAFETY: as above; a second owned file in the same directory.
        let interposer_handle =
            unsafe { libc::dlopen(ipath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        assert!(
            !interposer_handle.is_null(),
            "the fixture interposer must load"
        );
        let symbol = |name: &str| {
            let name = std::ffi::CString::new(name).unwrap();
            // SAFETY: the symbols are the arrays above; the handle stays
            // open until Drop, and only this thread writes through them.
            (unsafe { libc::dlsym(handle, name.as_ptr()) }) as *mut u64
        };
        let table = symbol("p11scope_e07_table");
        let iface = symbol("p11scope_e07_iface");
        let name = symbol("p11scope_e07_name");
        assert!(
            !table.is_null() && !iface.is_null() && !name.is_null(),
            "the planted records must resolve"
        );
        let bootstrap_name = std::ffi::CString::new("C_GetFunctionList").unwrap();
        // SAFETY: the interposer defines exactly this symbol; its handle
        // stays open until Drop.
        let bootstrap = unsafe { libc::dlsym(interposer_handle, bootstrap_name.as_ptr()) } as u64;
        assert_ne!(bootstrap, 0, "the interposed bootstrap must resolve");
        let second_name = std::ffi::CString::new("C_GetSlotList").unwrap();
        // SAFETY: as above; the second planted address for retarget twins.
        let second_bootstrap =
            unsafe { libc::dlsym(interposer_handle, second_name.as_ptr()) } as u64;
        assert_ne!(
            second_bootstrap, 0,
            "the second interposed address must resolve"
        );
        assert_ne!(
            second_bootstrap, bootstrap,
            "the two planted addresses must differ"
        );
        let words = unsafe { std::slice::from_raw_parts_mut(table, E07_TABLE_WORDS) };
        words[0] = 0x2802; // CK_VERSION { major 2, minor 40 }.
        // One collapsed address keeps the single covered target the
        // retirement pins require; it verifies because the interposer
        // genuinely defines the bootstrap there.
        for word in &mut words[1..] {
            *word = bootstrap;
        }
        // The interface triple linking the table: publication evidence, so
        // the plan authorizes the table's endpoints.
        let triple = unsafe { std::slice::from_raw_parts_mut(iface, 3) };
        triple[0] = name as u64;
        triple[1] = table as u64;
        triple[2] = 0;
        Self {
            _dir: dir,
            path,
            handle,
            interposer_handle,
            table,
            second_bootstrap,
        }
    }

    /// Zero the version word: the next scan finds the module with no table.
    fn zero_version(&self) {
        unsafe { self.table.write(0) };
    }

    /// Rewrite every function word to `target`: the next scan decodes a
    /// different nonempty table at the same address.
    fn retarget_table(&self, target: u64) {
        let words = unsafe { std::slice::from_raw_parts_mut(self.table, E07_TABLE_WORDS) };
        for word in &mut words[1..] {
            *word = target;
        }
    }

    /// A second load of the same file in a fresh linker namespace (the
    /// `dlmopen` double-load shape): the scanner must see one module with
    /// two same-file loads, not two modules. The caller `dlclose`s it.
    /// glibc-only: musl has no `dlmopen`.
    #[cfg(target_env = "gnu")]
    fn open_second_load(&self) -> *mut std::ffi::c_void {
        let cpath = std::ffi::CString::new(self.path.as_os_str().as_bytes()).unwrap();
        // SAFETY: an owned file still on disk; RTLD_LOCAL keeps its
        // symbols out of every other test in this process.
        let handle = unsafe {
            libc::dlmopen(
                libc::LM_ID_NEWLM,
                cpath.as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            )
        };
        assert!(!handle.is_null(), "the second load must map");
        handle
    }
}

impl Drop for E07Provider {
    fn drop(&mut self) {
        unsafe { libc::dlclose(self.handle) };
        unsafe { libc::dlclose(self.interposer_handle) };
    }
}

fn e07_engine() -> Engine {
    let pid = std::process::id();
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    engine.view_table.views.push(view);
    engine.view_table.ids.set_next(1);
    engine.budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    engine
}

/// A loader context over a stably pinned loader object (this test
/// binary): the loader id must resolve in every candidate's pins, so it is
/// pinned once here and never rescanned.
fn e07_loader_context(engine: &mut Engine, view: ProcessViewId) -> LoaderContextId {
    use scopekit_elf::SymbolFact;

    let view_ref = engine
        .view_table.views
        .iter()
        .find(|retained| retained.id() == view)
        .expect("the engine retains the view");
    // The loader object is the small owned fixture, not this test binary:
    // instrumented builds exceed the object limit and refuse every pin.
    // Preflight only needs the loader id to resolve in the engine's pins.
    let loader_module = crate::discovery::identity::test_fixture::small_owned_module(view_ref);
    let loader_pins = pin_test_module(view_ref, &loader_module);
    let absorb_skips = engine.publish.pinned.absorb(loader_pins);
    assert!(absorb_skips.is_empty(), "{absorb_skips:?}");
    let loader = engine
        .publish.pinned
        .id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        .expect("the loader pin resolves");
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view,
            loader,
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .expect("a preflighted loader context");
    let context = engine
        .loader_registry
        .prepare(prepared)
        .expect("a prepared loader context");
    engine
        .loader_registry
        .mark_attached(context)
        .expect("an attached loader context");
    context
}

fn e07_rescan(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    context: LoaderContextId,
    additions: &mut bool,
    pending: &mut PendingViewRetirements,
) -> DiscoveryRecordOutcome {
    e07_rescan_with_mode(
        engine,
        session,
        context,
        additions,
        pending,
        LoaderScanMode::Memory,
    )
}

/// The loader-rescan seam with an explicit scan mode: announcement-path
/// twins drive `MetadataOnly` through the same production method.
fn e07_rescan_with_mode(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    context: LoaderContextId,
    additions: &mut bool,
    pending: &mut PendingViewRetirements,
    mode: LoaderScanMode,
) -> DiscoveryRecordOutcome {
    engine
        .process_validated_loader_scan(
            0,
            context,
            Some(1_000_000),
            None,
            None,
            &[],
            mode,
            session,
            additions,
            pending,
            None,
        )
        .expect("a live loader rescan applies")
}

/// Active (object, file offset) targets: the covered-endpoint set.
/// The file offset of a live in-process address, from this process's own
/// maps: the target an attach request must name for that function.
fn e07_self_file_offset(addr: u64) -> u64 {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (Some(range), Some(_), Some(offset)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let start = u64::from_str_radix(start, 16).unwrap();
        let end = u64::from_str_radix(end, 16).unwrap();
        if (start..end).contains(&addr) {
            return addr - start + u64::from_str_radix(offset, 16).unwrap();
        }
    }
    panic!("address {addr:#x} is not mapped in this process");
}

/// The exact `(object, file offset)` targets of one recorded attach request.
fn e07_request_targets(request: &[(u32, PinnedObjectId, u64)]) -> BTreeSet<(PinnedObjectId, u64)> {
    request
        .iter()
        .map(|(_, object, offset)| (*object, *offset))
        .collect()
}

/// The exact `(slot, object, file offset)` tuples of one recorded
/// attach request, sorted: the multiset a correct submission must
/// equal, slot identity included.
fn e07_request_slots(request: &[(u32, PinnedObjectId, u64)]) -> Vec<(u32, PinnedObjectId, u64)> {
    let mut slots = request.to_vec();
    slots.sort_unstable();
    slots
}

fn e07_active_targets(engine: &Engine) -> BTreeSet<(PinnedObjectId, u64)> {
    engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| engine.publish.plan.is_active(slot.index))
        .map(|slot| (slot.object, slot.file_offset))
        .collect()
}

/// Active `(slot, object, file offset)` tuples, sorted: the planned
/// set an attach request must submit verbatim.
fn e07_active_slots(engine: &Engine) -> Vec<(u32, PinnedObjectId, u64)> {
    let mut slots: Vec<_> = engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| engine.publish.plan.is_active(slot.index))
        .map(|slot| (slot.index, slot.object, slot.file_offset))
        .collect();
    slots.sort_unstable();
    slots
}

/// Feed `n` CALL events for `slot` through the real drain/reducer.
fn feed_slot_calls(state: &mut semantics::State, pid: u32, slot: u32, n: usize) {
    let process = semantics::ProcessKey::from_pid(pid);
    for _ in 0..n {
        let call = || p11scope_ebpf_common::Event {
            event_type: p11scope_ebpf_common::event_type::CALL,
            pid_tgid: u64::from(pid) << 32,
            session: 7,
            slot_id: 0,
            slot,
            capture: p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ..p11scope_ebpf_common::Event::default()
        };
        let mut drain = crate::events::EventDrain::over_test_domain(
            crate::events::ScriptedRecords::events([call()], usize::MAX),
            1,
        );
        let may_remain = drain.poll(None, |ev| {
            state.observe_process(process, &ev);
            std::ops::ControlFlow::Continue(())
        });
        assert!(!may_remain, "the scripted drain consumes its whole script");
        assert_eq!(drain.malformed(), 0, "the script decodes cleanly");
    }
}

/// The reducer's conserved call total across every aggregate cell.
fn counted_calls(state: &semantics::State) -> u64 {
    state.cgroups().values().map(|cgroup| cgroup.calls).sum()
}

/// E07: an unchanged complete loader rescan retires nothing. The direct scan
/// reports complete, and the rescan is a no-op: same tables, same slots,
/// no detaches.
#[test]
fn e07_unchanged_complete_loader_rescan_retires_nothing() {
    const TEST: &str =
        "discovery::engine::tests::e07_unchanged_complete_loader_rescan_retires_nothing";
    if !crate::test_support::isolation::enter(TEST, "e07-unchanged-complete") {
        return;
    }
    let provider = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![provider.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(outcome.changed(), "the first scan attaches its tables");
    let attached = e07_active_targets(&engine);
    assert!(!attached.is_empty(), "the planted table is covered");
    assert_eq!(session.attached_slots.len(), 1);

    // A direct scan of the unchanged view is complete: verified absence.
    let (scan_result, _) = Engine::scan_retained_view(
        &engine.view_table.views[0],
        &engine.inputs.module_hints,
        &engine.inputs.hooks,
        &mut engine.budget,
        false,
        &mut engine.stage_timings,
        &mut TeardownDeferralBudget::new(),
        None,
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    let (found, _, complete) = scan_result.expect("the view still scans");
    assert!(complete, "an unchanged full scan is complete");
    assert_eq!(found.len(), 1);
    assert!(!found[0].tables.is_empty());

    // And the loader rescan through the engine is a no-op.
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(!outcome.changed(), "an unchanged rescan changes nothing");
    assert_eq!(e07_active_targets(&engine), attached);
    assert_eq!(
        session.detached_slots.iter().sum::<usize>(),
        0,
        "an unchanged rescan detaches nothing"
    );
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        1,
        "nothing re-attaches"
    );
}

/// E07: a saturated table cap still recognizes the unchanged rescan, so no
/// spurious retirement follows. 511 further distinct tables fill the 512
/// budget on top of the planted one; the rescan decodes its repeat free.
#[test]
fn e07_saturated_table_cap_unchanged_rescan_retires_nothing() {
    const TEST: &str =
        "discovery::engine::tests::e07_saturated_table_cap_unchanged_rescan_retires_nothing";
    if !crate::test_support::isolation::enter(TEST, "e07-saturated-table-cap") {
        return;
    }
    let provider = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![provider.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let attached = e07_active_targets(&engine);
    assert!(!attached.is_empty(), "the planted table is covered");

    // Saturate the candidate ceiling with distinct tables decoded from
    // crafted snapshots inside this binary's own data mapping.
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    let map_index = MapIndex::new(&maps).expect("the self maps snapshot is valid");
    let data = maps
        .iter()
        .find(|mapping| {
            mapping.permissions.starts_with(b"rw-") && mapping.end - mapping.start >= 4096
        })
        .expect("the test process has a writable data mapping");
    let mut snapshot = vec![0u8; 2048];
    snapshot[..8].copy_from_slice(&0x2802u64.to_le_bytes());
    for slot in 0..255 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8]
            .copy_from_slice(&(e07_anchor as *const () as usize as u64).to_le_bytes());
    }
    for table in 0..511 {
        let address = data.start + table as u64 * 8;
        let decoded = decode_exact_table(
            &snapshot,
            address,
            LinuxLayout::Lp64,
            &map_index,
            &mut engine.budget,
            None,
        )
        .expect("a valid table decodes")
        .expect("all slots walkable");
        assert!(!decoded.entries.is_empty());
    }
    assert_eq!(
        engine.budget.table_candidates_count(),
        512,
        "the ceiling is saturated"
    );

    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(
        !outcome.changed(),
        "an unchanged rescan under a saturated cap changes nothing"
    );
    assert_eq!(e07_active_targets(&engine), attached);
    assert_eq!(
        session.detached_slots.iter().sum::<usize>(),
        0,
        "no spurious retirement under a saturated cap"
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("table decode ceiling")),
        "repeats are recognized, never refused: {:?}",
        engine.publish.counters.object_skips
    );
}

/// E07: an incomplete loader rescan (here: a stopped capture budget) must
/// not retire still-validated endpoints. The old tables are retained after
/// their pins revalidate; the stop stays explicit evidence.
#[test]
fn e07_incomplete_loader_rescan_retains_validated_endpoints() {
    const TEST: &str =
        "discovery::engine::tests::e07_incomplete_loader_rescan_retains_validated_endpoints";
    if !crate::test_support::isolation::enter(TEST, "e07-incomplete-retains") {
        return;
    }
    let provider = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![provider.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    let attached = e07_active_targets(&engine);
    assert!(!attached.is_empty(), "the planted table is covered");

    assert!(!engine.budget.charge(u64::MAX), "the budget stops");
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(
        outcome.changed(),
        "the stop is published as new plan evidence"
    );
    assert_eq!(
        e07_active_targets(&engine),
        attached,
        "budget-limited absence must not retire validated endpoints"
    );
    assert_eq!(
        session.detached_slots.iter().sum::<usize>(),
        0,
        "retention detaches nothing"
    );
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        1,
        "retention attaches nothing new"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| skip
            .reason
            .contains("capture discovery work ceiling reached")),
        "the stop stays explicit evidence: {:?}",
        engine.publish.counters.object_skips
    );
}

/// E07 negative control: a genuine unmap still retires on a complete
/// rescan. After dlclose the loader scan verifies absence and detaches.
#[test]
fn e07_genuine_unmap_retires_on_a_complete_rescan() {
    const TEST: &str = "discovery::engine::tests::e07_genuine_unmap_retires_on_a_complete_rescan";
    if !crate::test_support::isolation::enter(TEST, "e07-genuine-unmap") {
        return;
    }
    let provider = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![provider.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(!e07_active_targets(&engine).is_empty());

    drop(provider);
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(outcome.changed(), "the unmap detaches its targets");
    assert!(
        e07_active_targets(&engine).is_empty(),
        "a genuine unmap retires"
    );
    assert_eq!(
        session.detached_slots.iter().sum::<usize>(),
        1,
        "the unmap detaches exactly its slot: {:?}",
        session.detached_slots
    );
}

/// E07 negative control: changed table bytes still retire stale targets.
/// Zeroing the version word makes the next complete scan verify absence.
#[test]
fn e07_changed_table_bytes_retire_stale_targets() {
    const TEST: &str = "discovery::engine::tests::e07_changed_table_bytes_retire_stale_targets";
    if !crate::test_support::isolation::enter(TEST, "e07-changed-table-bytes") {
        return;
    }
    let provider = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![provider.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(!e07_active_targets(&engine).is_empty());

    provider.zero_version();
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(outcome.changed(), "changed bytes detach stale targets");
    assert!(
        e07_active_targets(&engine).is_empty(),
        "changed bytes retire stale targets"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("no function table was found")),
        "verified absence stays explicit: {:?}",
        engine.publish.counters.object_skips
    );
}
