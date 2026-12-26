
// A redelivered exit drops like its first delivery: after a novel
// kind-7 exit, a re-seeding EXEC and a redelivery of the first exit,
// a reused-PID kind-7 exit reads unknown, never the re-seeded image
// or timing. The redelivery itself counts no gap and no verdict.
#[test]
fn redelivered_exit_drops_reseeded_stash_and_exec_timing() {
    let pid = 7452;
    let mut engine = armed_cgroup_engine();
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, 5, dev, ino, 7),
        &mut pending,
    );
    let mut first = exit_mappings_record(pid, 11);
    first.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &first, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    // The PID is reused and the new generation execs, re-seeding
    // both tables; then a duplicate delivery of the first exit
    // arrives and drops the re-seeded entries.
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, 15, dev, ino, 7),
        &mut pending,
    );
    let mut redelivery = exit_mappings_record(pid, 11);
    redelivery.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &redelivery, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::Mapped]
    );
    let mut reused = exit_mappings_record(pid, 21);
    reused.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &reused, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 2);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.links_provider, 1);
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 2);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((1, 1))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[
            ExitMappingReason::Mapped,
            ExitMappingReason::UnknownLateWatch
        ]
    );
}

// The overflow sentinel drops its PID's entries too: with a full
// ledger the exit counts only the lower-bound gap plus PARTIAL, and
// the PID's stash entry and exec timing die at the sentinel rather
// than lingering for a reused generation. Post-overflow every later
// unmatched exit overflows as well (the ledger never shrinks), so no
// later gap exit can observe the drop behaviorally; this pins the
// table hygiene directly.
#[test]
fn overflow_sentinel_drops_stash_and_exec_timing() {
    let mut engine = armed_cgroup_engine();
    engine.leader_exit.unmatched_leader_exit_events = (0..MAX_SCAN_PIDS)
        .map(|index| (index as u32 + 1, index as u64 + 1))
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(7201, 5, dev, ino, 7),
        &mut pending,
    );
    assert_eq!(engine.extensive.stash_len_for_test(), 1);
    assert!(engine.leader_exit.exit_map.execs.contains_key(&7201));
    let mut exit = exit_mappings_record(7201, MAX_SCAN_PIDS as u64 + 100);
    exit.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.leader_exit.cgroup_ingress_overflow);
    assert_eq!(engine.extensive.stash_len_for_test(), 0);
    assert!(!engine.leader_exit.exit_map.execs.contains_key(&7201));
    assert!(engine.exit_mapping_reasons_for_test().is_empty());
}

// Admitted-member migration: removing an admitted view drops its
// PID's exe-identity stash entry and exec timing, exactly like a
// matched exit. Under --cgroup a member that migrates out produces
// no exit record at all (the BPF exit hook only emits for tasks in
// the scope cgroup at exit), so without this drop a fork-only reused
// PID would consume the dead image with no loss and no PARTIAL.
#[test]
fn admitted_member_removal_drops_stash_and_exec_timing_for_reused_pid() {
    let first = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let pid = first.pid();
    let admitted = first.admitted_ns();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.view_table.views.push(first);
    engine.seed_initial_cgroup_views();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, admitted + 10, dev, ino, 7),
        &mut pending,
    );
    assert_eq!(engine.extensive.stash_len_for_test(), 1);
    // The member migrates out: a scan/apply removes its view, which
    // closes its admission. Its later exit outside the scope cgroup
    // produces no ring record at all, so nothing else drops this PID.
    engine.close_cgroup_admission_at_removal(ProcessViewId::for_test(0));
    engine.view_table.views.retain(|view| view.id() != ProcessViewId::for_test(0));
    assert_eq!(engine.extensive.stash_len_for_test(), 0);
    let closed = engine.cgroup.admitted_cgroup_views[&ProcessViewId::for_test(0)]
        .closed_ns
        .expect("removal closes the admission");
    // A fork-only reused PID (no EXEC of its own): the gap exit reads
    // unknown, never the migrated member's image or timing. Kind 7
    // pins both drops at once — the hint pins the stash drop and the
    // reason pins the exec-timing drop — before any novel-path drop
    // could mask a missing removal drop.
    let reused = exit_mappings_record(pid, closed + 100);
    engine.dispatch_lifecycle_record(&mut session, &reused, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.links_provider, 0);
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 1);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 1))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::UnknownLateWatch]
    );
}

// The clock-unavailable removal path purges the open admission; the
// generation is gone from the ledger all the same, so its pending
// exe identity and exec timing die with it too.
#[test]
fn missing_removal_clock_also_drops_short_lived_state() {
    let first = ProcessView::open(ProcessViewId::for_test(36), std::process::id()).unwrap();
    let pid = first.pid();
    let admitted = first.admitted_ns();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.view_table.views.push(first);
    engine.seed_initial_cgroup_views();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, admitted + 10, dev, ino, 7),
        &mut pending,
    );
    assert_eq!(engine.extensive.stash_len_for_test(), 1);
    let removed = [ProcessViewId::for_test(36)].into_iter().collect();
    engine.update_cgroup_admissions_at_removal(&removed, None);
    engine.view_table.views.retain(|view| view.id() != ProcessViewId::for_test(36));
    assert_eq!(engine.extensive.stash_len_for_test(), 0);
    let reused = exit_mappings_record(pid, admitted + 30);
    engine.dispatch_lifecycle_record(&mut session, &reused, &mut pending);
    // One gap for the removal loss plus one for the reused-PID exit.
    assert_eq!(engine.pid_descendant_gaps(), 2);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.links_provider, 0);
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 1);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((0, 1))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::UnknownLateWatch]
    );
}

// A matched exit closes its admission and drops its PID's entries;
// an EXEC from a reused PID before retirement re-seeds both tables
// with the new generation's valid entries, and the retirement-time
// removal must keep them: the admission is already closed, so the
// entries cannot be the dead generation's. Without the closed-gate
// the removal deletes the new entries and the reused generation's
// gap exit reads unknown instead of its valid hint.
#[test]
fn removal_after_matched_exit_keeps_reseeded_short_lived_state() {
    let first = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let pid = first.pid();
    let admitted = first.admitted_ns();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.view_table.views.push(first);
    engine.seed_initial_cgroup_views();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    session.instance_hooks_live.set(true);
    // The old generation execs and exits; the matched exit closes
    // its admission and drops its PID's entries.
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, admitted + 10, dev, ino, 7),
        &mut pending,
    );
    assert_eq!(engine.extensive.stash_len_for_test(), 1);
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exit_record(pid, admitted + 20),
        &mut pending,
    );
    assert_eq!(engine.pid_descendant_gaps(), 0);
    assert_eq!(engine.extensive.stash_len_for_test(), 0);
    assert!(
        engine.cgroup.admitted_cgroup_views[&ProcessViewId::for_test(0)]
            .closed_ns
            .is_some(),
        "matched exit closes the admission"
    );
    // The old generation is dead, so its view no longer matches
    // lifecycle records (in production the still_the_same gate
    // excludes it; the test view pins the live test process, so it
    // leaves the ledger directly). The PID is reused and the new
    // generation execs, re-seeding both tables.
    engine.view_table.views.retain(|view| view.id() != ProcessViewId::for_test(0));
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, admitted + 30, dev, ino, 7),
        &mut pending,
    );
    assert_eq!(engine.extensive.stash_len_for_test(), 1);
    // Retirement removes the old admitted view after the re-seed;
    // the admission is already closed, so the new entries survive.
    engine.close_cgroup_admission_at_removal(ProcessViewId::for_test(0));
    assert_eq!(engine.extensive.stash_len_for_test(), 1);
    // The reused generation's gap exit reads the kept entries: the
    // hint names the new image and the mapping reads timely.
    let mut reused = exit_mappings_record(pid, admitted + 40);
    reused.pointers[0] = 3;
    engine.dispatch_lifecycle_record(&mut session, &reused, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.links_provider, 1);
    assert_eq!(hints.unknown, 0);
    assert_eq!(hints.total(), 1);
    assert_eq!(
        engine
            .gap_exit_mappings()
            .map(|split| (split.mapped, split.unknown)),
        Some((1, 0))
    );
    assert_eq!(
        engine.exit_mapping_reasons_for_test(),
        &[ExitMappingReason::Mapped]
    );
}

// M-A: the PID consumer learns the target exe at validation time, so a
// validated exec classifies without any pre-learned scan path. Deleting
// the exec-time learn strands the analysis with no path (`unknown`).
#[test]
fn pid_target_exec_learns_exe_at_validation_without_prelearn() {
    use crate::discovery::elf_needed::WatchedProvider;
    use crate::discovery::elf_needed::fixture as exf;
    let pid = std::process::id();
    let mut engine = Engine::empty();
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), pid).unwrap());
    // The test process itself: its image links libc, and no scan ever
    // learned it here — only the validation-time learn may resolve it.
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    let (dev, ino) = exf::record_identity_of(&exe).words();
    engine.extensive.set_watched_for_test(vec![WatchedProvider {
        path: PathBuf::from("/nonexistent/libc.so.6"),
        soname: b"libc.so.6".to_vec(),
        id: None,
    }]);
    assert_eq!(engine.extensive.path_cache_len_for_test(), 0);
    let ts = u64::MAX;
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, ts, dev, ino, 0),
        &mut pending,
    );
    let hints = engine.target_exec_hints().expect("armed target split");
    assert_eq!(hints.links_provider, 1);
    assert_eq!(hints.total(), 1);
}

// M-C: target-exec classification runs before the owned-initial-exec
// acknowledgment returns early, so the owned child's first EXEC still
// counts its hint. Classifying below the early return strands it at
// zero.
#[test]
fn owned_initial_exec_still_classifies_target_hint_before_ack() {
    let (_fixture, child, mut engine, _context, exec, mut session) =
        owned_prearmed_seed_route(true);
    engine.arm_extensive(true, CapturePolicy::Allowlisted, Some(child.pid()));
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut session, &exec, &mut pending);
    let hints = engine.target_exec_hints().expect("armed target split");
    assert_eq!(hints.total(), 1);
}

// M-4: under Detailed policy a ticketless EXEC seeds no stash entry,
// so the gap exit counts `unknown` without analysis. Seeding without
// the ticket would bind the gap to the recorded image instead.
#[test]
fn detailed_arm_refuses_ticketless_stash_seed_end_to_end() {
    let pid = std::process::id();
    let (mut engine, _scope) = engine_over_cgroup_naming(&[pid]);
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    let dir = tempfile::tempdir().unwrap();
    let (dev, ino) = gap_exe_hint_fixture(&mut engine, &dir, b"libgap.so.1", &[b"libgap.so.1"]);
    let mut pending = PendingViewRetirements::new();
    let mut session = ScriptedSession::default();
    engine.dispatch_lifecycle_record(
        &mut session,
        &gap_exe_exec_record(pid, 100, dev, ino, 0),
        &mut pending,
    );
    assert_eq!(
        engine.extensive.stash_len_for_test(),
        0,
        "Detailed ticketless EXEC must not seed"
    );
    engine.dispatch_lifecycle_record(&mut session, &gap_exe_exit_record(pid, 200), &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let hints = engine.gap_exe_hints().expect("armed split");
    assert_eq!(hints.unknown, 1);
    assert_eq!(hints.total(), 1);
    assert_eq!(engine.extensive.analyses_run_for_test(), 0);
}

/// Build knobs of the stamped legacy-only fixture
/// (`crates/discover/tests/fixture/legacy3x_provider.c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StampedLegacyKnob {
    /// The Fedora SoftHSM 2.7 shape: no getter, first tail failure at 70.
    Plain,
    /// `-DWITH_GETTER`: also exports a `C_GetInterface` stub.
    WithGetter,
    /// `-DEXEC_TAIL24`: 24 executable tail words, data at ordinal 92.
    ExecTail24,
}

/// Build, load and self-scan the stamped legacy-only fixture: the temp dir
/// (keeps the .so alive for pinning), the scanned fixture module and the
/// getter-returned table address.
fn scan_stamped_legacy_fixture(
    minor: u8,
) -> (
    tempfile::TempDir,
    crate::discovery::scan::ScannedModule,
    u64,
) {
    scan_stamped_legacy_fixture_with(minor, StampedLegacyKnob::Plain)
}

/// [`scan_stamped_legacy_fixture`] with a build knob. Every build gets a
/// process-unique file name, so a fixture another test left mapped in this
/// shared libtest process is never mistaken for this one.
fn scan_stamped_legacy_fixture_with(
    minor: u8,
    knob: StampedLegacyKnob,
) -> (
    tempfile::TempDir,
    crate::discovery::scan::ScannedModule,
    u64,
) {
    use crate::discovery::hooks::HookRegistry;
    use crate::discovery::scan::{CaptureWorkBudget, ScanOutcome, ScanRequest, scan_pid};
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static BUILDS: AtomicUsize = AtomicUsize::new(0);
    let (suffix, knob_define) = match knob {
        StampedLegacyKnob::Plain => ("", None),
        StampedLegacyKnob::WithGetter => ("-getter", Some("-DWITH_GETTER")),
        StampedLegacyKnob::ExecTail24 => ("-tail24", Some("-DEXEC_TAIL24")),
    };
    let build = BUILDS.fetch_add(1, Ordering::Relaxed);
    let tag = format!("stamped-legacy-3-{minor}{suffix}-{build}");
    let dir = tempfile::tempdir().unwrap();
    let so = dir.path().join(format!("{tag}.so"));
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/discover/tests/fixture/legacy3x_provider.c");
    let minor_define = format!("-DSTAMP_MINOR={minor}");
    let mut gcc = Command::new("gcc");
    gcc.args(["-shared", "-fPIC", "-O1", "-o"])
        .arg(&so)
        .arg(&source)
        .arg("-DSTAMP_MAJOR=3")
        .arg(&minor_define);
    if let Some(define) = knob_define {
        gcc.arg(define);
    }
    let status = gcc.status().unwrap();
    assert!(status.success(), "{tag}: gcc failed");
    // Populate like a real application: dlopen + C_GetFunctionList.
    let name = std::ffi::CString::new(so.to_str().unwrap()).unwrap();
    let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null(), "{tag}: dlopen {}", so.display());
    let symbol = std::ffi::CString::new("C_GetFunctionList").unwrap();
    let entry = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
    assert!(!entry.is_null(), "{tag}: C_GetFunctionList missing");
    let entry: extern "C" fn(*mut *mut std::ffi::c_void) -> u64 =
        unsafe { std::mem::transmute(entry) };
    let mut table: *mut std::ffi::c_void = std::ptr::null_mut();
    assert_eq!(entry(&mut table), 0, "{tag}: getter must succeed");
    let address = table as usize as u64;

    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    let outcome = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: std::slice::from_ref(&so),
            hooks: &hooks,
        },
        &mut budget,
    )
    .expect("{tag}: self scan must not fail");
    let ScanOutcome::Scanned { modules, .. } = outcome else {
        panic!("{tag}: scan must be available");
    };
    let module = modules
        .iter()
        .find(|module| module.path.ends_with(&format!("{tag}.so")))
        .unwrap_or_else(|| panic!("{tag}: fixture module not scanned"))
        .clone();
    (dir, module, address)
}

/// The scanned stamped table at the getter-returned address.
fn stamped_legacy_table<'a>(
    tag: &str,
    module: &'a crate::discovery::scan::ScannedModule,
    address: u64,
) -> &'a ScannedTable {
    module
        .tables
        .iter()
        .find(|table| table.address == address)
        .unwrap_or_else(|| panic!("{tag}: stamped table not decoded"))
}

/// Pin, reconcile, lower and merge one scanned stamped fixture: the
/// reconciled module, the plan surface walk of its 68-function table and
/// every engine history surface as `(is the stamped 68-function table,
/// walk, functions)`.
fn stamped_legacy_publishers(
    tag: &str,
    minor: u8,
    module: &crate::discovery::scan::ScannedModule,
) -> (ReconciledModule, String, Vec<(bool, String, usize)>) {
    let mut budget = CaptureWorkBudget::default();
    let (mut pinned, _) = pin_scanned_objects(
        std::process::id(),
        std::slice::from_ref(module),
        &mut budget,
    )
    .unwrap_or_else(|error| panic!("{tag}: pin failed: {error}"));
    let (reconciled, _, _) = reconcile_scanned_modules(std::slice::from_ref(module), &mut pinned);
    assert_eq!(reconciled.len(), 1, "{tag}: one reconciled module");

    let lowered = plan::build_from_reconciled_modules(&reconciled);
    let plan_walk = lowered
        .surfaces
        .iter()
        .find(|surface| {
            surface.functions == 68 && surface.source.ends_with(&format!("table 3.{minor}"))
        })
        .unwrap_or_else(|| {
            panic!(
                "{tag}: 68-function plan surface missing: {:?}",
                lowered.surfaces
            )
        })
        .walk
        .clone();

    let mut facts = CaptureFacts::default();
    let counters = DiscoveryCounters::default();
    let mut plan = plan::build_from_reconciled_modules(&[]);
    facts
        .bind_plan_module_ids(&mut plan, &reconciled, &[], &pinned)
        .unwrap_or_else(|error| panic!("{tag}: bind failed: {error}"));
    facts
        .merge_current(
            &plan,
            &pinned,
            &reconciled,
            &[],
            &[],
            &counters,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        )
        .unwrap_or_else(|error| panic!("{tag}: merge failed: {error}"));
    let engine = facts
        .history
        .surfaces
        .values()
        .map(|surface| {
            let stamped =
                surface.functions == 68 && surface.source.ends_with(&format!("table 3.{minor}"));
            (stamped, surface.walk.clone(), surface.functions)
        })
        .collect();
    (reconciled.into_iter().next().unwrap(), plan_walk, engine)
}

/// The live-engine half of the stamped-legacy surface: the same real scan
/// merges to a complete engine surface, not a surface gap. The proof is
/// structural, not a label rule: minors 3 and 255 prove the same way, the
/// decoder itself still reports the declared-layout prefix, and the table
/// is `full` only because the scan refuted the 92/104-wide layouts, no
/// getter is exported and all 68 entries agree with their exports.
#[test]
fn stamped_legacy_scan_merges_to_a_complete_engine_surface() {
    for minor in [0u8, 1, 2, 3, 255] {
        let tag = format!("stamped-legacy-3-{minor}");
        let (_dir, module, address) = scan_stamped_legacy_fixture(minor);
        assert_eq!(
            module.exports,
            ["C_GetFunctionList"],
            "{tag}: legacy-only exports"
        );
        assert!(module.interfaces.is_empty(), "{tag}: no interfaces");
        let table = stamped_legacy_table(&tag, &module, address);
        assert_eq!(table.version, (3, minor), "{tag}");
        assert_eq!(table.walk, "known_prefix", "{tag}: raw decoder walk");
        assert_eq!(table.decoded_slot_count(), 68, "{tag}: 68-slot prefix");
        assert!(
            table.extension_impossible,
            "{tag}: the unmapped tail word at ordinal 70 refutes 92/104"
        );

        let (reconciled, plan_walk, engine) = stamped_legacy_publishers(&tag, minor, &module);
        assert!(!reconciled.getter_present, "{tag}: no getter in any type");
        assert!(!reconciled.witness_fault, "{tag}: complete exports walk");
        let exports = ObjectExports {
            object: reconciled.scanned.key,
            symbols: &reconciled.exports,
            getter_present: reconciled.getter_present,
            witness_fault: reconciled.witness_fault,
        };
        let reconciled_table = stamped_legacy_table(&tag, &reconciled.scanned, address);
        assert_eq!(
            reconciled_table.entries.len(),
            68,
            "{tag}: all slots retained"
        );
        let agreement = crate::discovery::scan::export_agreement(reconciled_table, &exports);
        assert_eq!(
            (agreement.agreeing, agreement.disagreeing),
            (68, 0),
            "{tag}: export agreement 68/68"
        );
        assert_eq!(plan_walk, "full", "{tag}: plan surface");
        assert_eq!(
            engine,
            [(true, "full".to_string(), 68)],
            "{tag}: one engine surface"
        );
    }
}

/// Negative twins of the stamped-legacy proof: an exported 3.x getter (a
/// conforming route to a wider table) keeps the structural refutation but
/// refuses the proof; executable words through ordinal 91 leave the
/// 92-wide layout unrefuted. Both publish the raw `known_prefix` walk from
/// the plan and the engine alike. (The 24 executable tail words also decode
/// as a second, unrelated heuristic table; only the stamped one is judged.)
#[test]
fn stamped_legacy_twins_keep_the_raw_prefix_walk() {
    for (knob, refuted) in [
        (StampedLegacyKnob::WithGetter, true),
        (StampedLegacyKnob::ExecTail24, false),
    ] {
        let tag = format!("stamped-legacy-3-2 {knob:?}");
        let (_dir, module, address) = scan_stamped_legacy_fixture_with(2, knob);
        let table = stamped_legacy_table(&tag, &module, address);
        assert_eq!(table.version, (3, 2), "{tag}");
        assert_eq!(table.walk, "known_prefix", "{tag}: raw decoder walk");
        assert_eq!(table.decoded_slot_count(), 68, "{tag}: 68-slot prefix");
        assert_eq!(table.extension_impossible, refuted, "{tag}: refutation");
        let (_, plan_walk, engine) = stamped_legacy_publishers(&tag, 2, &module);
        assert_eq!(plan_walk, "known_prefix", "{tag}: plan surface");
        let stamped: Vec<_> = engine.iter().filter(|surface| surface.0).collect();
        assert_eq!(
            stamped,
            [&(true, "known_prefix".to_string(), 68)],
            "{tag}: engine surface"
        );
    }
}

/// Fedora SoftHSM 2.7 without Fedora: a legacy-only fixture whose frozen
/// 68-slot list is stamped 3.x is a complete surface, not a surface gap.
/// BPF-free (scan, pin, reconcile, plan and verdict only) so it runs
/// anywhere the privileged campaign runs. The getter and executable-tail
/// twins keep the surface gap.
#[test]
#[ignore = "privileged: stamped legacy 3.x verdict cell, BPF-free"]
fn stamped_legacy_fixture_reports_no_surface_gap() {
    let cells = [0u8, 1, 2, 3, 255]
        .map(|minor| (minor, StampedLegacyKnob::Plain, false))
        .into_iter()
        .chain([
            (2, StampedLegacyKnob::WithGetter, true),
            (2, StampedLegacyKnob::ExecTail24, true),
        ]);
    for (minor, knob, gap) in cells {
        let tag = format!("stamped-legacy-3-{minor} {knob:?}");
        let (_dir, module, address) = scan_stamped_legacy_fixture_with(minor, knob);
        assert!(module.interfaces.is_empty(), "{tag}: no interfaces");
        let table = stamped_legacy_table(&tag, &module, address);
        assert_eq!(table.version, (3, minor), "{tag}");
        assert_eq!(
            table.decoded_slot_count(),
            68,
            "{tag}: complete 68-slot prefix"
        );
        assert_eq!(
            table.walk, "known_prefix",
            "{tag}: the decoder still reports the declared-layout prefix"
        );

        let mut budget = CaptureWorkBudget::default();
        let (mut pinned, _) = pin_scanned_objects(
            std::process::id(),
            std::slice::from_ref(&module),
            &mut budget,
        )
        .unwrap_or_else(|error| panic!("{tag}: pin failed: {error}"));
        let (reconciled, _, _) =
            reconcile_scanned_modules(std::slice::from_ref(&module), &mut pinned);
        assert_eq!(reconciled.len(), 1, "{tag}: one reconciled module");
        let plan = crate::plan::build_from_reconciled_modules(&reconciled);
        let surface = plan
            .surfaces
            .iter()
            .find(|surface| {
                surface.functions == 68 && surface.source.ends_with(&format!("table 3.{minor}"))
            })
            .unwrap_or_else(|| panic!("{tag}: 68-function surface missing: {:?}", plan.surfaces));
        let expected_walk = if gap { "known_prefix" } else { "full" };
        assert_eq!(surface.walk, expected_walk, "{tag}");
        let mut evidence = evidence_verdict(&plan, &pinned, &DiscoveryCounters::default());
        evidence.facts.counts_only = true;
        evidence.verdict();
        assert_eq!(
            evidence
                .gap_classes()
                .observation
                .causes
                .contains(&"surfaces"),
            gap,
            "{tag}: surface gap (verdict {})",
            evidence.completeness
        );
    }
}

#[test]
fn named_pid_race_reports_partial_instead_of_aborting() {
    // Never-stop, view-open-gone subcase: a named --pid with no retained
    // view that is provably gone reports an empty PARTIAL plan like the
    // cgroup path, not an abort with no report. A provably gone pid is
    // the ordinary end of a process, so no member skip and no
    // `scan_unavailable` is recorded; PARTIAL comes from the
    // empty-discovery/slots causes at the evidence seam.
    // RED: currently Err, dropping the report.
    let pid = u32::MAX;
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Pid(pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = Scope::Pid(pid);
    let engine = Engine::discover(&args, &scope, None).expect("exited pid gaps, not aborts");
    assert!(engine.publish.plan.modules.is_empty());
    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "a provably gone pid is an ordinary end, not a recorded skip: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.counters.scan_unavailable.is_none(),
        "the view-open-gone subcase never scans: {:?}",
        engine.publish.counters.scan_unavailable
    );
    let mut evidence = evidence_verdict(&engine.publish.plan, &engine.publish.pinned, &engine.publish.counters);
    evidence.facts.counts_only = true;
    assert_eq!(evidence.completeness, "PARTIAL");
    let causes = evidence.gap_classes().observation.causes;
    assert!(
        causes.contains(&"discovery") && causes.contains(&"slots"),
        "PARTIAL comes from the empty-discovery/slots causes: {causes:?}"
    );
    assert!(
        !causes.contains(&"scan_unavailable") && !causes.contains(&"skipped"),
        "no scan or skip cause for a pid that was never scanned: {causes:?}"
    );
}

#[test]
fn named_pid_scan_failure_after_exit_gaps_instead_of_aborting() {
    // Never-stop, listing-to-scan race subcase: the named view was
    // retained while the process lived, but the process exits before the
    // scan reads it. The scan arm gaps like a cgroup member instead of
    // aborting; the provably exited generation records no member skip,
    // and the failed scan records no `scan_unavailable` (it never
    // produced an unavailable outcome), so PARTIAL again comes from the
    // empty-discovery/slots causes.
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(42), pid).unwrap();
    child.close();
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Pid(pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = Scope::Pid(pid);
    let engine =
        Engine::discover(&args, &scope, Some(view)).expect("exited pid gaps at scan, not aborts");
    assert!(engine.publish.plan.modules.is_empty());
    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "a provably exited generation is an ordinary end: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.counters.scan_unavailable.is_none(),
        "the failed scan produced no unavailable outcome: {:?}",
        engine.publish.counters.scan_unavailable
    );
    let mut evidence = evidence_verdict(&engine.publish.plan, &engine.publish.pinned, &engine.publish.counters);
    evidence.facts.counts_only = true;
    assert_eq!(evidence.completeness, "PARTIAL");
    let causes = evidence.gap_classes().observation.causes;
    assert!(
        causes.contains(&"discovery") && causes.contains(&"slots"),
        "PARTIAL comes from the empty-discovery/slots causes: {causes:?}"
    );
}

#[test]
fn named_pid_with_live_view_still_discovers() {
    // Healthy twin: a live named view still discovers (full coverage
    // unchanged when the process exists). The target is a small `sleep`
    // fixture, never the test binary itself: an instrumented coverage
    // build exceeds the per-object byte cap and gaps as designed.
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(41), pid).unwrap();
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Pid(pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = Scope::Pid(pid);
    let engine = Engine::discover(&args, &scope, Some(view)).expect("live pid discovers");
    assert!(engine.publish.counters.object_skips.is_empty());
    child.close();
}
