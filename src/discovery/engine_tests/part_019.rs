
impl Drop for StoppedShell {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Arms one stopped shell on `budget` (the capture's single budget, moved in
/// and handed back) and returns the bytes that arm attempted.
fn arm_shell_on_budget(shell: &StoppedShell, budget: &mut CaptureWorkBudget) -> u64 {
    let pid = shell.0.id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), pid).unwrap());
    engine.budget = std::mem::take(budget);
    let before = engine.budget.attempted_io_bytes();
    let mut session = ScriptedSession::default();
    let armed = engine.arm_loader_or_partial(
        0,
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    let skips = engine.publish.counters.object_skips.clone();
    armed.unwrap_or_else(|error| panic!("pid {pid} arm failed: {error:#} {skips:?}"));
    assert_eq!(
        session.dynamic_loader_attach_calls, 1,
        "pid {pid} attaches its loader hook: {skips:?}"
    );
    assert_eq!(
        engine.loader_discovery().strategies.debug_state_every_hit,
        1,
        "pid {pid} arms: {skips:?}"
    );
    let spent = engine.budget.attempted_io_bytes() - before;
    *budget = std::mem::take(&mut engine.budget);
    spent
}

/// Arming many processes that map one unchanged dynamic loader file must not
/// re-read that file's bytes for every arm and every revalidation: the
/// capture's attempted-I/O total is finite, and a large `ld.so` (about 1 MB
/// on Fedora) read four times per arm exhausted it at about 128 armed views,
/// stranding every later newcomer. The loader's ELF facts are file-derived,
/// so once one arm has read and revalidated them, a later arm of the same
/// unchanged pin reuses them exactly like the scan's export facts.
#[test]
fn arming_views_that_share_one_loader_reads_its_bytes_once() {
    let first = StoppedShell::spawn();
    let second = StoppedShell::spawn();
    let third = StoppedShell::spawn();
    let probe = ProcessView::open(ProcessViewId::for_test(0), first.0.id()).unwrap();
    let mut sizing = CaptureWorkBudget::default();
    let locator = Engine::loader_locator(&probe, &mut sizing)
        .unwrap()
        .expect("/bin/sh is a dynamic executable with a PT_INTERP loader");
    let loader_bytes = std::fs::metadata(format!(
        "/proc/{}/root{}",
        first.0.id(),
        locator.authority.loader_path.display()
    ))
    .unwrap()
    .len();
    drop(probe);

    let mut budget = CaptureWorkBudget::default();
    let first_arm = arm_shell_on_budget(&first, &mut budget);
    let second_arm = arm_shell_on_budget(&second, &mut budget);
    let third_arm = arm_shell_on_budget(&third, &mut budget);
    println!(
        "loader={loader_bytes} first_arm={first_arm} second_arm={second_arm} third_arm={third_arm}"
    );
    // The first arm of a loader file reads and revalidates it exactly as
    // before (the measurement sees real loader reads, so the bound below is
    // not vacuous).
    assert!(
        first_arm >= 2 * loader_bytes,
        "the first arm must read the loader itself: loader={loader_bytes} first_arm={first_arm}"
    );
    // Later arms of the same unchanged loader read only per-process state
    // (maps, executable headers): strictly less than one loader read.
    for (name, spent) in [("second", second_arm), ("third", third_arm)] {
        assert!(
            spent < loader_bytes,
            "{name} arm re-read the shared loader: loader={loader_bytes} spent={spent}"
        );
    }
}

/// The loader-facts reuse is exact-file only. A retained key serves the
/// unchanged file with zero reads; a byte-identical copy (another inode) and
/// the same file after any change (a new ctime) both miss and are read and
/// charged in full, so a flood of distinct or changing loader files still
/// meets the capture's attempted-I/O ceiling.
#[test]
fn loader_facts_reuse_only_the_unchanged_file() {
    use std::os::unix::fs::PermissionsExt as _;
    let shell = StoppedShell::spawn();
    let view = ProcessView::open(ProcessViewId::for_test(0), shell.0.id()).unwrap();
    let locator = Engine::loader_locator(&view, &mut CaptureWorkBudget::default())
        .unwrap()
        .expect("/bin/sh is a dynamic executable with a PT_INTERP loader");
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("loader-copy.so");
    std::fs::copy(
        format!(
            "/proc/{}/root{}",
            shell.0.id(),
            locator.authority.loader_path.display()
        ),
        &copy,
    )
    .unwrap();
    let size = std::fs::metadata(&copy).unwrap().len();
    let file = std::fs::File::open(&copy).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let charged = |budget: &mut CaptureWorkBudget, file: &std::fs::File| {
        let before = budget.attempted_io_bytes();
        let (facts, fresh) = loader_elf_facts(file, budget).unwrap();
        (facts, fresh, budget.attempted_io_bytes() - before)
    };

    // A fresh read is charged and offers its key; nothing is retained until
    // the caller's arm commits, so a second read is charged again.
    let (facts, fresh, spent) = charged(&mut budget, &file);
    assert_eq!(spent, size, "a fresh loader read charges the whole file");
    assert_eq!(facts, locator_facts(&file));
    let key = fresh.expect("a stable fresh read offers its key");
    let (_, again, spent) = charged(&mut budget, &file);
    assert_eq!(spent, size, "unretained facts are read again");
    assert_eq!(again, Some(key));

    // Retained: the unchanged file reuses the facts with zero reads.
    assert!(budget.note_loader_elf_facts(key, facts.clone()));
    let (reused, none, spent) = charged(&mut budget, &file);
    assert_eq!(spent, 0, "the unchanged file reuses its retained facts");
    assert_eq!(none, None, "a reuse offers no key to retain");
    assert_eq!(reused, facts);

    // A byte-identical copy is another file: read and charged in full.
    let other = dir.path().join("loader-other.so");
    std::fs::copy(&copy, &other).unwrap();
    let other_file = std::fs::File::open(&other).unwrap();
    let (other_facts, other_key, spent) = charged(&mut budget, &other_file);
    assert_eq!(
        spent, size,
        "a distinct loader file is never served the cache"
    );
    assert_eq!(other_facts, facts);
    assert_ne!(other_key, Some(key));

    // Any change to the retained file moves its ctime: a miss, charged again.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (_, changed_key, spent) = charged(&mut budget, &file);
    assert_eq!(spent, size, "a changed loader file is read again");
    assert_ne!(changed_key, Some(key));
}

/// The facts a direct snapshot read gives, for comparison with the cache.
fn locator_facts(file: &std::fs::File) -> LoaderElfFacts {
    let snapshot = read_elf_snapshot(file, &mut CaptureWorkBudget::default()).unwrap();
    LoaderElfFacts {
        abi: snapshot.abi(),
        hook: snapshot
            .defined_symbol("_dl_debug_state")
            .map(|hook| hook.filter(|hook| snapshot.is_executable_offset(hook.file_offset))),
        state_address: loader_state_address(&snapshot),
    }
}

#[test]
fn two_gib_dynamic_executable_arms_without_hashing_the_executable() {
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let source_path = std::path::Path::new("/bin/sh");
    let source_file = std::fs::File::open(source_path).unwrap();
    let source_size = source_file.metadata().unwrap().len();
    assert!(
        read_bounded_interpreter(&source_file, source_size)
            .unwrap()
            .0
            .is_some(),
        "the copied source must be a dynamic executable with one PT_INTERP"
    );

    let dir = tempfile::tempdir().unwrap();
    let executable = dir.path().join("large-sh");
    // Both the copy and the size extension run in waited children, never
    // in-process: this executable is spawned below, and an in-process write
    // fd would be inheritable by a concurrent fork from another test thread.
    copy_executable_via_waited_child(source_path, &executable);
    truncate_executable_via_waited_child(&executable, 2 * 1024 * 1024 * 1024 + 11 * 1024 * 1024);
    assert_eq!(
        std::fs::metadata(&executable).unwrap().len(),
        2 * 1024 * 1024 * 1024 + 11 * 1024 * 1024
    );
    let mut child = ChildGuard(
        std::process::Command::new(&executable)
            .args(["-c", "printf R; kill -STOP $$"])
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let mut ready = [0_u8; 1];
    std::io::Read::read_exact(child.0.stdout.as_mut().unwrap(), &mut ready).unwrap();
    assert_eq!(ready, *b"R");
    let pid = child.0.id() as libc::pid_t;
    let mut status = 0;
    // SAFETY: this process is the parent of the exact unreaped child.
    assert_eq!(
        unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED) },
        pid
    );
    assert!(libc::WIFSTOPPED(status));
    assert_eq!(libc::WSTOPSIG(status), libc::SIGSTOP);
    let process_executable = std::fs::metadata(format!("/proc/{}/exe", child.0.id())).unwrap();
    let fixture_executable = std::fs::metadata(&executable).unwrap();
    assert_eq!(
        (process_executable.dev(), process_executable.ino()),
        (fixture_executable.dev(), fixture_executable.ino()),
        "the stopped child must execute the enlarged fixture"
    );
    let view = ProcessView::open(ProcessViewId::for_test(0), child.0.id()).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(child.0.id());
    engine.view_table.views.push(view);

    let mut session = ScriptedSession::default();
    let armed = engine.arm_loader_or_partial(
        0,
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    armed.expect("a large dynamic executable locates its separately bounded loader");

    let skips = engine.publish.counters.object_skips.clone();
    let aggregate = engine.loader_discovery();
    assert_eq!(aggregate.strategies.debug_state_every_hit, 1, "{skips:?}");
    assert_eq!(aggregate.strategies.unavailable, 0, "{skips:?}");
    assert!(
        skips.iter().all(|skip| !skip.reason.contains("too_large")),
        "the executable itself is never hashed: {skips:?}"
    );
}

/// Task 9.2 defect A, second half, through the real batch route. A loader
/// context that retires cleanly publishes nothing. Its terminal dispatch
/// removes the context it retired, so the view retirement that follows must
/// not report that same context as one it could not remove — a second
/// false `discovery unavailable`, reachable only once a loader actually
/// binds, which is why the broken binding hid it.
#[test]
fn a_cleanly_retired_loader_context_publishes_no_skip() {
    // Retire a context over a small owned child, not this test binary: the
    // retirement batch scans the subject's mappings and pins its modules,
    // and hashing an instrumented test binary per pin would stall it.
    let subject = OwnedMapper::ready();
    let (mut engine, owner) = Engine::retiring_loader_context(subject.pid());
    // This test's subject is loader-retirement skip semantics, not tick
    // scheduling: unbound the wall-clock deep-scan quantum (the same
    // isolation the frame budget already gets in test builds) so a loaded
    // host cannot inject a tick-deferral skip into the retirement batch.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("an ordinary retirement batch");

    assert!(engine.loader_registry.context(owner).is_none());
    let skips = engine.publish.counters.object_skips.clone();
    assert!(
        skips
            .iter()
            .all(|skip| skip.subject != "live loader retirement"),
        "a context removed exactly once is not a removal failure: {skips:?}"
    );
    assert!(
        skips
            .iter()
            .all(|skip| render::capture_skipped_out(skip).reason != "discovery unavailable"),
        "{skips:?}"
    );
}

/// One retained live view for `pid`, one *attached* loader context
/// frozen on `mapping`, and an `ExecRefresh` already queued for that view:
/// the state every capture whose target execs passes through between the
/// exec record and the refresh it queues.
fn engine_with_exec_refreshed_loader_for(
    pid: u32,
    mapping: MapEntry,
) -> (Engine, LoaderContextId, ProcessViewId) {
    use scopekit_elf::SymbolFact;

    let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("a live process view");
    let view_id = view.id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.view_table.views.push(view);
    engine.view_table.ids.set_next(1);
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: view_id,
            loader: PinnedObjectId(9),
            hook: SymbolFact {
                virtual_address: mapping.file_offset + 0x10,
                file_offset: mapping.file_offset + 0x10,
            },
            mapping: Some(mapping),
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
    engine
        .retire.retirement_intents
        .insert(view_id, RetirementCause::ExecRefresh);
    (engine, context, view_id)
}

/// A pending retirement intent is not evidence that this dispatched batch
/// contains the matching exec record.
#[test]
fn a_loader_hit_remapped_by_a_preexisting_exec_refresh_is_a_discovery_loss() {
    let child = SettledChild::spawn();
    let pid = child.pid();
    let maps = child.maps();
    let observed = maps
        .iter()
        .find(|mapping| mapping.permissions[2] == b'x' && mapping.inode != 0)
        .expect("settled child maps its own executable text")
        .clone();
    // The same object at the load base it had before the exec: identity,
    // file offset and protection unchanged, only the address moved.
    let mut armed = observed.clone();
    armed.start -= 0x1000_0000;
    armed.end -= 0x1000_0000;

    let (mut engine, context, _) = engine_with_exec_refreshed_loader_for(pid, armed);
    let mut record = loader_record_for(context, pid);
    record.table_ptr = observed.start + 0x10;
    let mut session = ScriptedSession::with_records([], 1);
    apply_ordinary_batch(&mut engine, &mut session, vec![record])
        .expect("an ordinary batch carrying one remapped loader hit");

    let skips = engine.publish.counters.object_skips.clone();
    assert!(
        skips
            .iter()
            .any(|skip| skip.subject == "live loader discovery"),
        "an intent without an actual same-batch exec cannot explain the moved \
             mapping: {skips:?}"
    );
    // ...and "not a loss" has to mean the loss-class counter too. It is the
    // one contributor that publishes no skip, so a nonzero value here is a
    // gap no reader can attribute to anything.
    let [_, _, _, truncated] = engine.capture_facts().discovery_losses();
    assert_eq!(
        truncated, 1,
        "without an actual same-batch exec, the rejected hit remains one loss"
    );
}

/// A loader hit may precede its matching EXEC record in one dispatched
/// batch. The hit remains rejected and fails pause completeness, but the
/// exact same-batch lifecycle match explains its moved mapping.
#[test]
fn a_loader_hit_remapped_by_a_same_batch_exec_is_not_a_discovery_loss() {
    let child = SettledChild::spawn();
    let pid = child.pid();
    let maps = child.maps();
    let observed = maps
        .iter()
        .find(|mapping| mapping.permissions[2] == b'x' && mapping.inode != 0)
        .expect("settled child maps its own executable text")
        .clone();
    let mut armed = observed.clone();
    armed.start -= 0x1000_0000;
    armed.end -= 0x1000_0000;

    let (mut engine, context, _) = engine_with_exec_refreshed_loader_for(pid, armed);
    engine.retire.retirement_intents.clear();
    engine.refresh_queue.clear_for_test();
    let mut loader = loader_record_for(context, pid);
    loader.table_ptr = observed.start + 0x10;
    let mut exec: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exec.kind = DISCOVERY_KIND_EXEC;
    exec.pid_tgid = u64::from(pid) << 32;
    exec.hook_ts_ns = engine.view_table.views[0].admitted_ns();
    let mut session = ScriptedSession::with_records([], 1);
    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![loader, exec])
        .expect("an ordinary batch carrying a remapped hit before its exec");

    assert!(
        !outcome.required_complete,
        "the loader hit remains rejected even when its loss is explained"
    );
    let skips = engine.publish.counters.object_skips.clone();
    assert!(
        skips
            .iter()
            .all(|skip| skip.subject != "live loader discovery"),
        "the exact same-batch exec explains the moved mapping: {skips:?}"
    );
    let [_, _, _, truncated] = engine.capture_facts().discovery_losses();
    assert_eq!(
        truncated, 0,
        "the explained rejection is counted by nothing"
    );
}

/// Task 9.2-fix5 item A. A retained generation that changes under an
/// operation needing it is loss — unless the retained original pin proves
/// the process simply ended. Arming a loader context for one of
/// pkcs11-check's per-file subprocesses loses the generation every time
/// one finishes, and that is the ordinary end of a process, on the same
/// authority `queue_retirement` already uses.
#[test]
fn a_generation_change_a_pin_proves_was_an_exit_is_not_a_loss() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), child.pid()).unwrap());
    engine.view_table.ids.set_next(1);

    engine.mark_generation_change(ProcessViewId::for_test(0), "live loader arming", "scripted");
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        1,
        "a live generation that changed under an arm is a real loss"
    );

    child.close();

    engine.publish.counters.object_skips.clear();
    engine.mark_generation_change(ProcessViewId::for_test(0), "live loader arming", "scripted");
    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "a generation the retained pin proves ended is not a lost one: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Task 9.2-fix5 item C. The scan owes an empty module an answer, but by
/// capture end the same object can have a full table: SoftHSM2 builds its
/// `CK_FUNCTION_LIST` at run time, and whether one scan pass of a live
/// target sees it is a race. Measured on the healthy lane-16 shape
/// (`run --pause auto -- hammer`): one run in eight published a second
/// record, `function table unavailable in file-backed data`, beside 68
/// table entries, 68 slots and 136/136 probes for that very object — every
/// other counter identical to the seven clean runs.
#[test]
fn an_empty_scan_pass_is_not_a_loss_once_the_capture_attaches_that_table() {
    let mut plan = plan::build_from_reconciled_modules(&[]);
    plan.modules = vec![plan::ModuleSummary {
        id: plan::ModuleId(0),
        object: PinnedObjectId(42),
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        path: "/opt/p11.so".into(),
        tables: vec![plan::TableSummary {
            version: (2, 40),
            entries: 68,
            source: "scan",
            file_offset: None,
            linkage: "heuristic",
            exports_agreeing: Some(0),
        }],
        interfaces: 0,
        source: "scan",
        corroborated: false,
        skipped: vec![],
        admission_class: None,
    }];
    let empty_scan = |path: &str| Skipped {
        subject: path.into(),
        reason: crate::discovery::scan::no_table_found_reason(path, false),
    };
    let attached = empty_scan("/opt/p11.so");
    let never_attached = empty_scan("/opt/other.so");

    let mut tombstones = BTreeSet::new();
    record_object_skips(
        &mut plan,
        &[attached.clone(), never_attached.clone()],
        &mut tombstones,
    );
    assert_eq!(
        plan.skipped,
        vec![never_attached.clone()],
        "a module this capture attached a table in has no empty scan to show; \
             one it never attached still does"
    );
    assert!(
        tombstones.contains(&scan_gap_key(&attached))
            && !tombstones.contains(&scan_gap_key(&never_attached)),
        "only the contradicted gap is tombstoned: {tombstones:?}"
    );

    // …and the plan's skip list is only rebuilt when its sources are, so a
    // record an earlier batch made while the module was still empty has to
    // be re-judged, not just kept out.
    plan.skipped = vec![attached, never_attached.clone()];
    record_object_skips(&mut plan, &[], &mut tombstones);
    assert_eq!(plan.skipped, vec![never_attached]);

    // …and the suppression outlives the retirement that empties the terminal
    // plan: a terminal record of the gap the counters still carry must not
    // resurrect it.
    plan.modules.clear();
    plan.slots.clear();
    record_object_skips(&mut plan, &[empty_scan("/opt/p11.so")], &mut tombstones);
    assert_eq!(
        plan.skipped,
        vec![empty_scan("/opt/other.so")],
        "a retired attached table keeps its gap suppressed"
    );
}

/// M4 twin (proxy-lane flake): an early empty scan gap for a module the
/// capture later attached in full retires at publish time. When the
/// process ends and retirement empties the terminal plan, the terminal
/// settle must not resurrect the gap: once fully attached, always
/// suppressed. Reproduced live: 1 run in 10 published `function table
/// unavailable in file-backed data` beside the fully attached module.
#[test]
fn terminal_settle_does_not_resurrect_a_retired_scan_gap() {
    let (mut engine, module, _, _) = engine_with_overlay(77);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    // The overlay module carries one scanned table with one entry: the
    // capture attached this module in full, the gap's contradiction.
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.tables.iter().any(|table| table.entries > 0)),
        "the overlay plan attaches a nonempty table: {:?}",
        engine.publish.plan.modules
    );
    let gap = Skipped {
        subject: module.path.clone(),
        reason: crate::discovery::scan::no_table_found_reason(&module.path, false),
    };
    engine.publish.counters.object_skips = vec![gap.clone()];
    // Attached at publish time: the gap retires.
    engine.publish_current_capture_facts().unwrap();
    assert!(
        !engine.publish.plan.skipped.contains(&gap),
        "publish retires the gap for the attached module: {:?}",
        engine.publish.plan.skipped
    );
    // The process ends; retirement empties the terminal plan.
    engine.publish.plan.modules.clear();
    engine.publish.plan.slots.clear();
    // The terminal settle must not resurrect the retired gap.
    engine.settle_terminal_drain();
    assert!(
        !engine.publish.plan.skipped.contains(&gap),
        "terminal settle keeps the retired gap suppressed: {:?}",
        engine.publish.plan.skipped
    );
}

/// A cgroup whose `cgroup.procs` names one process that no longer exists —
/// what every inventory tick of a workload that forks per unit of work
/// sees. `scope_pids` only reads the file, so a plain directory holding one
/// is the whole scope.
fn engine_over_cgroup_naming(pids: &[u32]) -> (Engine, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    // A busy machine can use the wall-time slice of a tick up before its first
    // scan. A test of that slice sets its own.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    (engine, dir)
}

fn refresh_inventory_once(engine: &mut Engine) {
    refresh_inventory_with(engine, &mut ScriptedSession::with_records([], 0));
}

fn refresh_inventory_with(engine: &mut Engine, session: &mut ScriptedSession) {
    refresh_inventory_with_changed(engine, session);
}

fn refresh_inventory_once_changed(engine: &mut Engine) -> bool {
    refresh_inventory_with_changed(engine, &mut ScriptedSession::with_records([], 0))
}

fn refresh_inventory_with_changed(engine: &mut Engine, session: &mut ScriptedSession) -> bool {
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    engine
        .refresh_inventory(
            session,
            &mut true,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(true),
            &mut tick_now,
        )
        .expect("an inventory refresh over a cgroup scope")
}

/// Scan-view follow-up (public-cli metrics+system): the live tick
/// desires user processes only, mirroring initial discovery's
/// `user_process_pids` filter. Seventy fixture kernel threads plus the
/// test process itself: no kthread marks as a newcomer, admits a view,
/// defers the admission window (no `live discovery tick` tail skip) or
/// counts a gap; the user process still admits, and its one honest
/// admission gap is the whole count. RED before the live-tick filter:
/// every kthread marked, the 64/tick window deferred the tail with a
/// skip, and each live admission gaped. (Ported from 1f0c44733 onto the
/// trunk: the filter reads the trunk `proc_root` field, so the twin
/// points that field at the fixture.)
#[test]
fn live_tick_desires_user_processes_only() {
    const KTHREADS: u32 = 70;
    const KTHREAD_BASE: u32 = 4_290_000_000;
    const PF_KTHREAD: u32 = 0x0020_0000;
    let self_pid = std::process::id();
    let proc = tempfile::tempdir().expect("a proc fixture");
    let mut listing = vec![self_pid];
    for index in 0..KTHREADS {
        let pid = KTHREAD_BASE + index;
        listing.push(pid);
        let dir = proc.path().join(pid.to_string());
        std::fs::create_dir(&dir).expect("a pid dir");
        // Flags word (field 9) carries PF_KTHREAD; nothing else matters.
        std::fs::write(
            dir.join("stat"),
            format!("{pid} (kthreadd) S 0 0 0 0 -1 {PF_KTHREAD} 0 0 0 0 0 0 0 0 20 0 1 0 0 0"),
        )
        .expect("a kthread stat");
    }
    let (mut engine, _scope) = engine_over_cgroup_naming(&listing);
    engine.turnover.max_scan_pids = 1024;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.inputs.proc_root = proc.path().to_path_buf();
    refresh_inventory_once(&mut engine);
    for index in 0..KTHREADS {
        let pid = KTHREAD_BASE + index;
        assert!(
            !engine.newcomer.newcomer_first_seen.contains_key(&pid),
            "kthread {pid} must never mark as a newcomer"
        );
        assert!(
            !engine.view_table.views.iter().any(|view| view.pid() == pid),
            "kthread {pid} must never admit a view"
        );
    }
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == self_pid),
        "the user process still admits: {:?}",
        engine
            .view_table.views
            .iter()
            .map(|view| view.pid())
            .collect::<Vec<_>>()
    );
    let tails: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .chain(engine.cgroup.base_counters.object_skips.iter())
        .filter(|skip| skip.subject == "live discovery tick")
        .collect();
    assert!(
        tails.is_empty(),
        "no admission-window tail skip without real newcomers: {tails:?}"
    );
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "only the user admission's honest gap counts"
    );
}

/// Scan-view port (Opus B1): the live tick filters the desired set but
/// the scope walk still proves listed kernel threads, so a later exit
/// record for one never gaps. Seventy fixture kernel threads (flag plus
/// empty maps: provable at the ledger) and no user process: the tick
/// proves all seventy, marks none as a newcomer, admits no view, and
/// defers no admission tail; their exit records then skip the gap
/// ledger. System scope reads the live `/proc`, so the controlled
/// listing runs on a cgroup scope (classification, filter and ledger
/// are scope-shared) and the exit half flips to `Scope::System`. RED
/// before the live-tick filter: every kthread entered the desired set
/// and the 64/tick window deferred the tail with a skip.
#[test]
fn system_kthread_excluded_from_desired_exit_never_gaps() {
    const KTHREADS: u32 = 70;
    const KTHREAD_BASE: u32 = 4_290_000_000;
    const PF_KTHREAD: u32 = 0x0020_0000;
    let proc = tempfile::tempdir().expect("a proc fixture");
    let mut listing = Vec::new();
    for index in 0..KTHREADS {
        let pid = KTHREAD_BASE + index;
        listing.push(pid);
        let dir = proc.path().join(pid.to_string());
        std::fs::create_dir(&dir).expect("a pid dir");
        // Flags word (field 9) carries PF_KTHREAD, and empty maps prove
        // no user address space: the scope walk classifies these.
        std::fs::write(
            dir.join("stat"),
            format!("{pid} (kthreadd) S 0 0 0 0 -1 {PF_KTHREAD} 0 0 0 0 0 0 0 0 20 0 1 0 0 0"),
        )
        .expect("a kthread stat");
        std::fs::write(dir.join("maps"), "").expect("empty kthread maps");
    }
    let (mut engine, _scope) = engine_over_cgroup_naming(&listing);
    engine.turnover.max_scan_pids = 1024;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.inputs.proc_root = proc.path().to_path_buf();
    refresh_inventory_once(&mut engine);
    for index in 0..KTHREADS {
        let pid = KTHREAD_BASE + index;
        assert!(
            engine.newcomer.known_kernel_threads.contains_key(&pid),
            "the scope walk still proves listed kthread {pid}"
        );
        assert!(
            !engine.newcomer.newcomer_first_seen.contains_key(&pid),
            "kthread {pid} must never mark as a newcomer"
        );
        assert!(
            !engine.view_table.views.iter().any(|view| view.pid() == pid),
            "kthread {pid} must never admit a view"
        );
    }
    let tails: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .chain(engine.cgroup.base_counters.object_skips.iter())
        .filter(|skip| skip.subject == "live discovery tick")
        .collect();
    assert!(
        tails.is_empty(),
        "no admission-window tail skip without real newcomers: {tails:?}"
    );
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "no user admission, no gaps"
    );
    // The exit half runs under system scope: the same records the trunk
    // kworker twins pin, now for tick-proved pids.
    engine.inputs.scope = Scope::System;
    for index in 0..KTHREADS {
        let pid = KTHREAD_BASE + index;
        drain_newcomer_exit(&mut engine, pid, 1000 + u64::from(index));
    }
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "proved kthread exits never gap"
    );
    for index in 0..KTHREADS {
        let pid = KTHREAD_BASE + index;
        assert!(
            !engine.newcomer.newcomer_first_seen.contains_key(&pid),
            "kthread {pid} still unmarked after its exit"
        );
    }
}

/// Scan-view port (codex rv2 F1): a pressure-selected kernel thread must
/// not re-enter the newcomer set. The live tick desires user processes
/// only, so a listed PF_KTHREAD pid is never desired — and a selected
/// transaction for that same pid resolves through the request rules
/// without admitting the kernel thread either. The selected arm runs
/// first: on the trunk without the filter both arms mark, and the
/// selected arm is this twin's RED. The ordinary arm is the same bug
/// through the ordinary path (also pinned by
/// `live_tick_desires_user_processes_only`). No maps fixture: the pid
/// is unprovable at the ledger, so only the desired-set filter stands
/// between it and a mark.
#[test]
fn selected_listed_kthread_never_marks_as_newcomer() {
    const KTHREAD_PID: u32 = 4_290_000_000;
    const PF_KTHREAD: u32 = 0x0020_0000;
    let proc = tempfile::tempdir().expect("a proc fixture");
    let dir = proc.path().join(KTHREAD_PID.to_string());
    std::fs::create_dir(&dir).expect("a pid dir");
    // Flags word (field 9) carries PF_KTHREAD; nothing else matters.
    std::fs::write(
        dir.join("stat"),
        format!("{KTHREAD_PID} (kthreadd) S 0 0 0 0 -1 {PF_KTHREAD} 0 0 0 0 0 0 0 0 20 0 1 0 0 0"),
    )
    .expect("a kthread stat");
    // Selected arm: the queued request served as a pressure-selected
    // transaction still admits no kernel thread.
    let (mut selected, _selected_scope) = engine_over_cgroup_naming(&[KTHREAD_PID]);
    selected.turnover.max_scan_pids = 1024;
    selected.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    selected.inputs.proc_root = proc.path().to_path_buf();
    assert!(
        selected.request_refresh(KTHREAD_PID, None),
        "the kthread request queues"
    );
    let serial = selected
        .refresh_queue
        .get(&KTHREAD_PID)
        .expect("the queued request")
        .serial;
    selected.pressure.pressure_selected = Some(PressureSelection {
        pid: KTHREAD_PID,
        serial,
    });
    refresh_inventory_once(&mut selected);
    assert!(
        !selected.newcomer.newcomer_first_seen.contains_key(&KTHREAD_PID),
        "a PF_KTHREAD-listed pid must not mark as a newcomer; pressure_selected=true"
    );
    assert!(
        !selected.view_table.views.iter().any(|view| view.pid() == KTHREAD_PID),
        "a pressure-selected kthread must never admit a view"
    );
    // Ordinary arm: no selection; the live-tick filter already holds.
    let (mut ordinary, _ordinary_scope) = engine_over_cgroup_naming(&[KTHREAD_PID]);
    ordinary.turnover.max_scan_pids = 1024;
    ordinary.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    ordinary.inputs.proc_root = proc.path().to_path_buf();
    assert!(
        ordinary.request_refresh(KTHREAD_PID, None),
        "the kthread request queues"
    );
    refresh_inventory_once(&mut ordinary);
    assert!(
        !ordinary.newcomer.newcomer_first_seen.contains_key(&KTHREAD_PID),
        "ordinary tick: a PF_KTHREAD-listed pid must not mark as a newcomer"
    );
}
