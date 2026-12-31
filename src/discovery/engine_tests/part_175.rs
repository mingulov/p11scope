// ---- the function table of a provider found by file learning ----

/// The functions whose table entry does not lead to the export.
type Elsewhere = fn(&str) -> bool;

/// A provider with all functions of the 2.40 table. For the functions in
/// `elsewhere` the table does not lead to the exported function. The library
/// fills the table in when it is loaded, so the file alone does not tell it.
/// Without `elsewhere` the table is made on the heap, where no scan finds it.
fn build_full_provider(dir: &Path, stem: &str, elsewhere: Option<Elsewhere>) -> PathBuf {
    let names = || pkcs11_module::FUNCTION_LIST_FIELDS.iter().map(|field| field.name);
    let mut source = String::from("typedef unsigned long R;\nvoid *malloc(R size);\n");
    for (number, name) in names().enumerate() {
        let inner = number + 100;
        source += &format!("static __attribute__((noinline)) R inner_{name}(void) {{ __asm__ volatile(\"nop\"); return {inner}; }}\n");
        if name != "C_GetFunctionList" {
            source += &format!("R {name}(void) {{ return inner_{name}() + 1; }}\n");
        }
    }
    source += "R C_GetFunctionList(void **out);\n";
    source += "struct list { unsigned char version[8]; void *entries[68]; };\n";
    if let Some(elsewhere) = elsewhere {
        source += "static struct list list __attribute__((section(\".data\")));\n";
        source += "static __attribute__((constructor)) void fill(void) {\n";
        source += "list.version[0] = 2; list.version[1] = 40;\n";
        for (number, name) in names().enumerate() {
            let inner = if elsewhere(name) { "inner_" } else { "" };
            source += &format!("list.entries[{number}] = (void *){inner}{name};\n");
        }
        source += "}\nR C_GetFunctionList(void **out) { *out = &list; return 0; }\n";
    } else {
        source += "R C_GetFunctionList(void **out) {\nstruct list *list = malloc(sizeof *list);\n";
        source += "list->version[0] = 2; list->version[1] = 40;\n";
        for (number, name) in names().enumerate() {
            source += &format!("list->entries[{number}] = (void *){name};\n");
        }
        source += "*out = list; return 0; }\n";
    }
    let (file, library) = (dir.join(format!("{stem}.c")), dir.join(format!("{stem}.so")));
    std::fs::write(&file, source).unwrap();
    let gcc = std::process::Command::new("gcc")
        .args(["-shared", "-fPIC", "-O1", "-w", "-o"])
        .args([&library, &file])
        .status();
    assert!(gcc.unwrap().success());
    library
}

struct LearnedLoad {
    loader: LazyLoader,
    engine: Engine,
    session: ScriptedSession,
    learner: std::sync::mpsc::SyncSender<crate::fanotify::LearnMsg>,
    library: PathBuf,
    identity: scopekit_identity::Stamp,
    _dir: tempfile::TempDir,
}

impl LearnedLoad {
    /// A system capture that knows the process before it loads the provider.
    /// No process is polled in it.
    fn new(elsewhere: Elsewhere) -> Self {
        Self::with_table(Some(elsewhere))
    }

    fn with_table(elsewhere: Option<Elsewhere>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let library = build_full_provider(dir.path(), "full", elsewhere);
        let loader = LazyLoader::spawn(dir.path(), &library);
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        engine.turnover.max_scan_pids = 0;
        engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
        engine.view_table.ids.set_next(1);
        let view = ProcessView::open(ProcessViewId::for_test(0), loader.pid()).unwrap();
        engine.view_table.views.push(view);
        let (learner, messages) = std::sync::mpsc::sync_channel(8);
        engine.set_learned_rx_for_test(messages);
        let file = std::fs::File::open(&library).unwrap();
        Self {
            identity: crate::fanotify::file_generation(&file).unwrap(),
            loader,
            engine,
            session: ScriptedSession::default(),
            learner,
            library,
            _dir: dir,
        }
    }

    fn opened_by(&mut self, pid: u32) {
        self.file_opened_by(self.identity, pid);
    }

    fn file_opened_by(&mut self, stamp: scopekit_identity::Stamp, pid: u32) {
        self.learner.send(crate::fanotify::LearnMsg::Load { stamp, pid }).unwrap();
        self.engine.service_learned_files();
    }

    /// The learner reports the file, opened by `pid`.
    fn learned(&mut self, pid: u32) {
        self.file_learned(&self.library.clone(), pid);
        assert_eq!(self.engine.learned_staged_files_for_test(), 1);
        self.engine.apply_learned_staging(&mut self.session);
        assert_eq!(self.hooks().len(), 68, "{:?}", self.hooks());
    }

    fn file_learned(&mut self, library: &Path, pid: u32) {
        let file = std::fs::File::open(library).unwrap();
        let stamp = crate::fanotify::file_generation(&file).unwrap();
        let candidate = crate::fanotify::LearnedCandidate {
            loader_exe: None,
            ..learned_candidate(file, stamp, library)
        };
        self.file_opened_by(stamp, pid);
        self.learner.send(crate::fanotify::LearnMsg::Candidate(candidate)).unwrap();
        for _ in 0..2 {
            self.engine.service_learned_files();
        }
    }

    fn load(&mut self) {
        self.loader.send(b'L');
        self.loader.wait_for(b"P11SCOPE_LAZY loaded\n");
    }

    fn table_was_read(engine: &Engine) -> bool {
        let mut modules = engine.publish.modules.iter();
        modules.any(|module| !module.scanned.tables.is_empty())
    }

    /// How many hooks each function has.
    fn hooks(&self) -> BTreeMap<String, usize> {
        let plan = &self.engine.publish.plan;
        let mut hooks = BTreeMap::new();
        for slot in plan.slots.iter().filter(|slot| plan.is_active(slot.index)) {
            for name in &slot.names {
                *hooks.entry(name.clone()).or_default() += 1;
            }
        }
        hooks
    }

    fn says_the_table_was_late(&self) -> bool {
        has_row(&self.engine, crate::report_reasons::LEARNED_TABLE_LATE_REASON)
    }
}

/// File learning hooks the exports of a file at once. The process that opened
/// it is scanned for the table soon, not when the poll gets to it, and the
/// functions that only the table leads to get hooks too. Where they are the
/// exports, no function gets a second hook and nothing was missed. A function
/// whose table entry and export disagree has no name, as in any other scan.
#[test]
fn the_table_of_a_learned_provider_is_read_without_the_poll() {
    let cases: [(Elsewhere, usize); 3] =
        [(|_| false, 0), (|name| name == "C_GetInfo", 1), (|_| true, 68)];
    for (elsewhere, more) in cases {
        let mut load = LearnedLoad::new(elsewhere);
        load.load();
        let pid = load.loader.pid();
        load.learned(pid);
        let mut expected = load.hooks();
        assert!(expected.values().all(|hooks| *hooks == 1));
        wait_until(&mut load.engine, &mut load.session, LearnedLoad::table_was_read);
        if more > 0 {
            expected.insert(plan::UNKNOWN_FUNCTION_NAME.into(), more);
        }
        assert_eq!(load.hooks(), expected);
        load.engine.shutdown_file_learning();
        assert_eq!(load.says_the_table_was_late(), more > 0);
    }
}

/// The process opened the file but has not mapped it yet when it is looked at
/// first. It is looked at again.
#[test]
fn a_process_that_maps_a_learned_provider_later_is_looked_at_again() {
    let mut load = LearnedLoad::new(|_| true);
    let pid = load.loader.pid();
    load.learned(pid);
    // One look only: after some more it counts as a reader of the file.
    apply_ordinary_batch(&mut load.engine, &mut load.session, Vec::new()).unwrap();
    assert!(!LearnedLoad::table_was_read(&load.engine));
    load.load();
    wait_until(&mut load.engine, &mut load.session, LearnedLoad::table_was_read);
}

/// The first process that opened the file is gone. Its table is read in the
/// next one that opens it.
#[test]
fn the_table_of_a_learned_provider_is_read_in_a_later_process() {
    let mut load = LearnedLoad::new(|_| true);
    let mut first = std::process::Command::new("true").spawn().unwrap();
    first.wait().unwrap();
    load.learned(first.id());
    assert!(!ticks_until(&mut load.engine, &mut load.session, LearnedLoad::table_was_read));
    load.load();
    let pid = load.loader.pid();
    load.opened_by(pid);
    wait_until(&mut load.engine, &mut load.session, LearnedLoad::table_was_read);
}

/// Nobody could read the table until the capture ends: a row says that calls
/// can be missing.
#[test]
fn a_learned_provider_whose_table_was_never_read_is_named() {
    let mut load = LearnedLoad::new(|_| true);
    load.learned(1_000_000_000);
    assert!(!ticks_until(&mut load.engine, &mut load.session, LearnedLoad::table_was_read));
    assert_eq!(load.hooks().len(), 68);
    assert!(!load.says_the_table_was_late());
    load.engine.shutdown_file_learning();
    assert!(load.says_the_table_was_late());
}

/// A program that opens the file in every tick gets it no more scans: the
/// pause between them grows. New programs change nothing for the old ones.
#[test]
fn opening_a_learned_provider_again_and_again_asks_for_no_more_scans() {
    for always_new in [false, true] {
        let mut load = LearnedLoad::new(|_| true);
        load.load();
        let pid = load.loader.pid();
        load.learned(pid);
        for tick in 0..20_000 {
            // Two ticks each, so that all are looked at in time.
            let opener = if always_new { 1_000_000_000 + tick / 2 } else { pid };
            load.opened_by(opener);
            let now = u64::from(tick) * 10_000_000;
            load.engine.read_learned_tables(Some(now));
        }
        // After 0, 1, 3, 7, 15, 31, 63, 123 and 183 seconds.
        assert_eq!(load.engine.learn.table_scans_asked(), [9]);
    }
}

/// No scan can read a table on the heap. The process that has it is scanned at
/// its own growing pause, however many short programs open the file. Nothing
/// happened to it, so the hooks that follow its loader stay all the time. An
/// event takes them off and sets new ones.
#[test]
fn a_table_that_no_scan_can_read_is_looked_for_ever_more_rarely() {
    look_for_a_table_on_the_heap(false);
}

/// Under `run` a scan without a table is repeated up to three times. That is
/// still no event.
#[test]
fn a_repeated_look_of_a_run_leaves_the_loader_hooks_alone() {
    look_for_a_table_on_the_heap(true);
}

fn look_for_a_table_on_the_heap(run: bool) {
    let mut load = LearnedLoad::with_table(None);
    load.load();
    let pid = load.loader.pid();
    let members = tempfile::tempdir().unwrap();
    if run {
        std::fs::write(members.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
        load.engine.inputs.scope = Scope::Cgroup {
            id: 1,
            path: members.path().into(),
            dir: std::sync::Arc::new(std::fs::File::open(members.path()).unwrap()),
        };
        load.engine.owned_run.begin(pid);
    }
    load.learned(pid);
    let start = crate::attach::monotonic_ns().unwrap() + 1_000_000_000_000;
    let mut scans = 0;
    let view = ProcessViewId::for_test(0);
    let mut hooks = Vec::new();
    for second in 0..14 {
        load.opened_by(1_000_000_000 + second);
        let now = start + u64::from(second) * 1_000_000_000;
        load.engine.read_learned_tables(Some(now));
        scans += u32::from(load.engine.refresh_queue.contains_key(&pid));
        ticks_until(&mut load.engine, &mut load.session, |engine| {
            engine.refresh_queue.is_empty()
        });
        assert!(load.engine.refresh_queue.is_empty(), "second {second}");
        hooks.push(load.engine.loader_registry.ids_for_view(view));
    }
    // After 0, 1, 3 and 7 seconds.
    assert_eq!(scans, 4);
    assert_eq!(hooks[0].len(), 1);
    assert!(hooks.iter().all(|now| *now == hooks[0]), "{hooks:?}");
    assert!(load.engine.request_refresh(pid, Some(start)));
    load.engine.request_look(pid, Some(start));
    wait_until(&mut load.engine, &mut load.session, |engine| engine.refresh_queue.is_empty());
    let after = load.engine.loader_registry.ids_for_view(view);
    assert!(after.len() == 1 && after != hooks[0], "{after:?}");
    assert!(!LearnedLoad::table_was_read(&load.engine));
}

/// An exec that arrives during a look, after the first candidate was built with
/// the hooks in it: they go, and so does the claim of their loader.
#[test]
fn an_exec_during_a_look_takes_the_loader_hooks_off() {
    for exec in [false, true] {
        let mut load = LearnedLoad::with_table(None);
        load.load();
        let pid = load.loader.pid();
        load.learned(pid);
        let quiet = |engine: &Engine| engine.refresh_queue.is_empty();
        ticks_until(&mut load.engine, &mut load.session, quiet);
        let view = ProcessViewId::for_test(0);
        let hooks = load.engine.loader_registry.ids_for_view(view);
        assert_eq!(hooks.len(), 1);
        let loader = load.engine.loader_registry.context(hooks[0]).unwrap().spec.loader;
        let claimed = |engine: &Engine| {
            let claims = engine.publish.pinned().view_claims(view);
            claims.is_some_and(|claims| claims.pins.contains(&loader))
        };
        assert!(claimed(&load.engine));

        load.engine.request_look(pid, Some(1));
        load.engine.tick.exec_before_removal_for_test = exec.then_some(pid);
        load.engine.tick.skip_tick_arm_for_test = true;
        apply_ordinary_batch(&mut load.engine, &mut load.session, Vec::new()).unwrap();
        assert!(load.engine.tick.exec_before_removal_for_test.is_none());
        let left = load.engine.loader_registry.ids_for_view(view);
        assert_eq!(left, if exec { vec![] } else { hooks });
        assert_eq!(claimed(&load.engine), !exec);
        // The exec has a turn of its own.
        assert_eq!(load.engine.refresh_queue.contains_key(&pid), exec);
    }
}

/// Many programs with many learned files: each tick asks for a few scans, each
/// file gets its turn, and the requests of events still find a place.
#[test]
fn many_unread_tables_share_the_scans_of_a_tick() {
    let mut load = LearnedLoad::new(|_| true);
    let dir = tempfile::tempdir().unwrap();
    let libraries: Vec<_> = (0..20)
        .map(|number| {
            let library = dir.path().join(format!("{number}.so"));
            std::fs::copy(&load.library, &library).unwrap();
            library
        })
        .collect();
    let all: Vec<_> = libraries.iter().map(|library| library.to_str().unwrap()).collect();
    let programs: Vec<_> = (0..100)
        .map(|_| {
            let mut program = std::process::Command::new("sleep");
            let program = program.arg("infinity").env("LD_PRELOAD", all.join(":"));
            SystemScopeChildGuard::new(program.spawn().unwrap())
        })
        .collect();
    let maps_all = |pid: u32| {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
        all.iter().all(|library| maps.contains(library))
    };
    while !programs.iter().all(|program| maps_all(program.pid())) {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    for library in &libraries {
        load.file_learned(library, programs[0].pid());
        let file = std::fs::File::open(library).unwrap();
        let identity = crate::fanotify::file_generation(&file).unwrap();
        for program in &programs {
            load.file_opened_by(identity, program.pid());
        }
    }
    let asked = |load: &LearnedLoad| load.engine.learn.table_scans_asked();
    assert_eq!(asked(&load), [0; 20]);
    // On a slow machine a tick can end before one table of maps is read. That
    // file gets its next turn a second later.
    let mut now = 1;
    let mut rounds = 0;
    while asked(&load).contains(&0) {
        rounds += 1;
        assert!(rounds < 500, "a file never got its turn: {:?}", asked(&load));
        let before = asked(&load).iter().sum::<u32>();
        load.engine.read_learned_tables(Some(now));
        let after = asked(&load).iter().sum::<u32>();
        assert!(after - before <= MAX_POLLING_RESCANS as u32, "{before} {after}");
        now += 1_000_000_000;
    }
    let all_asked = asked(&load);

    // The queue is half full: the rest of it is for events.
    let mut number = 1_000_000_000;
    while load.engine.refresh_queue.len() < MAX_PENDING_REFRESH / 2 {
        number += 1;
        assert!(load.engine.request_refresh(number, Some(1)));
    }
    load.engine.read_learned_tables(Some(now + 100_000_000_000));
    assert_eq!(asked(&load), all_asked);
    assert!(load.engine.request_refresh(number + 1, Some(1)));
}

/// Learned files are counted, and so are those whose table is still to be
/// read. One too many is named.
#[test]
fn tables_of_learned_files_past_the_limit_are_named() {
    let mut load = LearnedLoad::new(|_| true);
    let identity =
        |number| scopekit_identity::file::keys::StatFileId::from_word(1, number, None);
    let key = |number| ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: number,
    };
    let limit = crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP;
    for number in 0..=limit {
        assert!(!has_row(&load.engine, crate::report_reasons::LEARNED_TABLE_CAP_REASON));
        let number = number as u64;
        load.engine.owe_table_for_test(key(number), identity(number));
    }
    assert!(has_row(&load.engine, crate::report_reasons::LEARNED_TABLE_CAP_REASON));
    assert_eq!(load.engine.learn.table_scans_asked().len(), limit);
}

/// A scan that something asked for comes before the polls that wait, also for
/// a process that was going to be polled.
#[test]
fn a_requested_scan_comes_before_the_polls_that_wait() {
    let children = e06_spawn_sleeps(MAX_POLLING_RESCANS + 1);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let mut pids: Vec<_> = children.iter().map(|child| child.pid()).collect();
    pids.sort_unstable();
    for (id, pid) in (0..).zip(&pids) {
        let view = ProcessView::open(ProcessViewId::for_test(id), *pid).unwrap();
        engine.view_table.views.push(view);
    }
    let views: BTreeSet<_> = engine.view_table.views.iter().map(ProcessView::id).collect();
    engine.queue_polling_rescans(&pids);
    assert_eq!(engine.refresh_queue.len(), MAX_POLLING_RESCANS);
    for last in [MAX_POLLING_RESCANS, 3] {
        assert!(engine.request_refresh(pids[last], Some(1)));
        let first = engine.rescan_order(&views)[..2].to_vec();
        assert!(first.contains(&ProcessViewId::for_test(last as u32)), "{last}: {first:?}");
    }
}

/// A new program whose provider was still being mapped when it was read is
/// read again in the next tick, not in the slow round, and hooked then.
#[test]
fn a_program_read_while_it_loads_is_hooked_in_the_next_tick() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "still-loading");
    let driver = system_scope_build_driver(dir.path());
    let first = spawn_execed_sleep();
    let (mut engine, scope) = u07_engine(&[first.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);
    // The tick-1 admission owes one prompt re-verify (serviced and covered
    // elsewhere); consume it so this tick tests refusal conservatism with
    // nothing queued — any queued refresh would schedule a rescan that
    // re-reads the staged file mid-tick.
    engine.refresh_queue.remove_for_test(&first.pid());
    let newcomer = system_scope_spawn_loaded(&driver, &provider);
    u07_name_members(scope.path(), &[first.pid(), newcomer.pid()]);
    INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
    inject_changed_file(provider.to_str().unwrap());
    u07_tick(&mut engine, &mut session, &mut true);
    INJECT_SCAN_SKIPS.with(|inject| assert!(inject.borrow().is_empty(), "the scan was refused"));
    let hooked = |engine: &Engine| !u07_provider_slots(engine, "still-loading.so").0.is_empty();
    assert!(!hooked(&engine), "a refused file gives nothing to hook");
    assert!(
        engine.refresh_queue.contains_key(&newcomer.pid()),
        "another look is asked for"
    );
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(hooked(&engine), "the next tick hooks it");
    engine.file_owed_table_gaps();
    let rows = &engine.publish.counters.object_skips;
    assert!(
        !(rows.iter()).any(|row| row.reason == MAPPINGS_KEPT_CHANGING_REASON),
        "it was watched: {rows:?}"
    );
}

/// A file that changes in every look is named once, when no prompt look is
/// left or the capture ends. A program that ends first keeps the plain row.
#[test]
fn a_program_that_never_stops_loading_is_named_once() {
    let changed = |path: &str| Skipped {
        subject: path.into(),
        reason: MAPPING_CHANGED_REASON.into(),
    };
    let named = Skipped {
        subject: "/opt/p.so".into(),
        reason: MAPPINGS_KEPT_CHANGING_REASON.into(),
    };
    let other = half_loaded_children::module_with_a_table("/opt/q.so");
    let view = ProcessViewId::for_test(9);
    for modules in [&[][..], std::slice::from_ref(&other)] {
        let look = |engine: &mut Engine, tick: u32| {
            engine.tick.inventory_tick_serial = u64::from(tick);
            let mut own = vec![changed("/opt/p.so")];
            let owed = engine.owe_table_rescan(view, modules, false, &mut own, 0);
            (owed, own)
        };
        let system = || {
            let (dir, mut engine) = owned_run_incomplete_scan_engine(false);
            engine.inputs.scope = Scope::System;
            (dir, engine)
        };
        let (_dir, mut engine) = system();
        for tick in 0..UNFINISHED_TABLES_RETRIES + 5 {
            let (owed, own) = look(&mut engine, tick);
            assert_eq!(owed, tick < UNFINISHED_TABLES_RETRIES, "tick {tick}");
            assert_eq!(own.is_empty(), owed, "tick {tick}: {own:?}");
            for row in own {
                engine.publish.file_scan_skip(row);
            }
        }
        engine.file_owed_table_gaps();
        assert_eq!(
            engine.publish.counters.object_skips,
            std::slice::from_ref(&named)
        );

        for (ends, row) in [(false, named.clone()), (true, changed("/opt/p.so"))] {
            let (_dir, mut engine) = system();
            assert!(look(&mut engine, 0).0);
            if ends {
                engine.file_owed_table_gaps_of(view);
            }
            engine.file_owed_table_gaps();
            assert_eq!(engine.publish.counters.object_skips, [row], "ends {ends}");
        }
    }
}
