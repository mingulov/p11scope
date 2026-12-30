//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Providers that export only their getters, learned while no process has
//! them any more: their tables are read from the file.
use super::*;
use crate::test_support::half_loaded::{HalfLoadable, Symbols};

/// The hooked places of the provider with their names.
pub(super) fn hooks(engine: &Engine, files: &HalfLoadable) -> BTreeMap<u64, Vec<String>> {
    let path = files.provider.to_string_lossy();
    let plan = &engine.publish.plan;
    let slots = plan.slots.iter();
    slots
        .filter(|slot| plan.is_active(slot.index) && slot.object_path == path)
        .map(|slot| (slot.file_offset, slot.names.clone()))
        .collect()
}

pub(super) fn system_engine() -> Engine {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.view_table.ids.set_next(1);
    engine
}

/// An engine that learned the file from a process that is gone.
pub(super) fn learned(files: &HalfLoadable) -> (Engine, ScriptedSession) {
    let mut engine = system_engine();
    report(&mut engine, &[files]);
    for _ in 0..2 {
        engine.service_learned_files_inner(8);
        // All in one turn, also on a slow machine.
        engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
    }
    let mut session = ScriptedSession::default();
    engine.apply_learned_staging(&mut session);
    (engine, session)
}

/// The learner reports the files. Two services stage them.
fn report(engine: &mut Engine, all: &[&HalfLoadable]) {
    let (learner, messages) = std::sync::mpsc::sync_channel(8);
    engine.set_learned_rx_for_test(messages);
    for files in all {
        let file = std::fs::File::open(&files.provider).unwrap();
        let stamp = crate::fanotify::file_generation(&file).unwrap();
        let pid = 1_000_000_000;
        learner
            .send(crate::fanotify::LearnMsg::Load { stamp, pid })
            .unwrap();
        let candidate = crate::fanotify::LearnedCandidate {
            loader_exe: None,
            ..learned_candidate(file, stamp, &files.provider)
        };
        learner
            .send(crate::fanotify::LearnMsg::Candidate(candidate))
            .unwrap();
    }
}

/// An engine that scanned a process with the file loaded.
fn scanned(files: &HalfLoadable) -> Engine {
    let mut process = files.start();
    process.fill_half();
    process.fill_half();
    let mut engine = system_engine();
    let view = ProcessView::open(ProcessViewId::for_test(0), process.pid()).unwrap();
    engine.view_table.views.push(view);
    engine.request_look(process.pid(), Some(1));
    let mut session = ScriptedSession::default();
    for _ in 0..12 {
        apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        if !hooks(&engine, files).is_empty() {
            break;
        }
    }
    engine
}

/// The hooks that a scan of a living process plans. The getter's name also
/// comes from the exports of a file that is learned or named in advance.
fn hooks_of_a_living_process(files: &HalfLoadable) -> BTreeMap<u64, Vec<String>> {
    let mut hooks = hooks(&scanned(files), files);
    let mut getter = hooks.last_entry().unwrap();
    getter.insert(vec!["C_GetFunctionList".into()]);
    hooks
}

/// The same hook places a living process gives, but named: the staged file
/// names what the scan leaves unknown (decision 154).
fn assert_staged_hooks_named(now: &BTreeMap<u64, Vec<String>>, files: &HalfLoadable) {
    let living = hooks_of_a_living_process(files);
    assert_eq!(
        now.keys().collect::<Vec<_>>(),
        living.keys().collect::<Vec<_>>(),
        "the same hook places"
    );
    assert!(
        now.values()
            .all(|names| names.iter().all(|name| name != "unknown")),
        "the staged file names every hook: {now:?}"
    );
}

#[test]
fn a_learned_file_gets_the_hooks_that_a_living_process_gives() {
    let files = HalfLoadable::new(Symbols::None);
    let (mut engine, mut session) = learned(&files);
    let now = hooks(&engine, &files);
    assert_eq!(now.len(), 68);
    assert_staged_hooks_named(&now, &files);
    // They stay, and a living process is still looked for.
    for _ in 0..3 {
        apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    }
    assert_eq!(hooks(&engine, &files), now);
    assert_eq!(engine.learn.table_scans_asked(), [0]);
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [true, true, false]);
}

/// Which gaps are named: the first run, the file as the only witness, a table
/// that was read late or never.
pub(super) fn rows(engine: &Engine) -> [bool; 3] {
    [
        crate::render::LEARNED_FIRST_RUN_REASON,
        crate::render::LEARNED_TABLE_FILE_ONLY_REASON,
        crate::render::LEARNED_TABLE_LATE_REASON,
    ]
    .map(|reason| has_row(engine, reason))
}

/// The getter hands out a changed copy of the list in the file. Nothing in the
/// file says so, so the report names what can be missing.
#[test]
fn a_table_known_from_the_file_only_is_named() {
    let files = HalfLoadable::with_a_changed_copy();
    let (mut engine, _) = learned(&files);
    assert_eq!(hooks(&engine, &files).len(), 68);
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [true, true, false]);
}

/// Scans a process that has the file until its module is known.
pub(super) fn scan(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    pid: u32,
    files: &HalfLoadable,
) {
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    engine.view_table.views.push(view);
    engine.request_look(pid, Some(1));
    for _ in 0..60 {
        apply_ordinary_batch(engine, session, Vec::new()).unwrap();
        engine.service_learned_files();
        if scanned_table(engine, files).is_some() {
            return;
        }
    }
    panic!("the process was not scanned");
}

/// The table of `files` that a scan found in a process.
fn scanned_table<'a>(engine: &'a mut Engine, files: &HalfLoadable) -> Option<&'a mut ScannedTable> {
    let path = files.provider.to_string_lossy();
    let mut modules = engine.publish.modules.iter_mut();
    let found = modules.find(|it| it.scanned.path == path && !it.scanned.is_read_from_file());
    found?.scanned.tables.first_mut()
}

/// The process got a changed copy on the heap. The scan finds the list of the
/// file in its memory all the same, which proves nothing.
#[test]
fn a_scan_that_finds_the_list_of_the_file_is_not_the_last_word() {
    let files = HalfLoadable::with_a_changed_copy();
    let (mut engine, mut session) = learned(&files);
    let dir = tempfile::tempdir().unwrap();
    let mut process = LazyLoader::spawn(dir.path(), &files.provider);
    process.send(b'L');
    process.wait_for(b"P11SCOPE_LAZY loaded\n");
    scan(&mut engine, &mut session, process.pid(), &files);
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [true, true, false]);
}

/// A program was seen receiving the table of the file: nothing more can be
/// missing.
#[test]
fn a_returned_table_confirms_the_table_of_a_file() {
    let files = HalfLoadable::new(Symbols::None);
    let (mut engine, mut session) = learned(&files);
    let mut process = files.start();
    process.fill_half();
    process.fill_half();
    scan(&mut engine, &mut session, process.pid(), &files);
    assert_staged_hooks_named(&hooks(&engine, &files), &files);
    // Both show the same table, which is listed once.
    let path = files.provider.to_string_lossy();
    let mut modules = engine.publish.plan.modules.iter();
    let module = modules.find(|module| module.path == path).unwrap();
    assert_eq!((module.tables.len(), module.source), (1, "scan+prearm"));
    scanned_table(&mut engine, &files).unwrap().live_return = true;
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [true, false, false]);
}

/// A file with more tables than are read is named with that reason.
#[test]
fn a_file_with_too_many_tables_is_named() {
    let files = HalfLoadable::with_many_lists();
    let (mut engine, _) = learned(&files);
    engine.shutdown_file_learning();
    assert_eq!(hooks(&engine, &files).len(), 1);
    assert!(has_row(
        &engine,
        crate::render::LEARNED_TABLE_TOO_MANY_REASON
    ));
}

/// A search that needs several ticks, and a file that waits behind it. Their
/// exported getters are hooked before, and that is named.
#[test]
fn files_that_take_several_ticks_are_read_in_turn() {
    let (first, second) = (
        HalfLoadable::with_the_list_last(Symbols::None),
        HalfLoadable::new(Symbols::None),
    );
    let mut engine = system_engine();
    report(&mut engine, &[&first, &second]);
    for _ in 0..2 {
        engine.service_learned_files_inner(8);
    }
    let mut session = ScriptedSession::default();
    let mut found = Vec::new();
    for _ in 0..40 {
        engine.apply_learned_staging(&mut session);
        let plan = &engine.publish.plan;
        let active = plan.slots.iter().filter(|slot| plan.is_active(slot.index));
        found.push(active.count());
        engine.go_on_with_file_tables_for(std::time::Duration::ZERO);
    }
    assert!(found.iter().filter(|hooks| **hooks == 2).count() > 2);
    found.dedup();
    assert_eq!(found, [2, 69, 136]);
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [true, true, true]);
}

/// A large file with holes does not hold up the provider behind it.
#[test]
fn a_large_file_with_holes_does_not_hold_up_another() {
    // Alone the usual one takes four turns: its data and their end, for
    // tables and then for interfaces.
    waits_at_most(HalfLoadable::with_a_hole(1 << 27), 4 * (1 + 1));
}

/// Nor does one with so many relocations that it has some ticks in a row.
#[test]
fn a_file_with_many_relocations_does_not_hold_up_another() {
    let files = HalfLoadable::with_many_pointers().stretched(1 << 27);
    waits_at_most(files, 4 * (4 + 1));
}

/// `holes` is found first, and `most` turns later the usual provider is known.
fn waits_at_most(holes: HalfLoadable, most: usize) {
    let usual = HalfLoadable::new(Symbols::None);
    let mut engine = system_engine();
    report(&mut engine, &[&holes, &usual]);
    // The large one is hashed first, which takes some services.
    for _ in 0..200 {
        if engine.learn.files_searched() == 2 {
            break;
        }
        engine.service_learned_files_inner(8);
    }
    assert_eq!(
        engine.learn.files_searched(),
        2,
        "{:?}",
        engine.publish.counters.object_skips
    );
    let mut session = ScriptedSession::default();
    let mut turns = 0;
    while hooks(&engine, &usual).len() < 68 {
        engine.go_on_with_file_tables_for(std::time::Duration::ZERO);
        engine.apply_learned_staging(&mut session);
        turns += 1;
        assert!(turns <= most, "it waits for the other file");
    }
    let ended = crate::render::LEARNED_TABLE_SEARCH_ENDED_REASON;
    assert!(!has_row(&engine, ended));
    for _ in 0..100 {
        engine.go_on_with_file_tables_for(std::time::Duration::ZERO);
    }
    engine.apply_learned_staging(&mut session);
    assert_eq!(hooks(&engine, &holes).len(), 68);
    assert!(has_row(&engine, ended));
}

/// An engine that knows the file from `--prearm-module`.
pub(super) fn named_in_advance(files: &HalfLoadable) -> Engine {
    let mut engine = system_engine();
    let pinning = crate::discovery::identity::pin_prearm_objects_in_views_with_budget_and_filing(
        std::slice::from_ref(&files.provider),
        &[],
        None,
        0,
        0,
        &mut engine.budget,
        Filing::Acquire(engine.handles.filer(), DeferredReason::Trusted),
    )
    .unwrap();
    engine.inputs.prearm_input = Some(PrearmInput {
        pins: pinning.pins,
        inputs: pinning.inputs,
    });
    engine.read_tables_of_named_files();
    rebuild_discovered(&mut engine).unwrap();
    engine
}

/// A file named in advance has all its hooks before the capture starts. No
/// process had it mapped, and reading it is no second witness for it.
#[test]
fn a_file_named_in_advance_gets_its_table_in_the_first_plan() {
    let files = HalfLoadable::new(Symbols::None);
    let mut engine = named_in_advance(&files);
    assert_staged_hooks_named(&hooks(&engine, &files), &files);
    let [module] = &engine.publish.plan.modules[..] else {
        panic!("one provider");
    };
    assert!(!module.corroborated);
    assert_eq!(engine.publish.pinned.sources(module.object), ["prearm"]);
    let watch = engine.prearm_watch.watches().get(module.object).unwrap();
    assert_eq!(watch.declared().len(), 68);
    // The bytes change: what was read from them is forgotten.
    let key = engine.publish.pinned.summary(module.object).unwrap().key;
    engine.learn.forget_run_modules_of(key);
    assert!(engine.learn.run_modules().is_empty());
}

/// A `--module` file is staged like `--prearm-module`: pinned and read
/// before the first call, so no `--prearm-module` is needed beside it.
#[test]
fn a_module_file_is_staged_before_the_first_call() {
    let files = HalfLoadable::new(Symbols::None);
    // A plain process that maps nothing of the provider: the hooks can
    // only come from staging the named file.
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let pid = child.id();
    let args = crate::cli::CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![files.provider.clone()],
        exclude_modules: Vec::new(),
        manifests: Vec::new(),
        prearm_modules: Vec::new(),
        module_only: Vec::new(),
        hooks: crate::discovery::hooks::HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Pid(pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: crate::attach::BackendSelection::default(),
        count_internal_calls: false,
    };
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let engine = Engine::discover(&args, &crate::attach::Scope::Pid(pid), Some(view))
        .expect("module discovery");
    assert_staged_hooks_named(&hooks(&engine, &files), &files);
    child.kill().expect("stop sleep");
    child.wait().expect("reap the sleeper");
}

/// `run` stopped a program at its first load of the provider and of a copy of
/// it. It goes on only when the functions that the tables in both files name
/// are hooked, because it can call them without the exported getter.
#[test]
fn a_stopped_program_waits_for_the_table_in_the_file() {
    let files = HalfLoadable::new(Symbols::None);
    let process = files.start();
    let pid = process.pid();
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &files.provider);
    let mut io = ScriptedMemberStops::default();
    io.rows
        .insert(pid, member_stop_row(pid, &files.provider, key));
    let mut engine = member_stop_engine();
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held());
    engine.owned_run.pause_owned_batch = false;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert_eq!(hooks(&engine, &files).len(), 68, "read while it waits");
    assert!(engine.member_stops_held(), "the copy is still searched");
    engine.go_on_with_file_tables_for(std::time::Duration::ZERO);
    for _ in 0..2 {
        engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
    }
    engine.service_member_stops(&mut io, &mut session, Some(30));
    assert_eq!(hooks(&engine, &files).len(), 68);
    assert!(!engine.member_stops_held());
    assert!(member_resumed_for_test(pid));
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 1);
    engine.shutdown_file_learning();
    // No program was seen receiving a table, so it may have got another one.
    assert_eq!(rows(&engine), [false, true, false]);
}

/// The same with a provider whose file has no table to read. The program is not
/// held for that, and the report says that calls may be missing.
#[test]
fn a_program_that_goes_on_before_the_table_is_known_is_named() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(member_resumed_for_test(pid));
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 1);
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [false, false, true]);
}

/// A program is never held longer than the limit, also when the search of the
/// file is not at its end by then. The report says so.
#[test]
fn a_program_is_not_held_past_the_limit_for_a_long_search() {
    let files = HalfLoadable::new(Symbols::None);
    let process = files.start();
    let pid = process.pid();
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &files.provider);
    let mut io = ScriptedMemberStops::default();
    io.rows
        .insert(pid, member_stop_row(pid, &files.provider, key));
    let mut engine = member_stop_engine();
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    engine.owned_run.pause_owned_batch = false;
    let limit = crate::discovery::engine::member_stop::MEMBER_STOP_HOLD_NS;
    engine.service_member_stops(&mut io, &mut session, Some(limit));
    assert!(engine.member_stops_held());
    engine.service_member_stops(&mut io, &mut session, Some(limit + 1));
    assert!(!engine.member_stops_held());
    assert!(member_resumed_for_test(pid));
    assert_eq!(rows(&engine), [true, false, true]);
}

/// The report's sentence at the end of the capture.
fn sentence(engine: &mut Engine, session: &ScriptedSession) -> Option<String> {
    engine.publish_current_capture_facts().unwrap();
    engine.finish_prearm_capture(
        session,
        crate::render::PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    let mut told = crate::render::tests::evidence();
    told.discovery = engine.publish.discovery.clone();
    told.skipped = (engine.publish.counters.object_skips.iter())
        .map(crate::render::capture_skipped_out)
        .collect();
    crate::render::early_calls_line(&told)
}

pub(super) fn stopped_at(
    io: &mut ScriptedMemberStops,
    pid: u32,
    library: &std::path::Path,
    at: u64,
) {
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, library);
    let mut row = member_stop_row(pid, library, key);
    row.hook_ts_ns = at;
    io.rows.insert(pid, row);
}

/// Everything is hooked in one go, but after the limit: the program used the
/// library before.
#[test]
fn a_library_that_was_hooked_after_the_limit_is_named() {
    let files = HalfLoadable::new(Symbols::None);
    let process = files.start();
    let pid = process.pid();
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, pid, &files.provider, 1);
    let mut engine = member_stop_engine();
    engine.set_scope_start_ns(Some(1));
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    for _ in 0..3 {
        engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
    }
    let limit = crate::discovery::engine::member_stop::MEMBER_STOP_HOLD_NS;
    engine.service_member_stops(&mut io, &mut session, Some(limit + 1));
    assert!(!engine.member_stops_held());
    assert!(member_resumed_for_test(pid));
    engine.owned_run.pause_owned_batch = false;
    session.stamp_attached_slots = Some(limit + 500);
    engine.apply_learned_staging(&mut session);
    assert_eq!(hooks(&engine, &files).len(), 68);
    let line = sentence(&mut engine, &session);
    assert!(
        line.is_some(),
        "the program ran before any hook, and no library is named"
    );
}

/// The stop was read after the limit already, so the program did not wait.
#[test]
fn a_library_whose_stop_is_read_after_the_limit_is_named() {
    let files = HalfLoadable::new(Symbols::None);
    let process = files.start();
    let pid = process.pid();
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, pid, &files.provider, 1);
    let mut engine = member_stop_engine();
    engine.set_scope_start_ns(Some(1));
    let limit = crate::discovery::engine::member_stop::MEMBER_STOP_HOLD_NS;
    let mut session = attaching_session();
    session.stamp_attached_slots = Some(limit + 500);
    engine.service_member_stops(&mut io, &mut session, Some(limit + 1));
    assert!(!engine.member_stops_held());
    assert!(member_resumed_for_test(pid));
    for _ in 0..3 {
        engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
        engine.apply_learned_staging(&mut session);
    }
    assert_eq!(hooks(&engine, &files).len(), 68);
    let line = sentence(&mut engine, &session).unwrap_or_default();
    assert!(line.contains(&*files.provider.to_string_lossy()), "{line}");
}

/// The table was never read: its calls are missing to the end.
#[test]
fn a_library_whose_table_is_never_known_is_named() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, pid, &library, 1);
    let mut engine = member_stop_engine();
    engine.set_scope_start_ns(Some(1));
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(member_resumed_for_test(pid));
    let line = sentence(&mut engine, &session);
    assert!(
        line.is_some(),
        "no table was ever hooked, and no library is named"
    );
}

/// One library passed the limit, the program of the other one waited until all
/// was hooked. Only the first may be named.
#[test]
fn only_the_library_that_was_used_early_is_named() {
    let (late, good) = (
        HalfLoadable::with_the_list_last(Symbols::None),
        HalfLoadable::with_the_list_last(Symbols::None),
    );
    let (first, second) = (late.start(), good.start());
    let mut io = ScriptedMemberStops::default();
    let limit = crate::discovery::engine::member_stop::MEMBER_STOP_HOLD_NS;
    let mut engine = member_stop_engine();
    engine.set_scope_start_ns(Some(1));
    let mut session = attaching_session();
    session.stamp_attached_slots = Some(20);
    // The library that waits well: its getter first, the table after that.
    stopped_at(&mut io, second.pid(), &good.provider, 1);
    engine.owned_run.pause_owned_batch = true;
    engine.service_member_stops(&mut io, &mut session, Some(10));
    engine.owned_run.pause_owned_batch = false;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    session.stamp_attached_slots = Some(40);
    for _ in 0..40 {
        engine.go_on_with_file_tables_for(std::time::Duration::ZERO);
        engine.service_member_stops(&mut io, &mut session, Some(30));
        if !engine.member_stops_held() {
            break;
        }
    }
    assert!(!engine.member_stops_held());
    // The other one is resumed at its limit.
    stopped_at(&mut io, first.pid(), &late.provider, 100);
    engine.owned_run.pause_owned_batch = true;
    engine.service_member_stops(&mut io, &mut session, Some(110));
    engine.service_member_stops(&mut io, &mut session, Some(101 + limit));
    assert!(!engine.member_stops_held());
    engine.owned_run.pause_owned_batch = false;
    session.stamp_attached_slots = Some(limit + 300);
    for _ in 0..40 {
        engine.go_on_with_file_tables_for(std::time::Duration::ZERO);
        engine.apply_learned_staging(&mut session);
    }
    let line = sentence(&mut engine, &session).unwrap_or_default();
    assert!(line.contains(&*late.provider.to_string_lossy()), "{line}");
    assert!(
        !line.contains(&*good.provider.to_string_lossy()),
        "a library that no program could use early is named: {line}"
    );
}

fn slots_hooked(engine: &Engine) -> usize {
    let plan = &engine.publish.plan;
    let slots = plan.slots.iter();
    slots.filter(|slot| plan.is_active(slot.index)).count()
}

/// The table is found while nothing can be hooked: the program is still held.
#[test]
fn a_stopped_program_waits_for_a_table_that_is_found_but_not_hooked() {
    let files = HalfLoadable::new(Symbols::None);
    let process = files.start();
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, process.pid(), &files.provider, 1);
    let mut engine = member_stop_engine();
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    engine.owned_run.pause_owned_batch = false;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert_eq!(
        slots_hooked(&engine),
        68 + 1,
        "the copy has its export only"
    );
    engine.owned_run.pause_owned_batch = true;
    for _ in 0..2 {
        engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
    }
    assert_eq!(engine.learn.files_searched(), 0);
    engine.service_member_stops(&mut io, &mut session, Some(30));
    assert!(engine.member_stops_held(), "67 functions have no hook yet");
    engine.owned_run.pause_owned_batch = false;
    engine.service_member_stops(&mut io, &mut session, Some(40));
    assert!(!engine.member_stops_held());
    assert_eq!(slots_hooked(&engine), 68 + 68);
}

/// The list in the file is known, but the program gets a changed copy of it,
/// which no scan finds. `run` says what `--system` says.
#[test]
fn run_names_a_table_that_is_known_from_the_file_only() {
    let files = HalfLoadable::with_a_changed_copy();
    let process = files.start();
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, process.pid(), &files.provider, 1);
    let mut engine = member_stop_engine();
    let mut session = attaching_session();
    for now in [10, 20, 30, 40] {
        engine.service_member_stops(&mut io, &mut session, Some(now));
        engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
        engine.apply_learned_staging(&mut session);
    }
    assert!(!engine.member_stops_held());
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [false, true, false]);
}

/// Another staged file was rewritten before its hooks were set, so something
/// stays unapplied. A library that is hooked completely holds nobody.
#[test]
fn a_hooked_library_is_not_held_for_a_rewritten_file() {
    let (good, other) = (
        HalfLoadable::new(Symbols::None),
        HalfLoadable::new(Symbols::None),
    );
    let mut engine = member_stop_engine();
    engine.set_scope_start_ns(Some(1));
    let mut session = attaching_session();
    session.preflight_checks_pins = true;
    report(&mut engine, &[&other]);
    for _ in 0..2 {
        engine.service_learned_files_inner(8);
        engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
    }
    std::fs::OpenOptions::new()
        .append(true)
        .open(&other.provider)
        .and_then(|mut file| std::io::Write::write_all(&mut file, b"changed"))
        .unwrap();
    for _ in 0..5 {
        engine.apply_learned_staging(&mut session);
    }
    assert!(
        engine.learn.has_unapplied(),
        "the rewritten file is left out"
    );
    let process = good.start();
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, process.pid(), &good.provider, 100);
    for now in [110, 120, 130, 140, 150] {
        engine.service_member_stops(&mut io, &mut session, Some(now));
        engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
        engine.apply_learned_staging(&mut session);
    }
    engine.service_member_stops(&mut io, &mut session, Some(160));
    assert_eq!(hooks(&engine, &good).len(), 68);
    assert!(!engine.member_stops_held(), "held though all is hooked");
    let line = sentence(&mut engine, &session).unwrap_or_default();
    assert!(!line.contains(&*good.provider.to_string_lossy()), "{line}");
}

/// The library is learned at the very end, after its use.
#[test]
fn a_library_learned_at_the_end_is_named() {
    let files = HalfLoadable::new(Symbols::None);
    let mut engine = system_engine();
    report(&mut engine, &[&files]);
    let session = attaching_session();
    engine.service_learned_files_inner(8);
    let line = sentence(&mut engine, &session).unwrap_or_default();
    assert!(line.contains(&*files.provider.to_string_lossy()), "{line}");
}

/// The only stopped program is killed in the pass that hooks its library, or
/// in the one that finds the watchdog gone. The library stops nobody from then
/// on, so its table is still owed.
#[test]
fn a_program_that_dies_as_its_library_is_hooked_leaves_the_table_owed() {
    for guard_lost in [false, true] {
        let (mut fixture, _view, _module, _pins) = loaded_seed_provider();
        let pid = fixture.child.id();
        let library = fixture._dir.path().join("seed-provider.so");
        let mut io = ScriptedMemberStops::default();
        stopped_at(&mut io, pid, &library, 1);
        let mut engine = member_stop_engine();
        let mut session = attaching_session();
        let kill = move || {
            // SAFETY: signals our own child.
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
            std::thread::sleep(std::time::Duration::from_millis(200));
        };
        if guard_lost {
            engine.owned_run.pause_owned_batch = true;
            engine.service_member_stops(&mut io, &mut session, Some(10));
            engine.owned_run.pause_owned_batch = false;
            engine.apply_learned_staging(&mut session);
            kill();
            io.guard_lost = true;
        } else {
            session.before_file_check = std::cell::RefCell::new(Some(Box::new(kill)));
        }
        engine.service_member_stops(&mut io, &mut session, Some(20));
        assert_eq!(engine.member_stop_stats_for_test().departed, 1);
        assert!(!io.cleared.is_empty(), "no later program is stopped at it");
        engine.shutdown_file_learning();
        assert_eq!(rows(&engine)[1..], [false, true], "guard lost {guard_lost}");
        let _ = fixture.child.wait();
    }
}

/// A provider that exports every function. `table` is what it hands out: a
/// table of the exported functions, one of functions that nothing names, or
/// one that is made at run time.
pub(super) fn full_provider(
    dir: &std::path::Path,
    version: &str,
    more: &str,
    table: &str,
) -> PathBuf {
    let names: Vec<_> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|it| it.name)
        .collect();
    let mut source = String::from("struct list;\n");
    for (at, name) in names.iter().enumerate() {
        if *name != "C_GetFunctionList" {
            source += &format!("unsigned long {name}(void) {{ return {at}; }}\n");
            source += &format!("static unsigned long own_{name}(void) {{ return {at} + 99; }}\n");
        }
    }
    source += "unsigned long C_GetFunctionList(struct list **out);\n";
    source += &format!(
        "struct list {{ unsigned long version; void *slots[68]; }};\n\
         {more}\n{}\n",
        match table {
            "exported" | "own" => format!(
                "struct list table = {{ {version}, {{ {} }} }};\n\
                 unsigned long C_GetFunctionList(struct list **out) {{ *out = &table; return 0; }}",
                names
                    .iter()
                    .map(|name| match *name {
                        "C_GetFunctionList" => format!("(void *){name}"),
                        _ if table == "own" => format!("(void *)own_{name}"),
                        _ => format!("(void *){name}"),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            _ => "static struct list later;\n\
                  unsigned long C_GetFunctionList(struct list **out) { *out = &later; return 0; }"
                .to_string(),
        }
    );
    let c = dir.join("full.c");
    std::fs::write(&c, source).unwrap();
    let library = dir.join("libfull.so");
    let built = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-O1", "-w", "-o"])
        .arg(&library)
        .arg(&c)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    library
}

/// `run` stops a program at this library. Its exports are hooked, and the
/// search in the file goes on until the limit, as in a large one.
fn stopped_during_the_search(library: &std::path::Path) -> (Engine, ScriptedSession) {
    let mut process = LazyLoader::spawn(library.parent().unwrap(), library);
    process.send(b'L');
    process.wait_for(b"P11SCOPE_LAZY loaded\n");
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, process.pid(), library, 1);
    let mut engine = member_stop_engine();
    engine.set_scope_start_ns(Some(1));
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    let key = engine.inputs.prearm_input.as_ref().unwrap().inputs[0].key;
    engine.learn.run_learned_modules.clear();
    engine.search_file(key, &library.to_string_lossy());
    engine.owned_run.pause_owned_batch = false;
    engine.apply_learned_staging(&mut session);
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(engine.member_stops_held(), "its table can lead elsewhere");
    let limit = crate::discovery::engine::member_stop::MEMBER_STOP_HOLD_NS;
    engine.service_member_stops(&mut io, &mut session, Some(limit + 1));
    assert!(!engine.member_stops_held());
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 1);
    (engine, session)
}

#[test]
fn a_search_past_the_limit_costs_nothing_where_all_is_exported() {
    let dir = tempfile::tempdir().unwrap();
    let library = full_provider(dir.path(), "0x2802", "", "exported");
    let (mut engine, mut session) = stopped_during_the_search(&library);
    engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
    assert_eq!(engine.learn.files_searched(), 0);
    engine.apply_learned_staging(&mut session);
    engine.shutdown_file_learning();
    let line = sentence(&mut engine, &session);
    let told = (rows(&engine), line);
    assert_eq!(told, ([false; 3], None), "all exports were hooked");
}

/// It exports every function, but its table leads to others. The first turn
/// after the program went on finds that.
#[test]
fn a_table_that_leads_past_the_exports_is_late() {
    let dir = tempfile::tempdir().unwrap();
    let library = full_provider(dir.path(), "0x2802", "", "own");
    let (mut engine, mut session) = stopped_during_the_search(&library);
    engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
    assert_eq!(engine.learn.files_searched(), 0);
    engine.apply_learned_staging(&mut session);
    let plan = &engine.publish.plan;
    let slots = plan.slots.iter();
    let hooked = slots.filter(|slot| plan.is_active(slot.index)).count();
    assert_eq!(hooked, 68 + 67);
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [false, false, true]);
    let line = sentence(&mut engine, &session).unwrap_or_default();
    assert!(line.contains(&*library.to_string_lossy()), "{line}");
}

/// The capture ends before the search, so nobody knows where the table leads.
#[test]
fn a_search_that_the_end_cuts_off_is_a_gap() {
    let dir = tempfile::tempdir().unwrap();
    let library = full_provider(dir.path(), "0x2802", "", "own");
    let (mut engine, session) = stopped_during_the_search(&library);
    assert_eq!(engine.learn.files_searched(), 1);
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [false, false, true]);
    let line = sentence(&mut engine, &session).unwrap_or_default();
    assert!(line.contains(&*library.to_string_lossy()), "{line}");
}

/// A provider of 3.0 that exports the functions of 2.40 only. Its table is made
/// at run time, so the file tells nothing.
#[test]
fn hidden_functions_of_3_0_are_owed() {
    let dir = tempfile::tempdir().unwrap();
    let library = full_provider(
        dir.path(),
        "0x2802",
        "unsigned long C_GetInterface(void) { return 5; }\n\
         unsigned long C_GetInterfaceList(void) { return 5; }",
        "at run time",
    );
    let mut process = LazyLoader::spawn(dir.path(), &library);
    process.send(b'L');
    process.wait_for(b"P11SCOPE_LAZY loaded\n");
    let pid = process.pid();
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, pid, &library, 1);
    let mut engine = member_stop_engine();
    let mut session = attaching_session();
    for now in [10, 20, 30] {
        engine.service_member_stops(&mut io, &mut session, Some(now));
    }
    assert!(!engine.member_stops_held());
    engine.shutdown_file_learning();
    assert_eq!(
        rows(&engine),
        [false, false, true],
        "C_LoginUser and others can be missing"
    );
}

/// `run` without the stops: a scan of a process that stays has hooked the
/// table before the file is staged.
#[test]
fn a_library_that_a_scan_hooked_is_not_late() {
    let files = HalfLoadable::new(Symbols::None);
    let mut engine = scanned(&files);
    assert_eq!(hooks(&engine, &files).len(), 68);
    let file = std::fs::File::open(&files.provider).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let candidate = crate::fanotify::LearnedCandidate {
        loader_exe: None,
        run_learned: true,
        proving_retained: true,
        ..learned_candidate(file, stamp, &files.provider)
    };
    assert!(engine.learn.queue_candidate(candidate).is_none());
    let mut session = attaching_session();
    for _ in 0..2 {
        engine.service_learned_files_inner(8);
        engine.go_on_with_file_tables_for(std::time::Duration::ZERO);
        engine.apply_learned_staging(&mut session);
    }
    for _ in 0..3 {
        engine.go_on_with_file_tables_for(std::time::Duration::from_secs(60));
    }
    engine.shutdown_file_learning();
    assert_eq!(
        rows(&engine),
        [false; 3],
        "its table was hooked by the scan before"
    );
}

/// Another file that is searched too holds up no stopped program.
#[test]
fn the_file_that_a_stopped_program_waits_for_comes_first() {
    let big = HalfLoadable::with_many_pointers().stretched(1 << 27);
    let small = HalfLoadable::new(Symbols::None);
    let mut engine = member_stop_engine();
    report(&mut engine, &[&big]);
    for _ in 0..200 {
        if engine.learn.files_searched() == 1 {
            break;
        }
        engine.service_learned_files_inner(8);
    }
    assert_eq!(engine.learn.files_searched(), 1);
    let big = engine.inputs.prearm_input.as_ref().unwrap().inputs[0].key;
    let mut session = attaching_session();
    let process = small.start();
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, process.pid(), &small.provider, 1);
    engine.owned_run.pause_owned_batch = true;
    engine.service_member_stops(&mut io, &mut session, Some(10));
    let searched = engine.learn.files_searched();
    assert!(searched > 1);
    // Enough for the whole of either file.
    engine.go_on_with_file_tables_for(std::time::Duration::from_secs(600));
    assert_eq!(engine.learn.files_searched(), searched - 1);
    assert!(engine.learn.is_searched(big), "its turn comes later");
}

/// The watch of the run tree finds the library first, while the program is
/// stopped already and nobody has taken its row.
#[test]
fn a_library_that_the_watch_queued_first_is_not_late() {
    let files = HalfLoadable::with_the_list_last(Symbols::None);
    let process = files.start();
    let pid = process.pid();
    let mut io = ScriptedMemberStops::default();
    stopped_at(&mut io, pid, &files.provider, 1);
    let mut engine = member_stop_engine();
    let mut session = attaching_session();
    let file = std::fs::File::open(&files.provider).unwrap();
    let path = files.provider.to_string_lossy();
    engine.stage_learned_file(&file, None, &path, None, None, None, false);
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held());
    for _ in 0..40 {
        engine.go_on_with_file_tables_for(std::time::Duration::ZERO);
        engine.service_member_stops(&mut io, &mut session, Some(20));
    }
    assert_eq!(hooks(&engine, &files).len(), 68);
    assert!(!engine.member_stops_held());
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 1);
    engine.shutdown_file_learning();
    assert_eq!(
        rows(&engine),
        [false, true, false],
        "the program waited for every hook, only its table is unproven"
    );
}
