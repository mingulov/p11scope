//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Providers that export only their getters, learned while no process has
//! them any more: their tables are read from the file.
use super::*;
use crate::test_support::half_loaded::{HalfLoadable, Symbols};

/// The hooked places of the provider with their names.
fn hooks(engine: &Engine, files: &HalfLoadable) -> BTreeMap<u64, Vec<String>> {
    let path = files.provider.to_string_lossy();
    let plan = &engine.publish.plan;
    let slots = plan.slots.iter();
    slots
        .filter(|slot| plan.is_active(slot.index) && slot.object_path == path)
        .map(|slot| (slot.file_offset, slot.names.clone()))
        .collect()
}

fn system_engine() -> Engine {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.view_table.ids.set_next(1);
    engine
}

/// An engine that learned the file from a process that is gone.
fn learned(files: &HalfLoadable) -> (Engine, ScriptedSession) {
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
            file,
            stamp,
            display_path: files.provider.to_string_lossy().into_owned(),
            loader_exe: None,
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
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

#[test]
fn a_learned_file_gets_the_hooks_that_a_living_process_gives() {
    let files = HalfLoadable::new(Symbols::None);
    let (mut engine, mut session) = learned(&files);
    let now = hooks(&engine, &files);
    assert_eq!(now.len(), 68);
    assert_eq!(now, hooks_of_a_living_process(&files));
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
fn rows(engine: &Engine) -> [bool; 3] {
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
fn scan(engine: &mut Engine, session: &mut ScriptedSession, pid: u32, files: &HalfLoadable) {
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
    assert_eq!(hooks(&engine, &files), hooks_of_a_living_process(&files));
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

#[test]
fn a_learned_table_with_a_foreign_function_is_still_owed() {
    let files = HalfLoadable::with_a_foreign_function();
    let (mut engine, _) = learned(&files);
    assert_eq!(hooks(&engine, &files).len(), 1, "the exported getter alone");
    assert_eq!(engine.learn.table_scans_asked(), [0]);
    engine.shutdown_file_learning();
    assert_eq!(rows(&engine), [true, false, true]);
}

/// A file named in advance has all its hooks before the capture starts. No
/// process had it mapped, and reading it is no second witness for it.
#[test]
fn a_file_named_in_advance_gets_its_table_in_the_first_plan() {
    let files = HalfLoadable::new(Symbols::None);
    let expected = hooks_of_a_living_process(&files);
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
    assert_eq!(hooks(&engine, &files), expected);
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

/// The fixture maps the provider and a copy of it.
fn search_all_staged(engine: &mut Engine) {
    let staged = &engine.inputs.prearm_input().unwrap().inputs;
    let staged: Vec<_> = staged.iter().map(|it| (it.key, it.path.clone())).collect();
    assert_eq!(staged.len(), 2);
    for (file, path) in staged {
        engine.search_file(file, &path);
    }
}

/// `run` stopped a program at its first load of the provider. The exported
/// getter is hooked first; the program goes on only when the functions that
/// the table in the file names are hooked too, because it can call them
/// without the getter.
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
    search_all_staged(&mut engine);
    engine.owned_run.pause_owned_batch = false;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert_eq!(hooks(&engine, &files).len(), 1, "the getter");
    assert!(engine.member_stops_held(), "its table is still searched");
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
    assert_eq!(rows(&engine), [false; 3]);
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
    search_all_staged(&mut engine);
    engine.owned_run.pause_owned_batch = false;
    let limit = crate::discovery::engine::member_stop::MEMBER_STOP_HOLD_NS;
    engine.service_member_stops(&mut io, &mut session, Some(limit));
    assert!(engine.member_stops_held());
    engine.service_member_stops(&mut io, &mut session, Some(limit + 1));
    assert!(!engine.member_stops_held());
    assert!(member_resumed_for_test(pid));
    assert_eq!(rows(&engine), [true, false, true]);
}
